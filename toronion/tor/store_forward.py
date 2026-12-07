"""Month 3 E2EE Store-and-Forward Pending Queue & Exponential Backoff Engine.

Matches Android `MessageQueueManager.kt` & `BackoffCalculator.kt`:
- Enqueues outgoing messages in `messages` (`PENDING`) + `pending_queue` in SQLCipher.
- Serializes delivery per peer (FIFO).
- Automatically performs single-socket `Noise_XX` handshake if no Double Ratchet session exists.
- Encrypts ONCE and caches `encrypted_envelope_b64` in SQLCipher before sending so retries
  NEVER double-advance the Double Ratchet.
- Sends `TOV1|MSG|<uuid>|<localOnion>|<ts>|<envB64>` and waits for `TOV1|ACK|<uuid>`.
- Exponential backoff: 5s -> 10s -> 20s -> 40s -> 80s -> 120s (+ up to 1.5s jitter, max 20 retries).
- Triggers rate-limited `SIGNAL NEWNYM` on stale Tor v3 descriptor errors (`0xF0`, `0xF2`, `0xF7`, timeout).
"""

from __future__ import annotations

import random
import socket
import threading
import time
import uuid
from collections.abc import Callable

from toronion.crypto.primitives import CryptoPrimitives
from toronion.crypto.session_manager import E2EESessionManager
from toronion.data.kdf import wipe_bytearray
from toronion.data.models import Message, MessageStatus, PendingQueueItem
from toronion.data.vault import VaultRepository
from toronion.tor.manager import TorManager
from toronion.tor.transport import TorSocks5Exception, build_ciphertext_preview
from toronion.tor.wire_protocol import MsgFrame, normalize_onion_address

# Backoff schedule matching Android BackoffCalculator.kt (seconds)
BACKOFF_SCHEDULE_SECONDS: tuple[int, ...] = (5, 10, 20, 40, 80, 120)
MAX_RETRIES = 20
MAX_JITTER_MS = 1500


def compute_backoff_seconds(retry_count: int) -> int:
    """Return base backoff delay in seconds for the given 0-based retry count."""
    if retry_count <= 0:
        return BACKOFF_SCHEDULE_SECONDS[0]
    idx = min(retry_count, len(BACKOFF_SCHEDULE_SECONDS) - 1)
    return BACKOFF_SCHEDULE_SECONDS[idx]


class StoreAndForwardWorker:
    """Per-peer FIFO E2EE Store-and-Forward delivery engine."""

    POLL_INTERVAL_S = 3.0

    def __init__(
        self,
        vault_repo: VaultRepository,
        tor_manager: TorManager,
        e2ee_manager: E2EESessionManager,
        on_message_updated: Callable[[Message], None] | None = None,
        on_log: Callable[[str], None] | None = None,
    ) -> None:
        self._vault = vault_repo
        self._tor = tor_manager
        self._e2ee = e2ee_manager
        self._on_message_updated = on_message_updated
        self._on_log = on_log

        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._peer_locks: dict[str, threading.Lock] = {}

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._wake_event.clear()
            self._thread = threading.Thread(
                target=self._worker_loop,
                name="e2ee-store-and-forward",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        with self._lock:
            t = self._thread
            self._thread = None
        if t is not None and t.is_alive():
            t.join(timeout=2.0)

    def flush_now(self) -> None:
        if not self._vault.is_unlocked:
            return
        all_pending = self._vault.get_all_pending_items()
        had_failure = any(it.retry_count > 0 or bool(it.last_error) for it in all_pending)
        for it in all_pending:
            self._vault.update_pending_retry(it.message_uuid, it.retry_count, 0, it.last_error)
        if had_failure:
            self._tor.signal_newnym_if_allowed(15.0)
        self._wake_event.set()

    def send_or_queue(self, peer_onion: str, content: str) -> Message:
        """Persist outgoing message in SQLCipher (`PENDING`) + `pending_queue` and wake worker."""
        normalized_peer = normalize_onion_address(peer_onion)
        if not normalized_peer:
            raise ValueError("Invalid peer .onion address.")
        trimmed = content.strip()
        if not trimmed:
            raise ValueError("Message cannot be empty.")

        if self._vault.get_contact(normalized_peer) is None:
            self._vault.save_contact(normalized_peer, normalized_peer[:12])

        now_ms = int(time.time() * 1000)
        msg_uuid = str(uuid.uuid4())
        msg = self._vault.insert_message(
            peer_onion_address=normalized_peer,
            content=trimmed,
            is_outgoing=True,
            status=MessageStatus.PENDING,
            timestamp=now_ms,
            message_uuid=msg_uuid,
        )
        self._vault.insert_pending_item(
            PendingQueueItem(
                message_uuid=msg_uuid,
                message_local_id=msg.id,
                peer_onion_address=normalized_peer,
                plaintext_content=trimmed,
                encrypted_envelope_b64=None,
                retry_count=0,
                next_retry_at=now_ms,
                last_error=None,
                created_at=now_ms,
            )
        )
        self._emit_update(msg)
        self._wake_event.set()
        return msg

    def retry_message_now(self, msg: Message) -> None:
        if not self._vault.is_unlocked or not msg.message_uuid:
            return
        self._vault.mark_message_status_by_uuid(msg.message_uuid, MessageStatus.PENDING, 0, 0)
        existing = [it for it in self._vault.get_all_pending_items() if it.message_uuid == msg.message_uuid]
        if existing:
            self._vault.update_pending_retry(msg.message_uuid, 0, 0, None)
        else:
            self._vault.insert_pending_item(
                PendingQueueItem(
                    message_uuid=msg.message_uuid,
                    message_local_id=msg.id,
                    peer_onion_address=msg.peer_onion_address,
                    plaintext_content=msg.content,
                    encrypted_envelope_b64=None,
                    retry_count=0,
                    next_retry_at=0,
                    last_error=None,
                    created_at=msg.timestamp,
                )
            )
        self._tor.signal_newnym_if_allowed(15.0)
        self._wake_event.set()

    # -------------------------------------------------------------------------
    # Worker Loop
    # -------------------------------------------------------------------------

    def _get_peer_lock(self, peer: str) -> threading.Lock:
        with self._lock:
            lk = self._peer_locks.get(peer)
            if lk is None:
                lk = threading.Lock()
                self._peer_locks[peer] = lk
            return lk

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            self._wake_event.wait(timeout=self.POLL_INTERVAL_S)
            self._wake_event.clear()
            if self._stop_event.is_set():
                break
            if not self._vault.is_unlocked or not self._tor.state.is_ready:
                continue

            try:
                due_items = self._vault.get_due_pending_items()
            except Exception:
                continue
            if not due_items:
                continue

            by_peer: dict[str, list[PendingQueueItem]] = {}
            for item in due_items:
                by_peer.setdefault(item.peer_onion_address, []).append(item)

            for peer_onion, peer_items in by_peer.items():
                if self._stop_event.is_set():
                    break
                with self._get_peer_lock(peer_onion):
                    for item in peer_items:
                        if self._stop_event.is_set() or not self._vault.is_unlocked or not self._tor.state.is_ready:
                            break
                        delivered = self._deliver_single_item(item)
                        if not delivered:
                            # Preserve per-peer FIFO order
                            break

    def _deliver_single_item(self, item: PendingQueueItem) -> bool:
        socks_port = self._tor.socks_port
        local_onion = self._tor.onion_address
        if local_onion is None and self._vault.is_unlocked:
            ident = self._vault.get_onion_identity()
            local_onion = ident.onion_address if ident else None

        if socks_port is None or not local_onion:
            self._schedule_retry_or_fail(item, "Tor SOCKS5 port or local .onion identity unavailable.")
            return False

        self._vault.mark_message_status_by_uuid(item.message_uuid, MessageStatus.SENDING)
        self._emit_by_uuid(item.message_uuid)

        attempt_tag = f"{item.peer_onion_address[:8]}-r{item.retry_count}-{int(time.time() * 1000)}"

        # Step 1: Ensure E2EE Double Ratchet session exists (Noise_XX handshake if needed)
        if not self._e2ee.has_session(item.peer_onion_address):
            try:
                self._tor.transport.perform_noise_handshake(
                    peer_onion=item.peer_onion_address,
                    socks_port=socks_port,
                    local_onion=local_onion,
                    attempt_tag=f"{attempt_tag}-hs",
                )
            except Exception as exc:
                self._maybe_refresh_tor_circuits(exc)
                self._schedule_retry_or_fail(item, str(exc))
                return False

        # Step 2: Encrypt ONCE and cache `encrypted_envelope_b64` in SQLCipher before sending
        envelope_b64 = item.encrypted_envelope_b64
        if not envelope_b64:
            try:
                pt_buf = bytearray(item.plaintext_content.encode("utf-8"))
                try:
                    env = self._e2ee.encrypt_message(item.peer_onion_address, pt_buf)
                finally:
                    wipe_bytearray(pt_buf)
                envelope_b64 = CryptoPrimitives.to_base64(env.to_bytes())
                self._vault.update_pending_encrypted_envelope(item.message_uuid, envelope_b64)
                self._vault.update_message_crypto_metadata(
                    message_uuid=item.message_uuid,
                    ciphertext_preview=build_ciphertext_preview(envelope_b64),
                    ratchet_number=env.message_number,
                )
            except Exception as exc:
                self._schedule_retry_or_fail(item, f"Encryption failed: {exc}")
                return False

        # Step 3: Send `TOV1|MSG|...` and await matching `TOV1|ACK|<uuid>`
        msg_frame = MsgFrame(
            message_uuid=item.message_uuid,
            sender_onion=local_onion,
            timestamp_ms=item.created_at,
            envelope_b64=envelope_b64,
        )
        try:
            self._tor.transport.send_encrypted_message_frame(
                peer_onion=item.peer_onion_address,
                frame=msg_frame,
                socks_port=socks_port,
                attempt_tag=f"{attempt_tag}-msg",
            )
            self._vault.delete_pending_item(item.message_uuid)
            self._vault.mark_message_status_by_uuid(item.message_uuid, MessageStatus.DELIVERED, item.retry_count, 0)
            self._emit_by_uuid(item.message_uuid)
            return True
        except Exception as exc:
            self._maybe_refresh_tor_circuits(exc)
            self._schedule_retry_or_fail(item, str(exc))
            return False

    def _maybe_refresh_tor_circuits(self, exc: Exception) -> None:
        if isinstance(exc, TorSocks5Exception) and exc.is_stale_descriptor_likely:
            self._tor.signal_newnym_if_allowed(15.0)
        elif isinstance(exc, (socket.timeout, TimeoutError)):
            self._tor.signal_newnym_if_allowed(15.0)

    def _schedule_retry_or_fail(self, item: PendingQueueItem, reason: str) -> None:
        next_retry_count = item.retry_count + 1
        if next_retry_count >= MAX_RETRIES:
            self._vault.delete_pending_item(item.message_uuid)
            self._vault.mark_message_status_by_uuid(item.message_uuid, MessageStatus.FAILED, next_retry_count, 0)
            self._log(f"E2EE delivery permanently failed for {item.message_uuid[:8]}: {reason}")
        else:
            delay_s = compute_backoff_seconds(item.retry_count)
            jitter_ms = random.randint(0, MAX_JITTER_MS)
            next_retry_at = int(time.time() * 1000) + (delay_s * 1000) + jitter_ms
            self._vault.update_pending_retry(item.message_uuid, next_retry_count, next_retry_at, reason)
            self._vault.mark_message_status_by_uuid(
                item.message_uuid, MessageStatus.PENDING, next_retry_count, next_retry_at
            )
            self._log(
                f"Store-and-Forward: delivery failed for {item.message_uuid[:8]} ({reason}). "
                f"Retry {next_retry_count}/{MAX_RETRIES} in ~{delay_s}s."
            )
        self._emit_by_uuid(item.message_uuid)

    def _emit_by_uuid(self, message_uuid: str) -> None:
        if not self._vault.is_unlocked:
            return
        msg = self._vault.find_message_by_uuid(message_uuid)
        if msg is not None:
            self._emit_update(msg)

    def _emit_update(self, msg: Message) -> None:
        if self._on_message_updated is not None:
            self._on_message_updated(msg)

    def _log(self, text: str) -> None:
        if self._on_log is not None:
            self._on_log(text)
