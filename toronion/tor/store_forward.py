"""Asynchronous Store-and-Forward (DTN) Queue & Exponential Backoff Worker.

Implements TİD §5.5:
- When a peer's Tor v3 Onion Service is offline or Tor is still bootstrapping,
  outgoing messages stay encrypted in the local SQLCipher `messages` table with `PENDING` status.
- A background worker periodically retries due messages using Exponential Backoff:
  15s -> 30s -> 60s (1m) -> 180s (3m) -> 600s (10m) -> 1800s (30m).
- 100% wire-compatible with Android's Month 2 TorP2PTransport (plain UTF-8 newline-delimited TCP).
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from toronion.data.models import Message, MessageStatus
from toronion.data.vault import VaultRepository
from toronion.tor.manager import TorManager

# Exponential Backoff intervals in seconds (matching TİD §5.5)
BACKOFF_SCHEDULE_SECONDS: tuple[int, ...] = (15, 30, 60, 180, 600, 1800)


def compute_backoff_seconds(retry_count: int) -> int:
    """Return the backoff delay in seconds for the given 0-based retry attempt."""
    if retry_count <= 0:
        return BACKOFF_SCHEDULE_SECONDS[0]
    idx = min(retry_count, len(BACKOFF_SCHEDULE_SECONDS) - 1)
    return BACKOFF_SCHEDULE_SECONDS[idx]


class StoreAndForwardWorker:
    """Manages immediate P2P delivery with automatic Store-and-Forward fallback and retries."""

    POLL_INTERVAL_S = 5.0

    def __init__(
        self,
        vault_repo: VaultRepository,
        tor_manager: TorManager,
        on_message_updated: Callable[[Message], None] | None = None,
        on_log: Callable[[str], None] | None = None,
    ) -> None:
        self._vault = vault_repo
        self._tor = tor_manager
        self._on_message_updated = on_message_updated
        self._on_log = on_log

        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._in_flight: set[int] = set()
        self._lock = threading.Lock()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._wake_event.clear()
            self._thread = threading.Thread(
                target=self._worker_loop,
                name="store-and-forward-worker",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        with self._lock:
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def flush_now(self) -> None:
        """Immediately retry all PENDING messages regardless of their backoff timer."""
        if not self._vault.is_unlocked:
            return
        now_ms = int(time.time() * 1000)
        for msg in self._vault.get_all_pending_messages():
            self._vault.update_message_status(
                message_id=msg.id,
                status=MessageStatus.PENDING,
                retry_count=msg.retry_count,
                next_retry_at=now_ms,
            )
        self._wake_event.set()

    def send_or_queue(self, peer_onion: str, content: str) -> Message:
        """Persist an outgoing message and attempt immediate Tor P2P delivery (or queue if offline)."""
        now_ms = int(time.time() * 1000)
        initial_status = MessageStatus.SENDING if self._tor.state.is_ready else MessageStatus.PENDING
        next_retry = now_ms if not self._tor.state.is_ready else now_ms + (BACKOFF_SCHEDULE_SECONDS[0] * 1000)

        msg = self._vault.insert_message(
            peer_onion_address=peer_onion,
            content=content,
            is_outgoing=True,
            status=initial_status,
            timestamp=now_ms,
            retry_count=0,
            next_retry_at=next_retry,
        )
        self._emit_update(msg)

        if self._tor.state.is_ready:
            threading.Thread(
                target=self._attempt_delivery,
                args=(msg,),
                name=f"p2p-send-{msg.id}",
                daemon=True,
            ).start()
        else:
            self._log(f"Queued message #{msg.id} for {peer_onion[:16]}... (Tor not ready yet).")

        return msg

    def retry_message_now(self, msg: Message) -> None:
        """Trigger an immediate delivery retry for a single PENDING/FAILED message."""
        if not self._vault.is_unlocked:
            return
        now_ms = int(time.time() * 1000)
        self._vault.update_message_status(
            message_id=msg.id,
            status=MessageStatus.PENDING,
            retry_count=msg.retry_count,
            next_retry_at=now_ms,
        )
        self._wake_event.set()

    # -------------------------------------------------------------------------
    # Internal Worker
    # -------------------------------------------------------------------------

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            self._wake_event.wait(timeout=self.POLL_INTERVAL_S)
            self._wake_event.clear()
            if self._stop_event.is_set():
                break
            if not self._vault.is_unlocked or not self._tor.state.is_ready:
                continue

            try:
                due_messages = self._vault.get_due_pending_messages()
            except Exception:
                continue

            for msg in due_messages:
                if self._stop_event.is_set():
                    break
                if not self._tor.state.is_ready or not self._vault.is_unlocked:
                    break
                self._attempt_delivery(msg)

    def _attempt_delivery(self, msg: Message) -> None:
        with self._lock:
            if msg.id in self._in_flight:
                return
            self._in_flight.add(msg.id)

        try:
            if not self._vault.is_unlocked:
                return

            self._vault.update_message_status(msg.id, MessageStatus.SENDING)
            msg.status = MessageStatus.SENDING
            self._emit_update(msg)

            self._tor.send_p2p_message(msg.peer_onion_address, msg.content)

            if self._vault.is_unlocked:
                self._vault.update_message_status(
                    message_id=msg.id,
                    status=MessageStatus.DELIVERED,
                    retry_count=msg.retry_count,
                    next_retry_at=0,
                )
            msg.status = MessageStatus.DELIVERED
            msg.next_retry_at = 0
            self._emit_update(msg)

        except Exception as exc:
            next_retry_count = msg.retry_count + 1
            delay_s = compute_backoff_seconds(msg.retry_count)
            next_retry_at = int((time.time() + delay_s) * 1000)

            if self._vault.is_unlocked:
                self._vault.update_message_status(
                    message_id=msg.id,
                    status=MessageStatus.PENDING,
                    retry_count=next_retry_count,
                    next_retry_at=next_retry_at,
                )

            msg.status = MessageStatus.PENDING
            msg.retry_count = next_retry_count
            msg.next_retry_at = next_retry_at
            self._log(
                f"Store-and-Forward: delivery failed for #{msg.id} ({exc}). "
                f"Retry #{next_retry_count} scheduled in {delay_s}s."
            )
            self._emit_update(msg)
        finally:
            with self._lock:
                self._in_flight.discard(msg.id)

    def _emit_update(self, msg: Message) -> None:
        if self._on_message_updated is not None:
            self._on_message_updated(msg)

    def _log(self, text: str) -> None:
        if self._on_log is not None:
            self._on_log(text)
