"""End-to-End Encryption Session Manager matching Android `E2EESessionManager.kt`."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from toronion.crypto.double_ratchet import (
    DoubleRatchetSession,
    DoubleRatchetState,
    RatchetEnvelope,
    SkippedKeyId,
)
from toronion.crypto.noise_xx import NoiseHandshake
from toronion.crypto.primitives import CryptoPrimitives, CryptoProtocolException, X25519KeyPair
from toronion.data.models import CryptoIdentity, RatchetSessionRecord, SkippedKeyRecord
from toronion.data.vault import VaultRepository


@dataclass
class _CachedPeerSession:
    peer_onion_address: str
    peer_static_public_key_b64: str
    safety_number: str
    session: DoubleRatchetSession


@dataclass(frozen=True, slots=True)
class SessionInfo:
    """Read-only E2EE session summary for the Safety Number & Double Ratchet UI dialog."""

    peer_onion_address: str
    peer_static_public_key_b64: str
    safety_number: str
    send_count: int
    recv_count: int
    previous_send_count: int
    skipped_key_count: int


class E2EESessionManager:
    """Coordinates static X25519 identity, Noise_XX handshakes, and Double Ratchet sessions."""

    def __init__(self, vault_repo: VaultRepository) -> None:
        self._vault = vault_repo
        self._lock = threading.RLock()
        self._pending_handshakes: dict[str, NoiseHandshake] = {}
        self._active_sessions: dict[str, _CachedPeerSession] = {}
        self._vault.add_on_lock_listener(self.clear_in_memory_sessions)

    def get_or_create_local_identity(self) -> X25519KeyPair:
        with self._lock:
            return self._load_or_create_local_identity_locked()

    def has_session(self, peer_onion: str) -> bool:
        with self._lock:
            peer = self._normalize_peer(peer_onion)
            if peer in self._active_sessions:
                return True
            return self._vault.get_ratchet_session(peer) is not None

    def get_safety_number(self, peer_onion: str) -> str | None:
        with self._lock:
            peer = self._normalize_peer(peer_onion)
            cached = self._active_sessions.get(peer)
            if cached is not None:
                return cached.safety_number
            rec = self._vault.get_ratchet_session(peer)
            return rec.safety_number if rec is not None else None

    def get_session_info(self, peer_onion: str) -> SessionInfo | None:
        with self._lock:
            peer = self._normalize_peer(peer_onion)
            cached = self._active_sessions.get(peer)
            if cached is not None:
                return SessionInfo(
                    peer_onion_address=peer,
                    peer_static_public_key_b64=cached.peer_static_public_key_b64,
                    safety_number=cached.safety_number,
                    send_count=cached.session.send_count,
                    recv_count=cached.session.recv_count,
                    previous_send_count=cached.session.previous_send_count,
                    skipped_key_count=cached.session.skipped_key_count,
                )
            rec = self._vault.get_ratchet_session(peer)
            if rec is None:
                return None
            skipped = self._vault.get_skipped_keys(peer)
            return SessionInfo(
                peer_onion_address=peer,
                peer_static_public_key_b64=rec.peer_static_public_key_b64,
                safety_number=rec.safety_number,
                send_count=rec.send_count,
                recv_count=rec.recv_count,
                previous_send_count=rec.previous_send_count,
                skipped_key_count=len(skipped),
            )

    def initiate_handshake(self, peer_onion: str) -> bytes:
        with self._lock:
            peer = self._normalize_peer(peer_onion)
            local_id = self._load_or_create_local_identity_locked()
            try:
                old = self._pending_handshakes.pop(peer, None)
                if old is not None:
                    old.wipe()
                hs = NoiseHandshake.create_initiator(local_id.copy())
                msg1 = hs.write_message_1()
                self._pending_handshakes[peer] = hs
                return msg1
            finally:
                local_id.wipe()

    def respond_to_handshake_message_1(self, peer_onion: str, message1: bytes) -> bytes:
        with self._lock:
            peer = self._normalize_peer(peer_onion)
            local_id = self._load_or_create_local_identity_locked()
            try:
                old = self._pending_handshakes.pop(peer, None)
                if old is not None:
                    old.wipe()
                hs = NoiseHandshake.create_responder(local_id.copy())
                try:
                    hs.read_message_1(message1)
                    msg2 = hs.write_message_2()
                    self._pending_handshakes[peer] = hs
                    return msg2
                except Exception:
                    hs.wipe()
                    raise
            finally:
                local_id.wipe()

    def complete_initiator_handshake(self, peer_onion: str, message2: bytes) -> tuple[bytes, str]:
        with self._lock:
            peer = self._normalize_peer(peer_onion)
            hs = self._pending_handshakes.get(peer)
            if hs is None:
                raise CryptoProtocolException(f"No pending Noise_XX initiator handshake for {peer}.")

            try:
                hs.read_message_2(message2)
                msg3, result = hs.write_message_3()
            except Exception:
                failed = self._pending_handshakes.pop(peer, None)
                if failed is not None:
                    failed.wipe()
                raise
            self._pending_handshakes.pop(peer, None)

            try:
                if result.remote_initial_ratchet_public_key is None:
                    raise CryptoProtocolException("Missing Responder initial Double Ratchet public key.")
                session = DoubleRatchetSession.init_initiator(
                    root_key=result.root_key,
                    remote_ratchet_pub=result.remote_initial_ratchet_public_key,
                )
                cached = _CachedPeerSession(
                    peer_onion_address=peer,
                    peer_static_public_key_b64=CryptoPrimitives.to_base64(result.remote_static_public_key),
                    safety_number=result.safety_number,
                    session=session,
                )
                old_sess = self._active_sessions.pop(peer, None)
                if old_sess is not None:
                    old_sess.session.wipe()
                self._active_sessions[peer] = cached
                self._persist_session_locked(cached)
                return msg3, result.safety_number
            finally:
                result.wipe_secrets()

    def complete_responder_handshake(self, peer_onion: str, message3: bytes) -> str:
        with self._lock:
            peer = self._normalize_peer(peer_onion)
            hs = self._pending_handshakes.get(peer)
            if hs is None:
                raise CryptoProtocolException(f"No pending Noise_XX responder handshake for {peer}.")

            try:
                result = hs.read_message_3(message3)
            except Exception:
                failed = self._pending_handshakes.pop(peer, None)
                if failed is not None:
                    failed.wipe()
                raise
            self._pending_handshakes.pop(peer, None)

            try:
                if result.local_initial_ratchet_keypair is None:
                    raise CryptoProtocolException("Missing Responder initial Double Ratchet keypair.")
                session = DoubleRatchetSession.init_responder(
                    root_key=result.root_key,
                    local_initial_ratchet_kp=result.local_initial_ratchet_keypair,
                )
                cached = _CachedPeerSession(
                    peer_onion_address=peer,
                    peer_static_public_key_b64=CryptoPrimitives.to_base64(result.remote_static_public_key),
                    safety_number=result.safety_number,
                    session=session,
                )
                old_sess = self._active_sessions.pop(peer, None)
                if old_sess is not None:
                    old_sess.session.wipe()
                self._active_sessions[peer] = cached
                self._persist_session_locked(cached)
                return result.safety_number
            finally:
                result.wipe_secrets()

    def encrypt_message(
        self,
        peer_onion: str,
        plaintext: bytes | bytearray,
        associated_data: bytes = b"",
    ) -> RatchetEnvelope:
        with self._lock:
            peer = self._normalize_peer(peer_onion)
            cached = self._get_or_load_session_locked(peer)
            envelope = cached.session.encrypt(plaintext, associated_data)
            self._persist_session_locked(cached)
            return envelope

    def decrypt_message(
        self,
        peer_onion: str,
        envelope: RatchetEnvelope,
        associated_data: bytes = b"",
    ) -> bytearray:
        with self._lock:
            peer = self._normalize_peer(peer_onion)
            cached = self._get_or_load_session_locked(peer)
            plaintext = cached.session.decrypt(envelope, associated_data)
            self._persist_session_locked(cached)
            return plaintext

    def delete_session(self, peer_onion: str) -> None:
        with self._lock:
            peer = self._normalize_peer(peer_onion)
            old_hs = self._pending_handshakes.pop(peer, None)
            if old_hs is not None:
                old_hs.wipe()
            old_sess = self._active_sessions.pop(peer, None)
            if old_sess is not None:
                old_sess.session.wipe()
            if self._vault.is_unlocked:
                self._vault.delete_ratchet_session(peer)

    def clear_in_memory_sessions(self) -> None:
        with self._lock:
            for hs in self._pending_handshakes.values():
                hs.wipe()
            self._pending_handshakes.clear()
            for cached in self._active_sessions.values():
                cached.session.wipe()
            self._active_sessions.clear()

    # -------------------------------------------------------------------------
    # Internal Helpers
    # -------------------------------------------------------------------------

    def _load_or_create_local_identity_locked(self) -> X25519KeyPair:
        existing = self._vault.get_crypto_identity()
        if existing is not None:
            return X25519KeyPair(
                private_key=bytearray(CryptoPrimitives.from_base64(existing.static_private_key_b64)),
                public_key=CryptoPrimitives.from_base64(existing.static_public_key_b64),
            )
        generated = CryptoPrimitives.generate_x25519_keypair()
        self._vault.save_crypto_identity(
            CryptoIdentity(
                static_private_key_b64=CryptoPrimitives.to_base64(generated.private_key),
                static_public_key_b64=CryptoPrimitives.to_base64(generated.public_key),
            )
        )
        return generated

    def _get_or_load_session_locked(self, peer: str) -> _CachedPeerSession:
        cached = self._active_sessions.get(peer)
        if cached is not None:
            return cached

        rec = self._vault.get_ratchet_session(peer)
        if rec is None:
            raise CryptoProtocolException(f"No E2EE Double Ratchet session found for peer: {peer}")
        skipped_recs = self._vault.get_skipped_keys(peer)

        skipped_map: dict[SkippedKeyId, bytearray] = {}
        for item in skipped_recs:
            skipped_map[SkippedKeyId(item.dh_public_key_b64, item.message_number)] = bytearray(
                CryptoPrimitives.from_base64(item.message_key_b64)
            )

        state = DoubleRatchetState(
            dh_self_private=bytearray(CryptoPrimitives.from_base64(rec.dh_self_private_b64)),
            dh_self_public=CryptoPrimitives.from_base64(rec.dh_self_public_b64),
            dh_remote_public=CryptoPrimitives.from_base64(rec.dh_remote_public_b64)
            if rec.dh_remote_public_b64
            else None,
            root_key=bytearray(CryptoPrimitives.from_base64(rec.root_key_b64)),
            send_chain_key=bytearray(CryptoPrimitives.from_base64(rec.send_chain_key_b64))
            if rec.send_chain_key_b64
            else None,
            recv_chain_key=bytearray(CryptoPrimitives.from_base64(rec.recv_chain_key_b64))
            if rec.recv_chain_key_b64
            else None,
            send_count=rec.send_count,
            recv_count=rec.recv_count,
            previous_send_count=rec.previous_send_count,
            skipped_keys=skipped_map,
        )
        try:
            session = DoubleRatchetSession.from_state(state)
        finally:
            state.wipe()

        cached = _CachedPeerSession(
            peer_onion_address=peer,
            peer_static_public_key_b64=rec.peer_static_public_key_b64,
            safety_number=rec.safety_number,
            session=session,
        )
        self._active_sessions[peer] = cached
        return cached

    def _persist_session_locked(self, cached: _CachedPeerSession) -> None:
        snap = cached.session.export_state()
        try:
            now_ms = int(time.time() * 1000)
            rec = RatchetSessionRecord(
                peer_onion_address=cached.peer_onion_address,
                peer_static_public_key_b64=cached.peer_static_public_key_b64,
                safety_number=cached.safety_number,
                dh_self_private_b64=CryptoPrimitives.to_base64(snap.dh_self_private),
                dh_self_public_b64=CryptoPrimitives.to_base64(snap.dh_self_public),
                dh_remote_public_b64=CryptoPrimitives.to_base64(snap.dh_remote_public)
                if snap.dh_remote_public is not None
                else None,
                root_key_b64=CryptoPrimitives.to_base64(snap.root_key),
                send_chain_key_b64=CryptoPrimitives.to_base64(snap.send_chain_key)
                if snap.send_chain_key is not None
                else None,
                recv_chain_key_b64=CryptoPrimitives.to_base64(snap.recv_chain_key)
                if snap.recv_chain_key is not None
                else None,
                send_count=snap.send_count,
                recv_count=snap.recv_count,
                previous_send_count=snap.previous_send_count,
                updated_at=now_ms,
            )
            skipped = [
                SkippedKeyRecord(
                    peer_onion_address=cached.peer_onion_address,
                    dh_public_key_b64=sid.dh_public_key_b64,
                    message_number=sid.message_number,
                    message_key_b64=CryptoPrimitives.to_base64(mk),
                    created_at=now_ms,
                )
                for sid, mk in snap.skipped_keys.items()
            ]
            self._vault.save_ratchet_session_with_skipped_keys(rec, skipped)
        finally:
            snap.wipe()

    @staticmethod
    def _normalize_peer(raw: str) -> str:
        cleaned = raw.strip().lower()
        if not cleaned:
            raise ValueError("Peer onion address must not be empty.")
        return cleaned
