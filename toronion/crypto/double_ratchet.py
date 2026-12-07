"""Signal Double Ratchet Session matching Android `DoubleRatchet.kt` byte-for-byte."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from toronion.crypto.primitives import (
    CryptoPrimitives,
    CryptoProtocolException,
    CryptoVerificationException,
    X25519KeyPair,
)
from toronion.data.kdf import wipe_bytearray


@dataclass(frozen=True, slots=True)
class SkippedKeyId:
    dh_public_key_b64: str
    message_number: int


class RatchetEnvelope:
    """Binary envelope: dh_pub(32) || PN(4 BE) || N(4 BE) || nonce(12) || ciphertext(>=16)."""

    HEADER_SIZE = CryptoPrimitives.KEY_SIZE + 4 + 4  # 40
    FIXED_OVERHEAD = HEADER_SIZE + CryptoPrimitives.NONCE_SIZE  # 52

    def __init__(
        self,
        dh_public_key: bytes,
        previous_chain_length: int,
        message_number: int,
        nonce: bytes,
        ciphertext: bytes,
    ) -> None:
        if len(dh_public_key) != CryptoPrimitives.KEY_SIZE:
            raise ValueError("Envelope DH public key must be 32 bytes.")
        if previous_chain_length < 0 or message_number < 0:
            raise ValueError("Ratchet counters must be non-negative.")
        if len(nonce) != CryptoPrimitives.NONCE_SIZE:
            raise ValueError("Envelope nonce must be 12 bytes.")
        if len(ciphertext) < CryptoPrimitives.TAG_SIZE:
            raise ValueError("Envelope ciphertext must be at least 16 bytes.")

        self.dh_public_key = bytes(dh_public_key)
        self.previous_chain_length = int(previous_chain_length)
        self.message_number = int(message_number)
        self.nonce = bytes(nonce)
        self.ciphertext = bytes(ciphertext)

    def header_bytes(self) -> bytes:
        return self.dh_public_key + struct.pack(">II", self.previous_chain_length, self.message_number)

    def build_associated_data(self, associated_data: bytes = b"") -> bytes:
        return struct.pack(">I", len(associated_data)) + associated_data + self.header_bytes()

    def to_bytes(self) -> bytes:
        return self.header_bytes() + self.nonce + self.ciphertext

    @classmethod
    def from_bytes(cls, raw: bytes) -> RatchetEnvelope:
        if len(raw) < cls.FIXED_OVERHEAD + CryptoPrimitives.TAG_SIZE:
            raise CryptoProtocolException(f"RatchetEnvelope payload too short ({len(raw)} bytes).")
        dh_pub = raw[:32]
        pn, n = struct.unpack(">ii", raw[32:40])
        if pn < 0 or n < 0:
            raise CryptoProtocolException(f"RatchetEnvelope contains negative counters (PN={pn}, N={n}).")
        nonce = raw[40:52]
        ciphertext = raw[52:]
        return cls(
            dh_public_key=dh_pub,
            previous_chain_length=pn,
            message_number=n,
            nonce=nonce,
            ciphertext=ciphertext,
        )


class DoubleRatchetState:
    """Serializable snapshot of DoubleRatchetSession state for SQLCipher storage."""

    def __init__(
        self,
        dh_self_private: bytearray,
        dh_self_public: bytes,
        dh_remote_public: bytes | None,
        root_key: bytearray,
        send_chain_key: bytearray | None,
        recv_chain_key: bytearray | None,
        send_count: int,
        recv_count: int,
        previous_send_count: int,
        skipped_keys: dict[SkippedKeyId, bytearray],
    ) -> None:
        self.dh_self_private = dh_self_private
        self.dh_self_public = dh_self_public
        self.dh_remote_public = dh_remote_public
        self.root_key = root_key
        self.send_chain_key = send_chain_key
        self.recv_chain_key = recv_chain_key
        self.send_count = send_count
        self.recv_count = recv_count
        self.previous_send_count = previous_send_count
        self.skipped_keys = skipped_keys

    def deep_copy(self) -> DoubleRatchetState:
        return DoubleRatchetState(
            dh_self_private=bytearray(self.dh_self_private),
            dh_self_public=bytes(self.dh_self_public),
            dh_remote_public=bytes(self.dh_remote_public) if self.dh_remote_public is not None else None,
            root_key=bytearray(self.root_key),
            send_chain_key=bytearray(self.send_chain_key) if self.send_chain_key is not None else None,
            recv_chain_key=bytearray(self.recv_chain_key) if self.recv_chain_key is not None else None,
            send_count=self.send_count,
            recv_count=self.recv_count,
            previous_send_count=self.previous_send_count,
            skipped_keys={k: bytearray(v) for k, v in self.skipped_keys.items()},
        )

    def wipe(self) -> None:
        wipe_bytearray(self.dh_self_private)
        wipe_bytearray(self.root_key)
        wipe_bytearray(self.send_chain_key)
        wipe_bytearray(self.recv_chain_key)
        for v in self.skipped_keys.values():
            wipe_bytearray(v)
        self.skipped_keys.clear()


class DoubleRatchetSession:
    """Signal Double Ratchet with atomic decryption and MAX_SKIP = 100."""

    MAX_SKIP = 100

    def __init__(self, state: DoubleRatchetState) -> None:
        self._state = state

    @property
    def send_count(self) -> int:
        return self._state.send_count

    @property
    def recv_count(self) -> int:
        return self._state.recv_count

    @property
    def previous_send_count(self) -> int:
        return self._state.previous_send_count

    @property
    def skipped_key_count(self) -> int:
        return len(self._state.skipped_keys)

    def encrypt(self, plaintext: bytes | bytearray, associated_data: bytes = b"") -> RatchetEnvelope:
        if self._state.send_chain_key is None:
            raise CryptoProtocolException(
                "Sending chain is not initialized. Responder must receive the initial message first."
            )

        msg_key, next_send_ck = CryptoPrimitives.kdf_chain_key(self._state.send_chain_key)
        nonce = CryptoPrimitives.random_bytes(CryptoPrimitives.NONCE_SIZE)
        placeholder = RatchetEnvelope(
            dh_public_key=self._state.dh_self_public,
            previous_chain_length=self._state.previous_send_count,
            message_number=self._state.send_count,
            nonce=nonce,
            ciphertext=b"\x00" * CryptoPrimitives.TAG_SIZE,
        )
        full_ad = placeholder.build_associated_data(associated_data)

        try:
            ciphertext = CryptoPrimitives.aead_encrypt(msg_key, nonce, plaintext, full_ad)
        finally:
            wipe_bytearray(msg_key)

        wipe_bytearray(self._state.send_chain_key)
        self._state.send_chain_key = next_send_ck
        msg_num = self._state.send_count
        self._state.send_count += 1

        return RatchetEnvelope(
            dh_public_key=self._state.dh_self_public,
            previous_chain_length=self._state.previous_send_count,
            message_number=msg_num,
            nonce=nonce,
            ciphertext=ciphertext,
        )

    def decrypt(self, envelope: RatchetEnvelope, associated_data: bytes = b"") -> bytearray:
        full_ad = envelope.build_associated_data(associated_data)
        skipped_id = SkippedKeyId(
            dh_public_key_b64=CryptoPrimitives.to_base64(envelope.dh_public_key),
            message_number=envelope.message_number,
        )

        # 1. Check previously skipped keys (out-of-order Tor delivery)
        existing_mk = self._state.skipped_keys.get(skipped_id)
        if existing_mk is not None:
            pt = CryptoPrimitives.aead_decrypt(existing_mk, envelope.nonce, envelope.ciphertext, full_ad)
            removed = self._state.skipped_keys.pop(skipped_id, None)
            wipe_bytearray(removed)
            return pt

        # 2. Stage transitions on an isolated deep copy
        staged = self._state.deep_copy()
        committed = False
        try:
            is_new_remote_dh = staged.dh_remote_public is None or not CryptoPrimitives.constant_time_equals(
                envelope.dh_public_key, staged.dh_remote_public
            )

            if is_new_remote_dh:
                if staged.recv_chain_key is not None:
                    self._skip_message_keys(staged, envelope.previous_chain_length)
                self._dh_ratchet_step(staged, envelope.dh_public_key)

            if envelope.message_number < staged.recv_count:
                raise CryptoVerificationException(
                    f"Replay or already-decrypted message rejected (N={envelope.message_number}, Nr={staged.recv_count})."
                )

            self._skip_message_keys(staged, envelope.message_number)

            if staged.recv_chain_key is None:
                raise CryptoProtocolException("Receiving chain key is not initialized.")

            msg_key, next_recv_ck = CryptoPrimitives.kdf_chain_key(staged.recv_chain_key)
            wipe_bytearray(staged.recv_chain_key)
            staged.recv_chain_key = next_recv_ck
            staged.recv_count += 1

            try:
                pt = CryptoPrimitives.aead_decrypt(msg_key, envelope.nonce, envelope.ciphertext, full_ad)
            finally:
                wipe_bytearray(msg_key)

            # 3. Atomic commit only after AEAD verification passed
            old_state = self._state
            self._state = staged
            committed = True
            old_state.wipe()
            return pt
        finally:
            if not committed:
                staged.wipe()

    def export_state(self) -> DoubleRatchetState:
        return self._state.deep_copy()

    def wipe(self) -> None:
        self._state.wipe()

    def _skip_message_keys(self, target: DoubleRatchetState, until: int) -> None:
        if until < target.recv_count:
            return
        to_skip = until - target.recv_count
        if to_skip > self.MAX_SKIP or len(target.skipped_keys) + to_skip > self.MAX_SKIP:
            raise CryptoProtocolException(
                f"Skipped message keys limit exceeded (requested={to_skip}, stored={len(target.skipped_keys)}, MAX_SKIP={self.MAX_SKIP})."
            )
        if target.dh_remote_public is None or target.recv_chain_key is None:
            return

        remote_dh_b64 = CryptoPrimitives.to_base64(target.dh_remote_public)
        ck = target.recv_chain_key
        while target.recv_count < until:
            mk, next_ck = CryptoPrimitives.kdf_chain_key(ck)
            wipe_bytearray(ck)
            ck = next_ck
            target.skipped_keys[SkippedKeyId(remote_dh_b64, target.recv_count)] = mk
            target.recv_count += 1
        target.recv_chain_key = ck

    @staticmethod
    def _dh_ratchet_step(target: DoubleRatchetState, remote_dh_pub: bytes) -> None:
        target.previous_send_count = target.send_count
        target.send_count = 0
        target.recv_count = 0
        target.dh_remote_public = bytes(remote_dh_pub)

        dh_recv = CryptoPrimitives.x25519_dh(target.dh_self_private, remote_dh_pub)
        try:
            root_key1, new_recv_ck = CryptoPrimitives.kdf_root_key(target.root_key, dh_recv)
        finally:
            wipe_bytearray(dh_recv)
        wipe_bytearray(target.root_key)
        wipe_bytearray(target.recv_chain_key)

        new_self = CryptoPrimitives.generate_x25519_keypair()
        dh_send = CryptoPrimitives.x25519_dh(new_self.private_key, remote_dh_pub)
        try:
            root_key2, new_send_ck = CryptoPrimitives.kdf_root_key(root_key1, dh_send)
        finally:
            wipe_bytearray(dh_send)
            wipe_bytearray(root_key1)

        wipe_bytearray(target.dh_self_private)
        wipe_bytearray(target.send_chain_key)
        target.dh_self_private = new_self.private_key
        target.dh_self_public = new_self.public_key
        target.root_key = root_key2
        target.recv_chain_key = new_recv_ck
        target.send_chain_key = new_send_ck

    @classmethod
    def init_initiator(cls, root_key: bytearray | bytes, remote_ratchet_pub: bytes) -> DoubleRatchetSession:
        dh_self = CryptoPrimitives.generate_x25519_keypair()
        dh_out = CryptoPrimitives.x25519_dh(dh_self.private_key, remote_ratchet_pub)
        try:
            new_root, send_ck = CryptoPrimitives.kdf_root_key(root_key, dh_out)
        finally:
            wipe_bytearray(dh_out)
        return cls(
            DoubleRatchetState(
                dh_self_private=dh_self.private_key,
                dh_self_public=dh_self.public_key,
                dh_remote_public=bytes(remote_ratchet_pub),
                root_key=new_root,
                send_chain_key=send_ck,
                recv_chain_key=None,
                send_count=0,
                recv_count=0,
                previous_send_count=0,
                skipped_keys={},
            )
        )

    @classmethod
    def init_responder(
        cls, root_key: bytearray | bytes, local_initial_ratchet_kp: X25519KeyPair
    ) -> DoubleRatchetSession:
        kp = local_initial_ratchet_kp.copy()
        return cls(
            DoubleRatchetState(
                dh_self_private=kp.private_key,
                dh_self_public=kp.public_key,
                dh_remote_public=None,
                root_key=bytearray(root_key),
                send_chain_key=None,
                recv_chain_key=None,
                send_count=0,
                recv_count=0,
                previous_send_count=0,
                skipped_keys={},
            )
        )

    @classmethod
    def from_state(cls, state: DoubleRatchetState) -> DoubleRatchetSession:
        return cls(state.deep_copy())
