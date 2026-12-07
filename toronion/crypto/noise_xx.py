"""Noise_XX_25519_ChaChaPoly_SHA256 3-message mutual-authentication handshake.

Byte-for-byte compatible with Android `NoiseHandshake.kt`:
- M1 (Initiator -> Responder, 32B):  `-> e`
- M2 (Responder -> Initiator, 128B): `<- e, ee, s, es` + encrypted 32-byte initial DR public key
- M3 (Initiator -> Responder, 64B):  `-> s, se`
"""

from __future__ import annotations

import struct
from enum import Enum

from toronion.crypto.primitives import (
    CryptoPrimitives,
    CryptoProtocolException,
    X25519KeyPair,
)
from toronion.data.kdf import wipe_bytearray


class NoiseHandshakeResult:
    """Output of a completed Noise_XX handshake."""

    def __init__(
        self,
        root_key: bytearray,
        handshake_hash: bytes,
        remote_static_public_key: bytes,
        remote_initial_ratchet_public_key: bytes | None,
        local_initial_ratchet_keypair: X25519KeyPair | None,
    ) -> None:
        self.root_key = root_key
        self.handshake_hash = handshake_hash
        self.remote_static_public_key = remote_static_public_key
        self.remote_initial_ratchet_public_key = remote_initial_ratchet_public_key
        self.local_initial_ratchet_keypair = local_initial_ratchet_keypair
        self.safety_number = CryptoPrimitives.compute_safety_number(handshake_hash)

    def wipe_secrets(self) -> None:
        wipe_bytearray(self.root_key)
        if self.local_initial_ratchet_keypair is not None:
            self.local_initial_ratchet_keypair.wipe()

    def __repr__(self) -> str:
        return (
            f"NoiseHandshakeResult(root_key='[REDACTED]', safety_number={self.safety_number!r}, "
            f"remote_static_public_key={CryptoPrimitives.to_base64(self.remote_static_public_key)!r})"
        )


class _Step(str, Enum):
    INITIATOR_SEND_M1 = "INITIATOR_SEND_M1"
    INITIATOR_RECV_M2 = "INITIATOR_RECV_M2"
    INITIATOR_SEND_M3 = "INITIATOR_SEND_M3"
    RESPONDER_RECV_M1 = "RESPONDER_RECV_M1"
    RESPONDER_SEND_M2 = "RESPONDER_SEND_M2"
    RESPONDER_RECV_M3 = "RESPONDER_RECV_M3"
    COMPLETE = "COMPLETE"


class _CipherState:
    def __init__(self) -> None:
        self._key: bytearray | None = None
        self._nonce_counter: int = 0

    def initialize_key(self, new_key: bytes | bytearray) -> None:
        wipe_bytearray(self._key)
        self._key = bytearray(new_key)
        self._nonce_counter = 0

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        if self._key is None:
            return bytes(plaintext)
        nonce = self._encode_noise_nonce(self._nonce_counter)
        ct = CryptoPrimitives.aead_encrypt(self._key, nonce, plaintext, ad)
        self._nonce_counter += 1
        return ct

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self._key is None:
            return bytes(ciphertext)
        nonce = self._encode_noise_nonce(self._nonce_counter)
        pt = CryptoPrimitives.aead_decrypt(self._key, nonce, ciphertext, ad)
        self._nonce_counter += 1
        return bytes(pt)

    def wipe(self) -> None:
        wipe_bytearray(self._key)
        self._key = None
        self._nonce_counter = 0

    @staticmethod
    def _encode_noise_nonce(n: int) -> bytes:
        if n < 0 or n >= (1 << 64):
            raise CryptoProtocolException("Noise nonce counter overflow.")
        return b"\x00\x00\x00\x00" + struct.pack("<Q", n)


class _SymmetricState:
    def __init__(self, protocol_name: str, prologue: bytes) -> None:
        name_bytes = protocol_name.encode("ascii")
        if len(name_bytes) <= CryptoPrimitives.KEY_SIZE:
            self._h = name_bytes.ljust(CryptoPrimitives.KEY_SIZE, b"\x00")
        else:
            self._h = CryptoPrimitives.sha256(name_bytes)
        self._ck = bytearray(self._h)
        self._cipher = _CipherState()
        self.mix_hash(prologue)

    def mix_key(self, ikm: bytes | bytearray) -> None:
        new_ck, temp_k = CryptoPrimitives.noise_hkdf2(self._ck, ikm)
        wipe_bytearray(self._ck)
        self._ck = new_ck
        try:
            self._cipher.initialize_key(temp_k)
        finally:
            wipe_bytearray(temp_k)

    def mix_hash(self, data: bytes) -> None:
        self._h = CryptoPrimitives.sha256(self._h, data)

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        ct = self._cipher.encrypt_with_ad(self._h, plaintext)
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        pt = self._cipher.decrypt_with_ad(self._h, ciphertext)
        self.mix_hash(ciphertext)
        return pt

    def split(self) -> tuple[bytearray, bytearray]:
        return CryptoPrimitives.noise_hkdf2(self._ck, b"")

    def handshake_hash_copy(self) -> bytes:
        return bytes(self._h)

    def wipe(self) -> None:
        wipe_bytearray(self._ck)
        self._cipher.wipe()


class NoiseHandshake:
    """Noise_XX_25519_ChaChaPoly_SHA256 state machine."""

    PROTOCOL_NAME = "Noise_XX_25519_ChaChaPoly_SHA256"
    NOISE_ROOT_INFO = b"TorOnion-NoiseXX-Root"

    ENCRYPTED_KEY_SIZE = CryptoPrimitives.KEY_SIZE + CryptoPrimitives.TAG_SIZE  # 48
    MESSAGE_1_SIZE = CryptoPrimitives.KEY_SIZE  # 32
    MESSAGE_2_SIZE = CryptoPrimitives.KEY_SIZE + ENCRYPTED_KEY_SIZE + ENCRYPTED_KEY_SIZE  # 128
    MESSAGE_3_SIZE = ENCRYPTED_KEY_SIZE + CryptoPrimitives.TAG_SIZE  # 64

    def __init__(
        self,
        is_initiator: bool,
        local_static_keypair: X25519KeyPair,
        prologue: bytes = b"",
    ) -> None:
        self._is_initiator = is_initiator
        self._local_static = local_static_keypair
        self._step = _Step.INITIATOR_SEND_M1 if is_initiator else _Step.RESPONDER_RECV_M1
        self._sym = _SymmetricState(self.PROTOCOL_NAME, prologue)

        self._local_ephemeral: X25519KeyPair | None = None
        self._remote_ephemeral_pub: bytes | None = None
        self._remote_static_pub: bytes | None = None
        self._remote_initial_ratchet_pub: bytes | None = None
        self._local_initial_ratchet_kp: X25519KeyPair | None = None

    @classmethod
    def create_initiator(
        cls, local_static_keypair: X25519KeyPair, prologue: bytes = b""
    ) -> NoiseHandshake:
        return cls(True, local_static_keypair, prologue)

    @classmethod
    def create_responder(
        cls, local_static_keypair: X25519KeyPair, prologue: bytes = b""
    ) -> NoiseHandshake:
        return cls(False, local_static_keypair, prologue)

    def write_message_1(self) -> bytes:
        self._ensure_step(_Step.INITIATOR_SEND_M1)
        e = CryptoPrimitives.generate_x25519_keypair()
        self._local_ephemeral = e
        self._sym.mix_hash(e.public_key)
        payload = self._sym.encrypt_and_hash(b"")
        self._step = _Step.INITIATOR_RECV_M2
        return e.public_key + payload

    def read_message_1(self, message1: bytes) -> None:
        self._ensure_step(_Step.RESPONDER_RECV_M1)
        if len(message1) != self.MESSAGE_1_SIZE:
            raise CryptoProtocolException(
                f"Invalid Noise XX Message 1 length: expected {self.MESSAGE_1_SIZE}, got {len(message1)}."
            )
        re = message1[: CryptoPrimitives.KEY_SIZE]
        self._sym.mix_hash(re)
        self._sym.decrypt_and_hash(b"")
        self._remote_ephemeral_pub = re
        self._step = _Step.RESPONDER_SEND_M2

    def write_message_2(self) -> bytes:
        self._ensure_step(_Step.RESPONDER_SEND_M2)
        if self._remote_ephemeral_pub is None:
            raise CryptoProtocolException("Missing remote ephemeral key for Message 2.")

        e = CryptoPrimitives.generate_x25519_keypair()
        self._local_ephemeral = e
        self._sym.mix_hash(e.public_key)

        ee = CryptoPrimitives.x25519_dh(e.private_key, self._remote_ephemeral_pub)
        try:
            self._sym.mix_key(ee)
        finally:
            wipe_bytearray(ee)

        enc_static = self._sym.encrypt_and_hash(self._local_static.public_key)

        es = CryptoPrimitives.x25519_dh(self._local_static.private_key, self._remote_ephemeral_pub)
        try:
            self._sym.mix_key(es)
        finally:
            wipe_bytearray(es)

        initial_ratchet = CryptoPrimitives.generate_x25519_keypair()
        self._local_initial_ratchet_kp = initial_ratchet
        enc_payload = self._sym.encrypt_and_hash(initial_ratchet.public_key)

        self._step = _Step.RESPONDER_RECV_M3
        return e.public_key + enc_static + enc_payload

    def read_message_2(self, message2: bytes) -> None:
        self._ensure_step(_Step.INITIATOR_RECV_M2)
        if len(message2) != self.MESSAGE_2_SIZE:
            raise CryptoProtocolException(
                f"Invalid Noise XX Message 2 length: expected {self.MESSAGE_2_SIZE}, got {len(message2)}."
            )
        if self._local_ephemeral is None:
            raise CryptoProtocolException("Missing local ephemeral key for Message 2.")

        k = CryptoPrimitives.KEY_SIZE
        re = message2[:k]
        enc_static = message2[k : k + self.ENCRYPTED_KEY_SIZE]
        enc_payload = message2[k + self.ENCRYPTED_KEY_SIZE : self.MESSAGE_2_SIZE]

        self._sym.mix_hash(re)

        ee = CryptoPrimitives.x25519_dh(self._local_ephemeral.private_key, re)
        try:
            self._sym.mix_key(ee)
        finally:
            wipe_bytearray(ee)

        rs = self._sym.decrypt_and_hash(enc_static)
        if len(rs) != k:
            raise CryptoProtocolException(f"Invalid decrypted remote static key size: {len(rs)}.")

        es = CryptoPrimitives.x25519_dh(self._local_ephemeral.private_key, rs)
        try:
            self._sym.mix_key(es)
        finally:
            wipe_bytearray(es)

        remote_ratchet_pub = self._sym.decrypt_and_hash(enc_payload)
        if len(remote_ratchet_pub) != k:
            raise CryptoProtocolException(
                f"Invalid decrypted remote ratchet key size: {len(remote_ratchet_pub)}."
            )

        self._remote_ephemeral_pub = re
        self._remote_static_pub = rs
        self._remote_initial_ratchet_pub = remote_ratchet_pub
        self._step = _Step.INITIATOR_SEND_M3

    def write_message_3(self) -> tuple[bytes, NoiseHandshakeResult]:
        self._ensure_step(_Step.INITIATOR_SEND_M3)
        if (
            self._remote_ephemeral_pub is None
            or self._remote_static_pub is None
            or self._remote_initial_ratchet_pub is None
        ):
            raise CryptoProtocolException("Incomplete handshake state before Message 3.")

        enc_static = self._sym.encrypt_and_hash(self._local_static.public_key)

        se = CryptoPrimitives.x25519_dh(self._local_static.private_key, self._remote_ephemeral_pub)
        try:
            self._sym.mix_key(se)
        finally:
            wipe_bytearray(se)

        enc_payload = self._sym.encrypt_and_hash(b"")
        msg3 = enc_static + enc_payload

        result = self._finalize(
            remote_static_pub=self._remote_static_pub,
            remote_ratchet_pub=self._remote_initial_ratchet_pub,
            local_ratchet_kp=None,
        )
        return msg3, result

    def read_message_3(self, message3: bytes) -> NoiseHandshakeResult:
        self._ensure_step(_Step.RESPONDER_RECV_M3)
        if len(message3) != self.MESSAGE_3_SIZE:
            raise CryptoProtocolException(
                f"Invalid Noise XX Message 3 length: expected {self.MESSAGE_3_SIZE}, got {len(message3)}."
            )
        if self._local_ephemeral is None or self._local_initial_ratchet_kp is None:
            raise CryptoProtocolException("Missing ephemeral or initial ratchet keypair for Message 3.")

        enc_static = message3[: self.ENCRYPTED_KEY_SIZE]
        enc_payload = message3[self.ENCRYPTED_KEY_SIZE : self.MESSAGE_3_SIZE]

        rs = self._sym.decrypt_and_hash(enc_static)
        if len(rs) != CryptoPrimitives.KEY_SIZE:
            raise CryptoProtocolException(f"Invalid decrypted remote static key size: {len(rs)}.")

        se = CryptoPrimitives.x25519_dh(self._local_ephemeral.private_key, rs)
        try:
            self._sym.mix_key(se)
        finally:
            wipe_bytearray(se)

        payload = self._sym.decrypt_and_hash(enc_payload)
        if payload:
            raise CryptoProtocolException("Unexpected non-empty payload in Noise XX Message 3.")

        self._remote_static_pub = rs
        return self._finalize(
            remote_static_pub=rs,
            remote_ratchet_pub=None,
            local_ratchet_kp=self._local_initial_ratchet_kp.copy(),
        )

    def wipe(self) -> None:
        if self._local_ephemeral is not None:
            self._local_ephemeral.wipe()
            self._local_ephemeral = None
        if self._local_initial_ratchet_kp is not None:
            self._local_initial_ratchet_kp.wipe()
            self._local_initial_ratchet_kp = None
        self._sym.wipe()

    def _finalize(
        self,
        remote_static_pub: bytes,
        remote_ratchet_pub: bytes | None,
        local_ratchet_kp: X25519KeyPair | None,
    ) -> NoiseHandshakeResult:
        k1, k2 = self._sym.split()
        handshake_hash = self._sym.handshake_hash_copy()
        try:
            combined = bytearray(k1) + bytearray(k2)
            try:
                root_key = CryptoPrimitives.hkdf_sha256(
                    ikm=combined,
                    salt=handshake_hash,
                    info=self.NOISE_ROOT_INFO,
                    output_length=CryptoPrimitives.KEY_SIZE,
                )
            finally:
                wipe_bytearray(combined)
        finally:
            wipe_bytearray(k1)
            wipe_bytearray(k2)

        self._step = _Step.COMPLETE
        self.wipe()

        return NoiseHandshakeResult(
            root_key=root_key,
            handshake_hash=handshake_hash,
            remote_static_public_key=bytes(remote_static_pub),
            remote_initial_ratchet_public_key=bytes(remote_ratchet_pub) if remote_ratchet_pub else None,
            local_initial_ratchet_keypair=local_ratchet_kp,
        )

    def _ensure_step(self, expected: _Step) -> None:
        if self._step != expected:
            raise CryptoProtocolException(
                f"NoiseHandshake invalid state: expected {expected.value}, actual {self._step.value}."
            )
