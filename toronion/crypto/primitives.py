"""Cryptographic primitives matching Android CryptoPrimitives.kt byte-for-byte.

Uses `cryptography` (X25519, ChaCha20-Poly1305 AEAD, HKDF-SHA256) and Python stdlib
(`hmac`, `hashlib`, `secrets`) for 100% interoperability with BouncyCastle 1.87 on Android.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from toronion.data.kdf import wipe_bytearray


class CryptoVerificationException(Exception):
    """Raised when AEAD authentication or replay verification fails."""


class CryptoProtocolException(Exception):
    """Raised when a protocol invariant is violated (key size, all-zero DH, MAX_SKIP, etc.)."""


class X25519KeyPair:
    """Raw 32-byte X25519 keypair with explicit RAM wiping and redacted repr."""

    def __init__(self, private_key: bytearray | bytes, public_key: bytes) -> None:
        if len(private_key) != CryptoPrimitives.KEY_SIZE:
            raise ValueError(f"X25519 private key must be {CryptoPrimitives.KEY_SIZE} bytes.")
        if len(public_key) != CryptoPrimitives.KEY_SIZE:
            raise ValueError(f"X25519 public key must be {CryptoPrimitives.KEY_SIZE} bytes.")
        self.private_key = bytearray(private_key)
        self.public_key = bytes(public_key)

    def copy(self) -> X25519KeyPair:
        return X25519KeyPair(bytearray(self.private_key), bytes(self.public_key))

    def wipe(self) -> None:
        wipe_bytearray(self.private_key)

    def __repr__(self) -> str:
        return (
            f"X25519KeyPair(private_key='[REDACTED]', "
            f"public_key={CryptoPrimitives.to_base64(self.public_key)!r})"
        )


class CryptoPrimitives:
    """Pure cryptographic helpers matching Android `com.sakarya.toronion.crypto.CryptoPrimitives`."""

    KEY_SIZE = 32
    NONCE_SIZE = 12
    TAG_SIZE = 16

    DR_ROOT_INFO = b"TorOnion-DR-Root"
    MSG_KEY_CONSTANT = b"\x01"
    CHAIN_KEY_CONSTANT = b"\x02"

    @classmethod
    def generate_x25519_keypair(cls) -> X25519KeyPair:
        priv = X25519PrivateKey.generate()
        priv_bytes = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return X25519KeyPair(bytearray(priv_bytes), pub_bytes)

    @classmethod
    def derive_x25519_public_key(cls, private_key: bytes | bytearray) -> bytes:
        if len(private_key) != cls.KEY_SIZE:
            raise ValueError(f"X25519 private key must be {cls.KEY_SIZE} bytes.")
        priv = X25519PrivateKey.from_private_bytes(bytes(private_key))
        return priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @classmethod
    def x25519_dh(cls, private_key: bytes | bytearray, remote_public_key: bytes | bytearray) -> bytearray:
        if len(private_key) != cls.KEY_SIZE:
            raise ValueError(f"X25519 private key must be {cls.KEY_SIZE} bytes.")
        if len(remote_public_key) != cls.KEY_SIZE:
            raise ValueError(f"X25519 remote public key must be {cls.KEY_SIZE} bytes.")
        priv = X25519PrivateKey.from_private_bytes(bytes(private_key))
        pub = X25519PublicKey.from_public_bytes(bytes(remote_public_key))
        try:
            shared = bytearray(priv.exchange(pub))
        except ValueError as exc:
            raise CryptoProtocolException("X25519 DH produced an invalid all-zero shared secret.") from exc
        if cls._is_all_zero(shared):
            wipe_bytearray(shared)
            raise CryptoProtocolException("X25519 DH produced an invalid all-zero shared secret.")
        return shared

    @classmethod
    def hkdf_sha256(
        cls,
        ikm: bytes | bytearray,
        salt: bytes | bytearray,
        info: bytes,
        output_length: int,
    ) -> bytearray:
        if output_length <= 0:
            raise ValueError("HKDF output length must be positive.")
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=output_length,
            salt=bytes(salt) if salt else None,
            info=info,
        )
        return bytearray(hkdf.derive(bytes(ikm)))

    @classmethod
    def noise_hkdf2(
        cls,
        chaining_key: bytes | bytearray,
        input_key_material: bytes | bytearray,
    ) -> tuple[bytearray, bytearray]:
        """Noise Protocol Revision 34 Section 4.3 HKDF(ck, ikm, 2)."""
        temp_key = cls.hmac_sha256(chaining_key, input_key_material)
        try:
            out1 = cls.hmac_sha256(temp_key, b"\x01")
            out2 = cls.hmac_sha256(temp_key, out1, b"\x02")
            return out1, out2
        finally:
            wipe_bytearray(temp_key)

    @classmethod
    def kdf_root_key(
        cls,
        root_key: bytes | bytearray,
        dh_out: bytes | bytearray,
    ) -> tuple[bytearray, bytearray]:
        if len(root_key) != cls.KEY_SIZE:
            raise ValueError(f"Root key must be {cls.KEY_SIZE} bytes.")
        if len(dh_out) != cls.KEY_SIZE:
            raise ValueError(f"DH output must be {cls.KEY_SIZE} bytes.")
        expanded = cls.hkdf_sha256(
            ikm=dh_out,
            salt=root_key,
            info=cls.DR_ROOT_INFO,
            output_length=cls.KEY_SIZE * 2,
        )
        try:
            return bytearray(expanded[: cls.KEY_SIZE]), bytearray(expanded[cls.KEY_SIZE :])
        finally:
            wipe_bytearray(expanded)

    @classmethod
    def kdf_chain_key(cls, chain_key: bytes | bytearray) -> tuple[bytearray, bytearray]:
        if len(chain_key) != cls.KEY_SIZE:
            raise ValueError(f"Chain key must be {cls.KEY_SIZE} bytes.")
        msg_key = cls.hmac_sha256(chain_key, cls.MSG_KEY_CONSTANT)
        next_ck = cls.hmac_sha256(chain_key, cls.CHAIN_KEY_CONSTANT)
        return msg_key, next_ck

    @classmethod
    def hmac_sha256(cls, key: bytes | bytearray, *inputs: bytes | bytearray) -> bytearray:
        mac = hmac.new(bytes(key), digestmod=hashlib.sha256)
        for chunk in inputs:
            if chunk:
                mac.update(bytes(chunk))
        return bytearray(mac.digest())

    @classmethod
    def sha256(cls, *inputs: bytes | bytearray) -> bytes:
        digest = hashlib.sha256()
        for chunk in inputs:
            if chunk:
                digest.update(bytes(chunk))
        return digest.digest()

    @classmethod
    def aead_encrypt(
        cls,
        key32: bytes | bytearray,
        nonce12: bytes | bytearray,
        plaintext: bytes | bytearray,
        associated_data: bytes = b"",
    ) -> bytes:
        if len(key32) != cls.KEY_SIZE:
            raise ValueError(f"AEAD key must be {cls.KEY_SIZE} bytes.")
        if len(nonce12) != cls.NONCE_SIZE:
            raise ValueError(f"AEAD nonce must be {cls.NONCE_SIZE} bytes.")
        aead = ChaCha20Poly1305(bytes(key32))
        return aead.encrypt(bytes(nonce12), bytes(plaintext), associated_data)

    @classmethod
    def aead_decrypt(
        cls,
        key32: bytes | bytearray,
        nonce12: bytes | bytearray,
        ciphertext: bytes | bytearray,
        associated_data: bytes = b"",
    ) -> bytearray:
        if len(key32) != cls.KEY_SIZE:
            raise ValueError(f"AEAD key must be {cls.KEY_SIZE} bytes.")
        if len(nonce12) != cls.NONCE_SIZE:
            raise ValueError(f"AEAD nonce must be {cls.NONCE_SIZE} bytes.")
        if len(ciphertext) < cls.TAG_SIZE:
            raise CryptoVerificationException(
                f"Ciphertext is shorter than the {cls.TAG_SIZE}-byte Poly1305 tag."
            )
        aead = ChaCha20Poly1305(bytes(key32))
        try:
            return bytearray(aead.decrypt(bytes(nonce12), bytes(ciphertext), associated_data))
        except InvalidTag as exc:
            raise CryptoVerificationException("ChaCha20-Poly1305 authentication failed.") from exc

    @staticmethod
    def constant_time_equals(a: bytes | bytearray, b: bytes | bytearray) -> bool:
        return hmac.compare_digest(bytes(a), bytes(b))

    @staticmethod
    def random_bytes(length: int) -> bytes:
        if length <= 0:
            raise ValueError("Random length must be positive.")
        return secrets.token_bytes(length)

    @classmethod
    def compute_safety_number(cls, hash32: bytes | bytearray) -> str:
        """Format 32-byte handshake hash into 8 groups of 5 decimal digits (`XXXXX-XXXXX-...`)."""
        if len(hash32) != cls.KEY_SIZE:
            raise ValueError(f"Safety number input hash must be {cls.KEY_SIZE} bytes.")
        groups: list[str] = []
        raw = bytes(hash32)
        for i in range(8):
            val = struct.unpack(">I", raw[i * 4 : i * 4 + 4])[0]
            groups.append(f"{val % 100_000:05d}")
        return "-".join(groups)

    @staticmethod
    def to_base64(data: bytes | bytearray) -> str:
        return base64.b64encode(bytes(data)).decode("ascii")

    @staticmethod
    def from_base64(encoded: str) -> bytes:
        return base64.b64decode(encoded, validate=True)

    @staticmethod
    def _is_all_zero(data: bytes | bytearray) -> bool:
        acc = 0
        for b in data:
            acc |= b
        return acc == 0
