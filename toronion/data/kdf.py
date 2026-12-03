"""Argon2id 256-bit Key Derivation Manager matching Android KeyDerivationManager.kt.

Parameters (exact parity with mobile/toronion):
- Algorithm: Argon2id (v1.3)
- Memory: 32,768 KiB (32 MiB)
- Iterations (time cost): 3
- Parallelism: 1
- Derived key length: 32 bytes (256-bit)
- Salt length: 16 bytes (CSPRNG via os.urandom)

Zero-Knowledge guarantees:
- Only the 16-byte random salt is persisted on disk (0600 permissions).
- Neither the passphrase nor the derived key is ever written to disk or logs.
- Mutable bytearrays are explicitly zeroed in RAM when wiped.
"""

from __future__ import annotations

import base64
import os
import time
from dataclasses import dataclass
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw

from toronion.config import SALT_FILENAME, restrict_path_permissions


def wipe_bytearray(buf: bytearray | None) -> None:
    """Overwrite every byte of a mutable bytearray with 0x00."""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


@dataclass
class KeyDerivationResult:
    """Result of an Argon2id key derivation operation."""

    derived_key: bytearray
    duration_ms: int
    memory_kib: int
    iterations: int
    parallelism: int

    def wipe(self) -> None:
        wipe_bytearray(self.derived_key)

    def __repr__(self) -> str:
        return (
            f"KeyDerivationResult(key_bytes={len(self.derived_key)}, "
            f"duration_ms={self.duration_ms}, memory_kib={self.memory_kib}, "
            f"iterations={self.iterations}, parallelism={self.parallelism})"
        )


class KeyDerivationManager:
    """Manages the persisted 16-byte Argon2id salt and derives 256-bit SQLCipher keys."""

    MEMORY_KIB = 32_768
    ITERATIONS = 3
    PARALLELISM = 1
    HASH_LENGTH_BYTES = 32
    SALT_LENGTH_BYTES = 16

    def __init__(self, data_dir: Path) -> None:
        self._data_dir = Path(data_dir)
        self._salt_path = self._data_dir / SALT_FILENAME

    @property
    def salt_path(self) -> Path:
        return self._salt_path

    def has_salt(self) -> bool:
        return self.get_salt() is not None

    def get_salt(self) -> bytes | None:
        if not self._salt_path.exists():
            return None
        try:
            encoded = self._salt_path.read_text(encoding="utf-8").strip()
            if not encoded:
                return None
            decoded = base64.b64decode(encoded, validate=True)
            if len(decoded) == self.SALT_LENGTH_BYTES:
                return decoded
            return None
        except (OSError, ValueError):
            return None

    def generate_and_store_salt(self) -> bytes:
        self._data_dir.mkdir(parents=True, exist_ok=True)
        restrict_path_permissions(self._data_dir, is_dir=True)
        salt = self.generate_random_salt()
        encoded = base64.b64encode(salt).decode("ascii")
        self._salt_path.write_text(encoded, encoding="utf-8")
        restrict_path_permissions(self._salt_path, is_dir=False)
        return salt

    def clear_salt(self) -> None:
        try:
            if self._salt_path.exists():
                self._salt_path.unlink()
        except OSError:
            pass

    def derive_new_vault_key(self, passphrase: bytearray) -> KeyDerivationResult:
        salt = self.generate_and_store_salt()
        return self.derive_key_with_salt(passphrase, salt)

    def derive_existing_vault_key(self, passphrase: bytearray) -> KeyDerivationResult:
        salt = self.get_salt()
        if salt is None:
            raise RuntimeError("No Argon2id salt found. Create a vault first.")
        return self.derive_key_with_salt(passphrase, salt)

    @classmethod
    def generate_random_salt(cls) -> bytes:
        return os.urandom(cls.SALT_LENGTH_BYTES)

    @classmethod
    def derive_key_with_salt(
        cls,
        passphrase: bytearray | bytes,
        salt: bytes,
        memory_kib: int = MEMORY_KIB,
        iterations: int = ITERATIONS,
        parallelism: int = PARALLELISM,
        hash_length_bytes: int = HASH_LENGTH_BYTES,
    ) -> KeyDerivationResult:
        if not passphrase:
            raise ValueError("Passphrase must not be empty.")
        if len(salt) != cls.SALT_LENGTH_BYTES:
            raise ValueError(f"Salt must be exactly {cls.SALT_LENGTH_BYTES} bytes (got {len(salt)}).")

        start = time.perf_counter()
        raw_key = hash_secret_raw(
            secret=bytes(passphrase),
            salt=salt,
            time_cost=iterations,
            memory_cost=memory_kib,
            parallelism=parallelism,
            hash_len=hash_length_bytes,
            type=Type.ID,
            version=19,  # Argon2 v1.3 (0x13)
        )
        duration_ms = int((time.perf_counter() - start) * 1000)

        return KeyDerivationResult(
            derived_key=bytearray(raw_key),
            duration_ms=duration_ms,
            memory_kib=memory_kib,
            iterations=iterations,
            parallelism=parallelism,
        )
