"""Unit tests for Argon2id KDF and RAM wiping."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from toronion.data.kdf import KeyDerivationManager, wipe_bytearray


class TestKeyDerivationManager(unittest.TestCase):
    def test_deterministic_256bit_key_and_wipe(self) -> None:
        salt = b"0123456789abcdef"
        pw = bytearray(b"correct-horse-battery-staple")

        r1 = KeyDerivationManager.derive_key_with_salt(pw, salt)
        r2 = KeyDerivationManager.derive_key_with_salt(pw, salt)

        self.assertEqual(len(r1.derived_key), 32)
        self.assertEqual(bytes(r1.derived_key), bytes(r2.derived_key))
        self.assertEqual(r1.memory_kib, 32_768)
        self.assertEqual(r1.iterations, 3)
        self.assertEqual(r1.parallelism, 1)

        r1.wipe()
        self.assertEqual(bytes(r1.derived_key), b"\x00" * 32)
        wipe_bytearray(pw)
        self.assertEqual(bytes(pw), b"\x00" * len(pw))

    def test_different_salts_produce_different_keys(self) -> None:
        pw = bytearray(b"same-passphrase")
        r1 = KeyDerivationManager.derive_key_with_salt(pw, b"aaaaaaaaaaaaaaaa")
        r2 = KeyDerivationManager.derive_key_with_salt(pw, b"bbbbbbbbbbbbbbbb")
        self.assertNotEqual(bytes(r1.derived_key), bytes(r2.derived_key))
        r1.wipe()
        r2.wipe()

    def test_salt_persistence_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = KeyDerivationManager(Path(tmp))
            self.assertFalse(mgr.has_salt())
            salt = mgr.generate_and_store_salt()
            self.assertTrue(mgr.has_salt())
            self.assertEqual(mgr.get_salt(), salt)
            mgr.clear_salt()
            self.assertFalse(mgr.has_salt())


if __name__ == "__main__":
    unittest.main()
