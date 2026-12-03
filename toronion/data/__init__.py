"""Zero-knowledge local storage layer (Argon2id KDF + SQLCipher AES-256 Vault)."""

from .kdf import KeyDerivationManager, KeyDerivationResult, wipe_bytearray
from .models import Contact, Identity, Message, MessageStatus
from .vault import InvalidPassphraseError, VaultAuthResult, VaultError, VaultRepository

__all__ = [
    "Contact",
    "Identity",
    "InvalidPassphraseError",
    "KeyDerivationManager",
    "KeyDerivationResult",
    "Message",
    "MessageStatus",
    "VaultAuthResult",
    "VaultError",
    "VaultRepository",
    "wipe_bytearray",
]
