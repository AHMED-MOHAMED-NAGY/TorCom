"""Data models matching the Android Month 3 SQLCipher schema (identities, crypto, ratchet, queue)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field


class MessageStatus:
    """Message delivery states (Month 2 + Month 3 E2EE Store-and-Forward)."""

    PENDING = "PENDING"
    SENDING = "SENDING"
    SENT = "SENT"
    DELIVERED = "DELIVERED"
    RECEIVED = "RECEIVED"
    FAILED = "FAILED"


@dataclass(slots=True)
class Identity:
    """Local Tor v3 Ed25519 Onion Service identity persisted in SQLCipher."""

    onion_address: str
    onion_private_key: str
    created_at: int = field(default_factory=lambda: int(time.time() * 1000))
    display_name: str = "Anonymous"
    id: int = 1

    def __repr__(self) -> str:
        return (
            f"Identity(id={self.id}, onion_address={self.onion_address!r}, "
            f"onion_private_key='[REDACTED]', display_name={self.display_name!r})"
        )


@dataclass(slots=True)
class CryptoIdentity:
    """Local static X25519 Noise_XX identity persisted in SQLCipher."""

    static_private_key_b64: str
    static_public_key_b64: str
    created_at: int = field(default_factory=lambda: int(time.time() * 1000))
    id: int = 1


@dataclass(slots=True)
class RatchetSessionRecord:
    """Persisted per-peer Signal Double Ratchet state in SQLCipher."""

    peer_onion_address: str
    peer_static_public_key_b64: str
    safety_number: str
    dh_self_private_b64: str
    dh_self_public_b64: str
    dh_remote_public_b64: str | None
    root_key_b64: str
    send_chain_key_b64: str | None
    recv_chain_key_b64: str | None
    send_count: int
    recv_count: int
    previous_send_count: int
    updated_at: int


@dataclass(slots=True)
class SkippedKeyRecord:
    """Persisted skipped Double Ratchet message key for out-of-order Tor delivery."""

    peer_onion_address: str
    dh_public_key_b64: str
    message_number: int
    message_key_b64: str
    created_at: int


@dataclass(slots=True)
class PendingQueueItem:
    """Store-and-Forward pending queue entry with cached E2EE ciphertext envelope."""

    message_uuid: str
    message_local_id: int
    peer_onion_address: str
    plaintext_content: str
    encrypted_envelope_b64: str | None = None
    retry_count: int = 0
    next_retry_at: int = 0
    last_error: str | None = None
    created_at: int = field(default_factory=lambda: int(time.time() * 1000))


@dataclass(slots=True)
class Contact:
    """Decentralized P2P contact identified solely by their Tor v3 .onion address."""

    onion_address: str
    alias: str
    added_at: int = field(default_factory=lambda: int(time.time() * 1000))
    last_message_preview: str = ""
    last_message_at: int = 0
    unread_count: int = 0
    pending_count: int = 0
    has_e2ee_session: bool = False


@dataclass(slots=True)
class Message:
    """Local encrypted message record."""

    id: int
    peer_onion_address: str
    content: str
    timestamp: int
    is_outgoing: bool
    status: str = MessageStatus.SENT
    retry_count: int = 0
    next_retry_at: int = 0
    message_uuid: str | None = None
    ciphertext_preview: str | None = None
    ratchet_number: int | None = None
