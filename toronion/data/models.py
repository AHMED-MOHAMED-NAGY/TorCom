"""Data models matching the Android TorOnion SQLCipher schema plus Store-and-Forward fields."""

from __future__ import annotations

import time
from dataclasses import dataclass, field


class MessageStatus:
    """Message delivery states (Month 2 + Store-and-Forward PENDING queue)."""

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
    id: int = 1

    def __repr__(self) -> str:
        return (
            f"Identity(id={self.id}, onion_address={self.onion_address!r}, "
            f"onion_private_key='[REDACTED]', created_at={self.created_at})"
        )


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
