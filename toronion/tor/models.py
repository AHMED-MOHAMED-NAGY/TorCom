"""Tor lifecycle state models and P2P message payloads."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum

from toronion.config import UNKNOWN_PEER_ID


class TorStatusKind(str, Enum):
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    BOOTSTRAPPING = "BOOTSTRAPPING"
    READY = "READY"
    ERROR = "ERROR"


@dataclass(frozen=True, slots=True)
class TorState:
    """Reactive lifecycle state of the managed Tor daemon."""

    kind: TorStatusKind = TorStatusKind.STOPPED
    progress: int = 0
    summary: str = "Stopped"
    error_message: str = ""

    @property
    def is_ready(self) -> bool:
        return self.kind == TorStatusKind.READY

    @property
    def is_running(self) -> bool:
        return self.kind in (
            TorStatusKind.STARTING,
            TorStatusKind.BOOTSTRAPPING,
            TorStatusKind.READY,
        )


@dataclass(frozen=True, slots=True)
class AddOnionResult:
    """Result returned by Tor's ADD_ONION Control Port command (private key redacted in repr)."""

    service_id: str
    onion_address: str
    private_key: str | None = None

    def __repr__(self) -> str:
        return (
            f"AddOnionResult(service_id={self.service_id!r}, "
            f"onion_address={self.onion_address!r}, private_key='[REDACTED]')"
        )


@dataclass(frozen=True, slots=True)
class IncomingP2PMessage:
    """Incoming UTF-8 message received on the local Tor Onion Service TCP listener."""

    content: str
    received_at: int = field(default_factory=lambda: int(time.time() * 1000))
    peer_hint: str = UNKNOWN_PEER_ID
    already_persisted: bool = False
