"""Month 3 `TOV1|` P2P Wire Protocol matching Android `P2PWireProtocol.kt` byte-for-byte.

Frame formats (pipe-delimited, newline-terminated, max 65,536 bytes):
- `TOV1|HS1|<senderOnion>|<msg1B64>`
- `TOV1|HS2|<msg2B64>`
- `TOV1|HS3|<msg3B64>`
- `TOV1|HS_OK|<safetyNumber>`
- `TOV1|MSG|<uuid>|<senderOnion>|<timestampMs>|<envB64>`
- `TOV1|ACK|<uuid>`
- `TOV1|ERR|<errorCode>`
"""

from __future__ import annotations

import base64
import socket
from dataclasses import dataclass


class WireProtocolException(Exception):
    """Raised when a TOV1| frame is malformed, oversized, or fails validation."""


@dataclass(frozen=True, slots=True)
class Hs1Frame:
    sender_onion: str
    msg1_b64: str


@dataclass(frozen=True, slots=True)
class Hs2Frame:
    msg2_b64: str


@dataclass(frozen=True, slots=True)
class Hs3Frame:
    msg3_b64: str


@dataclass(frozen=True, slots=True)
class HsOkFrame:
    safety_number: str


@dataclass(frozen=True, slots=True)
class MsgFrame:
    message_uuid: str
    sender_onion: str
    timestamp_ms: int
    envelope_b64: str


@dataclass(frozen=True, slots=True)
class AckFrame:
    message_uuid: str


@dataclass(frozen=True, slots=True)
class ErrFrame:
    error_code: str


WireFrame = Hs1Frame | Hs2Frame | Hs3Frame | HsOkFrame | MsgFrame | AckFrame | ErrFrame


def normalize_onion_address(raw: str) -> str | None:
    """Normalize and validate a Tor `.onion` address, rejecting clearnet hosts."""
    cleaned = raw.strip()
    for prefix in ("http://", "https://"):
        if cleaned.lower().startswith(prefix):
            cleaned = cleaned[len(prefix) :]
            break
    cleaned = cleaned.split("/", 1)[0].split(":", 1)[0].lower()
    if not cleaned.endswith(".onion"):
        return None
    host_part = cleaned[: -len(".onion")]
    if len(host_part) < 16:
        return None
    if not all(("a" <= ch <= "z") or ("2" <= ch <= "7") for ch in host_part):
        return None
    return cleaned


class P2PWireProtocol:
    """Encoder, decoder, and DoS-safe 64 KB bounded line reader for `TOV1|` frames."""

    VERSION_PREFIX = "TOV1"
    HEADER_PREFIX = "TOV1|"
    MAX_FRAME_BYTES = 65_536

    @classmethod
    def encode(cls, frame: WireFrame) -> str:
        if isinstance(frame, Hs1Frame):
            onion = cls._require_valid_onion(frame.sender_onion, "senderOnion")
            b64 = cls._require_valid_base64(frame.msg1_b64, "msg1Base64")
            encoded = f"{cls.VERSION_PREFIX}|HS1|{onion}|{b64}"
        elif isinstance(frame, Hs2Frame):
            b64 = cls._require_valid_base64(frame.msg2_b64, "msg2Base64")
            encoded = f"{cls.VERSION_PREFIX}|HS2|{b64}"
        elif isinstance(frame, Hs3Frame):
            b64 = cls._require_valid_base64(frame.msg3_b64, "msg3Base64")
            encoded = f"{cls.VERSION_PREFIX}|HS3|{b64}"
        elif isinstance(frame, HsOkFrame):
            fp = cls._require_safe_token(frame.safety_number, "safetyNumber")
            encoded = f"{cls.VERSION_PREFIX}|HS_OK|{fp}"
        elif isinstance(frame, MsgFrame):
            uuid = cls._require_safe_token(frame.message_uuid, "messageUuid")
            onion = cls._require_valid_onion(frame.sender_onion, "senderOnion")
            if frame.timestamp_ms < 0:
                raise WireProtocolException("timestampMs must be non-negative.")
            env_b64 = cls._require_valid_base64(frame.envelope_b64, "envelopeBase64")
            encoded = f"{cls.VERSION_PREFIX}|MSG|{uuid}|{onion}|{frame.timestamp_ms}|{env_b64}"
        elif isinstance(frame, AckFrame):
            uuid = cls._require_safe_token(frame.message_uuid, "messageUuid")
            encoded = f"{cls.VERSION_PREFIX}|ACK|{uuid}"
        elif isinstance(frame, ErrFrame):
            code = cls._require_safe_token(frame.error_code, "errorCode")
            encoded = f"{cls.VERSION_PREFIX}|ERR|{code}"
        else:
            raise WireProtocolException(f"Unsupported wire frame type: {type(frame)!r}")

        if len(encoded.encode("utf-8")) > cls.MAX_FRAME_BYTES:
            raise WireProtocolException(f"Encoded frame exceeds MAX_FRAME_BYTES ({cls.MAX_FRAME_BYTES}).")
        return encoded

    @classmethod
    def encode_line(cls, frame: WireFrame) -> bytes:
        return (cls.encode(frame) + "\n").encode("utf-8")

    @classmethod
    def decode(cls, raw_line: str) -> WireFrame | None:
        line = raw_line.rstrip("\r\n")
        if not line.startswith(cls.HEADER_PREFIX):
            return None

        byte_size = len(line.encode("utf-8"))
        if byte_size > cls.MAX_FRAME_BYTES:
            raise WireProtocolException(
                f"Incoming TOV1 frame exceeds MAX_FRAME_BYTES ({byte_size} > {cls.MAX_FRAME_BYTES})."
            )
        if "\r" in line or "\n" in line:
            raise WireProtocolException("TOV1 frame must not contain embedded line breaks.")

        parts = line.split("|")
        if len(parts) < 3:
            raise WireProtocolException(f"Malformed TOV1 frame: insufficient fields ({len(parts)}).")

        ftype = parts[1]
        if ftype == "HS1":
            cls._require_part_count(parts, 4, "HS1")
            return Hs1Frame(
                sender_onion=cls._require_valid_onion(parts[2], "senderOnion"),
                msg1_b64=cls._require_valid_base64(parts[3], "msg1Base64"),
            )
        if ftype == "HS2":
            cls._require_part_count(parts, 3, "HS2")
            return Hs2Frame(msg2_b64=cls._require_valid_base64(parts[2], "msg2Base64"))
        if ftype == "HS3":
            cls._require_part_count(parts, 3, "HS3")
            return Hs3Frame(msg3_b64=cls._require_valid_base64(parts[2], "msg3Base64"))
        if ftype == "HS_OK":
            cls._require_part_count(parts, 3, "HS_OK")
            return HsOkFrame(safety_number=cls._require_safe_token(parts[2], "safetyNumber"))
        if ftype == "MSG":
            cls._require_part_count(parts, 6, "MSG")
            try:
                ts = int(parts[4])
                if ts < 0:
                    raise ValueError
            except ValueError as exc:
                raise WireProtocolException(f"Invalid MSG timestampMs: {parts[4]!r}") from exc
            return MsgFrame(
                message_uuid=cls._require_safe_token(parts[2], "messageUuid"),
                sender_onion=cls._require_valid_onion(parts[3], "senderOnion"),
                timestamp_ms=ts,
                envelope_b64=cls._require_valid_base64(parts[5], "envelopeBase64"),
            )
        if ftype == "ACK":
            cls._require_part_count(parts, 3, "ACK")
            return AckFrame(message_uuid=cls._require_safe_token(parts[2], "messageUuid"))
        if ftype == "ERR":
            cls._require_part_count(parts, 3, "ERR")
            return ErrFrame(error_code=cls._require_safe_token(parts[2], "errorCode"))

        raise WireProtocolException(f"Unknown TOV1 frame type: {ftype!r}")

    @classmethod
    def read_bounded_line(cls, sock: socket.socket, max_bytes: int = MAX_FRAME_BYTES) -> str | None:
        """Read a single `\n`-terminated UTF-8 line capped at `max_bytes` (64 KB)."""
        buf = bytearray()
        while True:
            ch = sock.recv(1)
            if not ch:
                if not buf:
                    return None
                return buf.decode("utf-8", errors="replace").rstrip("\r")
            if ch == b"\n":
                if buf and buf[-1] == 13:  # '\r'
                    del buf[-1]
                return buf.decode("utf-8", errors="replace")
            if len(buf) >= max_bytes:
                raise WireProtocolException(f"Incoming line exceeded MAX_FRAME_BYTES ({max_bytes} bytes).")
            buf.extend(ch)

    @staticmethod
    def _require_part_count(parts: list[str], expected: int, ftype: str) -> None:
        if len(parts) != expected:
            raise WireProtocolException(
                f"Malformed TOV1|{ftype} frame: expected {expected} fields, got {len(parts)}."
            )

    @staticmethod
    def _require_safe_token(value: str, field: str) -> str:
        if not value or not value.strip() or "|" in value or "\r" in value or "\n" in value:
            raise WireProtocolException(f"Invalid TOV1 field '{field}'.")
        return value

    @classmethod
    def _require_valid_onion(cls, value: str, field: str) -> str:
        token = cls._require_safe_token(value, field)
        normalized = normalize_onion_address(token)
        if normalized is None:
            raise WireProtocolException(f"Invalid .onion address in field '{field}'.")
        return normalized

    @classmethod
    def _require_valid_base64(cls, value: str, field: str) -> str:
        token = cls._require_safe_token(value, field)
        try:
            decoded = base64.b64decode(token, validate=True)
            if not decoded:
                raise WireProtocolException(f"Empty Base64 payload in field '{field}'.")
        except Exception as exc:
            raise WireProtocolException(f"Invalid Base64 in field '{field}'.") from exc
        return token
