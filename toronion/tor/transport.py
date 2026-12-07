"""Month 2 + Month 3 P2P-over-Tor Transport (`TOV1|` E2EE + RFC 1928/1929 SOCKS5).

100% wire-compatible with Android's Month 3 `TorP2PTransport.kt` and `TorSocks5Client.kt`:
- Custom RFC 1928 + RFC 1929 (`IsolateSOCKSAuth`) + Tor v3 `ExtendedErrors` (`0xF0–0xF7`) SOCKS5 client.
- Single-socket 3-message `Noise_XX` handshake (`HS1 -> HS2 -> HS3 -> HS_OK`).
- Framed Double Ratchet encrypted messages (`MSG -> ACK`) with UUID-based idempotency.
- Preserves Month 2 legacy plain UTF-8 fallback for Self-Ping tests.
"""

from __future__ import annotations

import logging
import socket
import struct
import threading
import time
from collections.abc import Callable

from toronion.config import DEFAULT_ONION_VIRTUAL_PORT, MAX_MESSAGE_CHARS
from toronion.crypto.double_ratchet import RatchetEnvelope
from toronion.crypto.primitives import CryptoPrimitives
from toronion.crypto.session_manager import E2EESessionManager
from toronion.data.kdf import wipe_bytearray
from toronion.data.models import MessageStatus
from toronion.data.vault import VaultRepository
from toronion.tor.models import IncomingP2PMessage
from toronion.tor.wire_protocol import (
    AckFrame,
    ErrFrame,
    Hs1Frame,
    Hs2Frame,
    Hs3Frame,
    HsOkFrame,
    MsgFrame,
    P2PWireProtocol,
    WireFrame,
    WireProtocolException,
    normalize_onion_address,
)

logger = logging.getLogger(__name__)


class TorSocks5Exception(OSError):
    """Structured RFC 1928 / Tor v3 ExtendedErrors SOCKS5 connection exception."""

    def __init__(self, reply_code: int, friendly_message: str, is_stale_descriptor_likely: bool) -> None:
        super().__init__(friendly_message)
        self.reply_code = reply_code
        self.friendly_message = friendly_message
        self.is_stale_descriptor_likely = is_stale_descriptor_likely


def map_socks5_reply_code(reply_code: int) -> TorSocks5Exception:
    code = reply_code & 0xFF
    mapping: dict[int, tuple[str, bool]] = {
        0x01: ("Tor general SOCKS failure (0x01) — retrying on fresh circuit", True),
        0x02: ("Tor connection not allowed by ruleset (0x02)", False),
        0x03: ("Tor network unreachable (0x03)", False),
        0x04: ("Tor host unreachable (0x04) — peer may be offline or restarting", True),
        0x05: ("Peer refused P2P connection (0x05)", False),
        0x06: ("Tor circuit timed out / TTL expired (0x06)", True),
        0x07: ("SOCKS5 command not supported (0x07)", False),
        0x08: ("SOCKS5 address type not supported (0x08)", False),
        0xF0: ("Peer onion descriptor not found — peer offline (0xF0)", True),
        0xF1: ("Peer onion descriptor invalid (0xF1)", False),
        0xF2: ("Peer introduction failed — peer restarted / stale descriptor (0xF2)", True),
        0xF3: ("Onion service rendezvous failed (0xF3)", True),
        0xF4: ("Onion service requires client authorization (0xF4)", False),
        0xF5: ("Onion service rejected client authorization (0xF5)", False),
        0xF6: ("Invalid Tor v3 .onion address (0xF6)", False),
        0xF7: ("Peer introduction point timed out — refreshing descriptor (0xF7)", True),
    }
    msg, stale = mapping.get(code, (f"Tor SOCKS5 error (0x{code:02X})", False))
    return TorSocks5Exception(code, msg, stale)


def dial_tor_socks5(
    socks_port: int,
    target_onion: str,
    target_port: int = DEFAULT_ONION_VIRTUAL_PORT,
    attempt_tag: str | None = None,
    connect_timeout: float = 25.0,
    io_timeout: float = 20.0,
) -> socket.socket:
    """Open a Tor-routed TCP stream via `127.0.0.1:<socks_port>` with ATYP=0x03 & IsolateSOCKSAuth."""
    normalized = normalize_onion_address(target_onion)
    if not normalized:
        raise ValueError(f"Only valid .onion hostnames are allowed: {target_onion}")

    host_bytes = normalized.encode("ascii")
    if len(host_bytes) > 255:
        raise ValueError("Target .onion hostname exceeds SOCKS5 255-byte limit.")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        sock.connect(("127.0.0.1", socks_port))
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(connect_timeout)

        # 1. Method selection: offer RFC 1929 User/Pass (0x02) for IsolateSOCKSAuth + No-Auth (0x00)
        sock.sendall(b"\x05\x02\x02\x00")
        method_reply = _recv_exact(sock, 2, "method selection")
        if method_reply[0] != 0x05:
            raise TorSocks5Exception(-1, f"Unexpected SOCKS version: 0x{method_reply[0]:02x}", False)

        selected = method_reply[1]
        if selected == 0x02:
            raw_tag = attempt_tag or str(time.time_ns())
            clean_tag = "".join(ch for ch in raw_tag if 33 <= ord(ch) <= 126) or str(time.time_ns())
            user = f"to-{clean_tag}"[:255].encode("ascii")
            pwd = b"1"
            sock.sendall(bytes([0x01, len(user)]) + user + bytes([len(pwd)]) + pwd)
            auth_reply = _recv_exact(sock, 2, "RFC 1929 auth reply")
            if auth_reply[0] != 0x01 or auth_reply[1] != 0x00:
                raise TorSocks5Exception(auth_reply[1], "Tor SOCKS5 isolation auth failed", False)
        elif selected == 0x00:
            pass
        else:
            raise TorSocks5Exception(selected, f"Tor SOCKS5 rejected auth methods (0x{selected:02x})", False)

        # 2. SOCKS5 CONNECT with ATYP=0x03 (DOMAINNAME -> zero local DNS leaks)
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", target_port)
        sock.sendall(req)

        # 3. CONNECT reply header
        resp_hdr = _recv_exact(sock, 4, "CONNECT reply header")
        ver, rep, _rsv, atyp = resp_hdr
        if ver != 0x05:
            raise TorSocks5Exception(-1, f"Invalid SOCKS5 CONNECT reply version: 0x{ver:02x}", False)
        if rep != 0x00:
            raise map_socks5_reply_code(rep)

        # 4. Drain BND.ADDR + BND.PORT completely
        if atyp == 0x01:
            _recv_exact(sock, 4 + 2, "IPv4 bind address")
        elif atyp == 0x03:
            addr_len = _recv_exact(sock, 1, "domain bind length")[0]
            _recv_exact(sock, addr_len + 2, "domain bind address")
        elif atyp == 0x04:
            _recv_exact(sock, 16 + 2, "IPv6 bind address")
        else:
            raise TorSocks5Exception(-1, f"Unsupported SOCKS5 reply ATYP: 0x{atyp:02x}", False)

        sock.settimeout(io_timeout)
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _recv_exact(sock: socket.socket, n: int, phase: str) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise TorSocks5Exception(-1, f"Tor closed SOCKS5 connection unexpectedly during {phase}", True)
        buf.extend(chunk)
    return bytes(buf)


def build_ciphertext_preview(envelope_b64: str) -> str:
    return envelope_b64 if len(envelope_b64) <= 24 else f"{envelope_b64[:24]}..."


class TorP2PTransport:
    """Loopback TCP listener + SOCKS5 TCP sender supporting TOV1| E2EE & legacy UTF-8."""

    SERVER_BACKLOG = 50
    SOCKS_CONNECT_TIMEOUT_S = 25.0
    SOCKET_IO_TIMEOUT_S = 20.0

    def __init__(
        self,
        on_incoming: Callable[[IncomingP2PMessage], None],
        on_log: Callable[[str], None],
        vault_repo: VaultRepository | None = None,
        e2ee_manager: E2EESessionManager | None = None,
        socket_connector: Callable[[str, int, int, str | None], socket.socket] | None = None,
    ) -> None:
        self._on_incoming = on_incoming
        self._on_log = on_log
        self._vault = vault_repo
        self._e2ee = e2ee_manager
        self._connector = socket_connector or self._default_connector

        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._local_port: int | None = None
        self._lock = threading.Lock()
        self._peer_locks_guard = threading.Lock()
        self._peer_locks: dict[str, threading.Lock] = {}

    @staticmethod
    def _default_connector(
        target_onion: str, target_port: int, socks_port: int, attempt_tag: str | None
    ) -> socket.socket:
        return dial_tor_socks5(
            socks_port=socks_port,
            target_onion=target_onion,
            target_port=target_port,
            attempt_tag=attempt_tag,
            connect_timeout=TorP2PTransport.SOCKS_CONNECT_TIMEOUT_S,
            io_timeout=TorP2PTransport.SOCKET_IO_TIMEOUT_S,
        )

    def _get_peer_lock(self, peer_onion: str) -> threading.Lock:
        with self._peer_locks_guard:
            lock = self._peer_locks.get(peer_onion)
            if lock is None:
                lock = threading.Lock()
                self._peer_locks[peer_onion] = lock
            return lock

    @property
    def local_port(self) -> int | None:
        with self._lock:
            return self._local_port

    def start_server(self) -> int:
        self.stop_server()

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(self.SERVER_BACKLOG)
        sock.settimeout(1.0)
        bound_port = int(sock.getsockname()[1])

        with self._lock:
            self._server_sock = sock
            self._local_port = bound_port
            self._stop_event.clear()

        self._on_log(f"P2P TCP listener bound on 127.0.0.1:{bound_port}")
        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            args=(sock,),
            name="tor-p2p-accept",
            daemon=True,
        )
        self._accept_thread.start()
        return bound_port

    def stop_server(self) -> None:
        self._stop_event.set()
        with self._lock:
            sock = self._server_sock
            self._server_sock = None
            self._local_port = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=2.0)
        self._accept_thread = None

    # -------------------------------------------------------------------------
    # Month 3 Outbound: Single-Socket Noise_XX Handshake & Framed E2EE MSG
    # -------------------------------------------------------------------------

    def perform_noise_handshake(
        self,
        peer_onion: str,
        socks_port: int,
        local_onion: str,
        target_port: int = DEFAULT_ONION_VIRTUAL_PORT,
        attempt_tag: str | None = None,
    ) -> str:
        """Run HS1 -> HS2 -> HS3 -> HS_OK over one Tor SOCKS5 socket and return safety_number."""
        if self._e2ee is None or self._vault is None or not self._vault.is_unlocked:
            raise RuntimeError("E2EESessionManager or unlocked Vault is not available.")

        target = normalize_onion_address(peer_onion)
        sender = normalize_onion_address(local_onion)
        if not target:
            raise ValueError("Invalid peer .onion address.")
        if not sender:
            raise RuntimeError("Local Tor v3 .onion identity is not ready.")

        initiator_committed = False
        try:
            msg1_bytes = self._e2ee.initiate_handshake(target)
            hs1 = Hs1Frame(sender_onion=sender, msg1_b64=CryptoPrimitives.to_base64(msg1_bytes))
            self._on_log(f"Starting Noise_XX handshake with {target}...")

            sock = self._connector(target, target_port, socks_port, attempt_tag)
            try:
                sock.settimeout(self.SOCKET_IO_TIMEOUT_S)

                # 1. Send HS1
                sock.sendall(P2PWireProtocol.encode_line(hs1))

                # 2. Read HS2
                hs2_line = P2PWireProtocol.read_bounded_line(sock)
                if hs2_line is None:
                    raise OSError("Peer closed connection before sending HS2.")
                hs2 = P2PWireProtocol.decode(hs2_line)
                if isinstance(hs2, ErrFrame):
                    raise OSError(f"Peer rejected handshake (HS1): {hs2.error_code}")
                if not isinstance(hs2, Hs2Frame):
                    raise WireProtocolException(f"Expected TOV1|HS2 frame, got: {hs2!r}")

                # 3. Complete initiator handshake & commit Double Ratchet session
                msg3_bytes, safety_number = self._e2ee.complete_initiator_handshake(
                    peer_onion=target,
                    message2=CryptoPrimitives.from_base64(hs2.msg2_b64),
                )
                initiator_committed = True

                # 4. Send HS3
                hs3 = Hs3Frame(msg3_b64=CryptoPrimitives.to_base64(msg3_bytes))
                sock.sendall(P2PWireProtocol.encode_line(hs3))

                # 5. Read HS_OK
                ok_line = P2PWireProtocol.read_bounded_line(sock)
                if ok_line is None:
                    raise OSError("Peer closed connection before sending HS_OK.")
                ok_frame = P2PWireProtocol.decode(ok_line)
                if isinstance(ok_frame, ErrFrame):
                    raise OSError(f"Peer rejected handshake (HS3): {ok_frame.error_code}")
                if not isinstance(ok_frame, HsOkFrame):
                    raise WireProtocolException(f"Expected TOV1|HS_OK frame, got: {ok_frame!r}")
                if ok_frame.safety_number != safety_number:
                    raise OSError("Handshake safety number mismatch between peers.")

                self._on_log(
                    f"Noise_XX handshake complete with {target} (Safety: {safety_number[:11]}...)"
                )
                return safety_number
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
        except Exception as exc:
            if initiator_committed and self._e2ee is not None:
                try:
                    self._e2ee.delete_session(target)
                except Exception:
                    pass
            self._on_log(f"Noise_XX handshake failed ({target}): {exc}")
            raise

    def send_encrypted_message_frame(
        self,
        peer_onion: str,
        frame: MsgFrame,
        socks_port: int,
        target_port: int = DEFAULT_ONION_VIRTUAL_PORT,
        attempt_tag: str | None = None,
    ) -> None:
        """Send a `TOV1|MSG|...` frame over Tor SOCKS5 and await matching `TOV1|ACK|<uuid>`."""
        target = normalize_onion_address(peer_onion)
        if not target:
            raise ValueError("Invalid peer .onion address.")

        encoded_line = P2PWireProtocol.encode_line(frame)
        sock = self._connector(target, target_port, socks_port, attempt_tag)
        try:
            sock.settimeout(self.SOCKET_IO_TIMEOUT_S)
            sock.sendall(encoded_line)

            reply_line = P2PWireProtocol.read_bounded_line(sock)
            if reply_line is None:
                raise OSError("Peer closed connection before sending ACK.")
            reply = P2PWireProtocol.decode(reply_line)
            if isinstance(reply, AckFrame):
                if reply.message_uuid != frame.message_uuid:
                    raise WireProtocolException(
                        f"ACK UUID mismatch: expected {frame.message_uuid}, got {reply.message_uuid}"
                    )
                self._on_log(f"E2EE MSG delivered & ACKed ({frame.message_uuid[:8]}) -> {target}")
                return
            if isinstance(reply, ErrFrame):
                raise OSError(f"Peer returned error: {reply.error_code}")
            raise WireProtocolException(f"Unexpected reply to MSG: {reply!r}")
        finally:
            try:
                sock.close()
            except OSError:
                pass

    # -------------------------------------------------------------------------
    # Legacy Month 2 Plain UTF-8 Send (Self-Ping Compatibility)
    # -------------------------------------------------------------------------

    def send_message(
        self,
        target_onion: str,
        text: str,
        socks_port: int | None,
        target_port: int = DEFAULT_ONION_VIRTUAL_PORT,
    ) -> None:
        normalized = normalize_onion_address(target_onion)
        if not normalized:
            raise ValueError("Target address must be a valid .onion address (clearnet rejected).")
        if not socks_port:
            raise RuntimeError("Tor SOCKS5 proxy is not ready yet.")

        sanitized = text.replace("\r", " ").replace("\n", " ").strip()
        if not sanitized:
            raise ValueError("Message text cannot be empty.")

        self._on_log(f"Dialing {normalized}:{target_port} via SOCKS5 127.0.0.1:{socks_port}...")
        sock = self._connector(normalized, target_port, socks_port, f"ping-{time.time_ns()}")
        try:
            sock.sendall((sanitized + "\n").encode("utf-8"))
            self._on_log(f"P2P message delivered to {normalized}")
        finally:
            try:
                sock.close()
            except OSError:
                pass

    # -------------------------------------------------------------------------
    # Inbound Socket Handler (`TOV1|` E2EE + Legacy Plain UTF-8 Fallback)
    # -------------------------------------------------------------------------

    def _accept_loop(self, server_sock: socket.socket) -> None:
        while not self._stop_event.is_set():
            try:
                client_sock, _addr = server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_client,
                args=(client_sock,),
                name="tor-p2p-client",
                daemon=True,
            ).start()

    def _handle_client(self, client_sock: socket.socket) -> None:
        try:
            client_sock.settimeout(self.SOCKET_IO_TIMEOUT_S)
            first_line = P2PWireProtocol.read_bounded_line(client_sock)
            if first_line is None:
                return

            try:
                decoded = P2PWireProtocol.decode(first_line)
            except WireProtocolException as exc:
                self._on_log(f"Rejected malformed TOV1 frame: {exc}")
                self._write_frame_quietly(client_sock, ErrFrame("MALFORMED_FRAME"))
                return

            if isinstance(decoded, Hs1Frame):
                self._handle_incoming_handshake(decoded, client_sock)
            elif isinstance(decoded, MsgFrame):
                self._handle_incoming_encrypted_message(decoded, client_sock)
            elif decoded is None:
                self._handle_legacy_plain_lines(first_line, client_sock)
            else:
                self._write_frame_quietly(client_sock, ErrFrame("UNEXPECTED_FRAME"))
        except WireProtocolException as exc:
            self._on_log(f"Rejected oversized/malformed incoming line: {exc}")
        except OSError as exc:
            logger.debug("Incoming P2P TCP client closed: %s", exc)
        finally:
            try:
                client_sock.close()
            except OSError:
                pass

    def _handle_incoming_handshake(self, hs1: Hs1Frame, sock: socket.socket) -> None:
        if self._e2ee is None or self._vault is None or not self._vault.is_unlocked:
            self._write_frame_quietly(sock, ErrFrame("VAULT_LOCKED"))
            return

        with self._get_peer_lock(hs1.sender_onion):
            try:
                msg1_bytes = CryptoPrimitives.from_base64(hs1.msg1_b64)
                msg2_bytes = self._e2ee.respond_to_handshake_message_1(hs1.sender_onion, msg1_bytes)
                sock.sendall(P2PWireProtocol.encode_line(Hs2Frame(CryptoPrimitives.to_base64(msg2_bytes))))

                hs3_line = P2PWireProtocol.read_bounded_line(sock)
                if hs3_line is None:
                    raise OSError("Initiator closed connection before HS3.")
                hs3 = P2PWireProtocol.decode(hs3_line)
                if not isinstance(hs3, Hs3Frame):
                    raise WireProtocolException("Expected TOV1|HS3 frame.")

                safety_number = self._e2ee.complete_responder_handshake(
                    peer_onion=hs1.sender_onion,
                    message3=CryptoPrimitives.from_base64(hs3.msg3_b64),
                )
                self._ensure_contact_exists(hs1.sender_onion)
                sock.sendall(P2PWireProtocol.encode_line(HsOkFrame(safety_number)))
                self._on_log(
                    f"Noise_XX responder handshake complete for {hs1.sender_onion} "
                    f"(Safety: {safety_number[:11]}...)"
                )
            except Exception as exc:
                self._on_log(f"Responder Noise_XX handshake failed ({hs1.sender_onion}): {exc}")
                self._write_frame_quietly(sock, ErrFrame("HANDSHAKE_FAILED"))

    def _handle_incoming_encrypted_message(self, msg: MsgFrame, sock: socket.socket) -> None:
        if self._e2ee is None or self._vault is None or not self._vault.is_unlocked:
            self._write_frame_quietly(sock, ErrFrame("VAULT_LOCKED"))
            return

        with self._get_peer_lock(msg.sender_onion):
            try:
                existing = self._vault.find_message_by_uuid(msg.message_uuid)
                if existing is not None:
                    sock.sendall(P2PWireProtocol.encode_line(AckFrame(msg.message_uuid)))
                    self._on_log(
                        f"Duplicate E2EE MSG ({msg.message_uuid[:8]}) from {msg.sender_onion} -> re-ACKed."
                    )
                    return

                env_bytes = CryptoPrimitives.from_base64(msg.envelope_b64)
                envelope = RatchetEnvelope.from_bytes(env_bytes)
                pt_buf = self._e2ee.decrypt_message(msg.sender_onion, envelope)
                try:
                    plaintext = bytes(pt_buf).decode("utf-8", errors="replace")
                finally:
                    wipe_bytearray(pt_buf)

                self._ensure_contact_exists(msg.sender_onion)
                preview = build_ciphertext_preview(msg.envelope_b64)
                self._vault.insert_message(
                    peer_onion_address=msg.sender_onion,
                    content=plaintext,
                    is_outgoing=False,
                    status=MessageStatus.RECEIVED,
                    timestamp=msg.timestamp_ms,
                    message_uuid=msg.message_uuid,
                    ciphertext_preview=preview,
                    ratchet_number=envelope.message_number,
                )

                sock.sendall(P2PWireProtocol.encode_line(AckFrame(msg.message_uuid)))
                self._on_log(
                    f"E2EE MSG decrypted (N={envelope.message_number}, uuid={msg.message_uuid[:8]}) "
                    f"from {msg.sender_onion}"
                )
                self._on_incoming(
                    IncomingP2PMessage(
                        content=plaintext,
                        received_at=msg.timestamp_ms,
                        peer_hint=msg.sender_onion,
                        already_persisted=True,
                    )
                )
            except Exception as exc:
                self._on_log(f"Failed to decrypt incoming E2EE MSG from {msg.sender_onion}: {exc}")
                self._write_frame_quietly(sock, ErrFrame("DECRYPT_FAILED"))

    def _handle_legacy_plain_lines(self, first_line: str, sock: socket.socket) -> None:
        line: str | None = first_line
        while line is not None and not self._stop_event.is_set():
            trimmed = line.strip()[:MAX_MESSAGE_CHARS]
            if trimmed:
                self._on_log(f"P2P received ({len(trimmed)} chars) on local Onion TCP listener.")
                self._on_incoming(IncomingP2PMessage(content=trimmed))
            line = P2PWireProtocol.read_bounded_line(sock)

    def _ensure_contact_exists(self, peer_onion: str) -> None:
        if self._vault is not None and self._vault.is_unlocked:
            if self._vault.get_contact(peer_onion) is None:
                self._vault.save_contact(onion_address=peer_onion, alias=peer_onion[:12])

    @staticmethod
    def _write_frame_quietly(sock: socket.socket, frame: WireFrame) -> None:
        try:
            sock.sendall(P2PWireProtocol.encode_line(frame))
        except Exception:
            pass
