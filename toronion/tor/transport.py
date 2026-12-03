"""Zero-DNS-leak TCP over Tor SOCKS5 P2P Transport.

100% wire-compatible with Android's TorP2PTransport.kt (Month 2):
- Hosts a loopback-only TCP server socket (`127.0.0.1:0`) mapped by Tor's `ADD_ONION`
  virtual port 80 to receive UTF-8 newline-delimited (`\\n`) messages.
- Sends outgoing UTF-8 newline-delimited messages strictly through Tor's local SOCKS5 proxy
  using RFC 1928 ATYP=0x03 (domain name) so `.onion` hostnames are NEVER resolved by OS/ISP DNS.
- Rejects all clearnet / non-.onion destinations at the transport layer.
"""

from __future__ import annotations

import logging
import socket
import struct
import threading
from collections.abc import Callable

from toronion.config import DEFAULT_ONION_VIRTUAL_PORT, MAX_MESSAGE_CHARS
from toronion.tor.models import IncomingP2PMessage

logger = logging.getLogger(__name__)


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


def dial_tor_socks5(
    socks_port: int,
    target_onion: str,
    target_port: int = DEFAULT_ONION_VIRTUAL_PORT,
    connect_timeout: float = 45.0,
    io_timeout: float = 15.0,
) -> socket.socket:
    """Open a TCP stream to `<target_onion>:<target_port>` via local Tor SOCKS5 (ATYP=0x03).

    Guarantees ZERO local DNS resolution: the `.onion` hostname bytes are transmitted
    directly inside the SOCKS5 CONNECT request to 127.0.0.1:<socks_port>.
    """
    host_bytes = target_onion.encode("ascii")
    if len(host_bytes) > 255:
        raise ValueError("Target .onion hostname exceeds SOCKS5 255-byte limit.")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(connect_timeout)
    try:
        sock.connect(("127.0.0.1", socks_port))

        # 1. SOCKS5 greeting: VER=0x05, NMETHODS=0x01, METHOD=0x00 (No Auth)
        sock.sendall(b"\x05\x01\x00")
        greeting_resp = _recv_exact(sock, 2)
        if greeting_resp != b"\x05\x00":
            raise OSError(f"Tor SOCKS5 rejected no-auth handshake: {greeting_resp!r}")

        # 2. SOCKS5 CONNECT with ATYP=0x03 (domain name -> resolved remotely inside Tor)
        req = (
            b"\x05\x01\x00\x03"
            + bytes([len(host_bytes)])
            + host_bytes
            + struct.pack("!H", target_port)
        )
        sock.sendall(req)

        # 3. Read SOCKS5 CONNECT reply header: VER, REP, RSV, ATYP
        resp_hdr = _recv_exact(sock, 4)
        ver, rep, _rsv, atyp = resp_hdr
        if ver != 0x05:
            raise OSError(f"Invalid SOCKS5 reply version: {ver}")
        if rep != 0x00:
            raise OSError(f"Tor SOCKS5 CONNECT failed (REP=0x{rep:02x}: {_socks5_rep_text(rep)})")

        # Drain BND.ADDR + BND.PORT
        if atyp == 0x01:  # IPv4
            _recv_exact(sock, 4 + 2)
        elif atyp == 0x03:  # Domain
            addr_len = _recv_exact(sock, 1)[0]
            _recv_exact(sock, addr_len + 2)
        elif atyp == 0x04:  # IPv6
            _recv_exact(sock, 16 + 2)
        else:
            raise OSError(f"Unknown SOCKS5 ATYP in reply: 0x{atyp:02x}")

        sock.settimeout(io_timeout)
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("Unexpected EOF during SOCKS5 handshake.")
        buf.extend(chunk)
    return bytes(buf)


def _socks5_rep_text(rep: int) -> str:
    return {
        0x01: "general SOCKS server failure",
        0x02: "connection not allowed by ruleset",
        0x03: "network unreachable",
        0x04: "host unreachable (peer .onion offline or HSDir not yet propagated)",
        0x05: "connection refused",
        0x06: "TTL expired",
        0x07: "command not supported",
        0x08: "address type not supported",
    }.get(rep, "unknown SOCKS5 error")


class TorP2PTransport:
    """Loopback TCP listener + SOCKS5 TCP sender for Tor v3 P2P messaging."""

    SERVER_BACKLOG = 50
    SOCKS_CONNECT_TIMEOUT_S = 45.0
    SOCKET_IO_TIMEOUT_S = 15.0

    def __init__(
        self,
        on_incoming: Callable[[IncomingP2PMessage], None],
        on_log: Callable[[str], None],
    ) -> None:
        self._on_incoming = on_incoming
        self._on_log = on_log
        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._local_port: int | None = None
        self._lock = threading.Lock()

    @property
    def local_port(self) -> int | None:
        with self._lock:
            return self._local_port

    def start_server(self) -> int:
        """Bind loopback `127.0.0.1:0` TCP ServerSocket and accept incoming Onion connections."""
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

    def send_message(
        self,
        target_onion: str,
        text: str,
        socks_port: int | None,
        target_port: int = DEFAULT_ONION_VIRTUAL_PORT,
    ) -> None:
        """Send a UTF-8 newline-delimited message to `<target_onion>:<target_port>` via Tor SOCKS5."""
        normalized = normalize_onion_address(target_onion)
        if not normalized:
            raise ValueError("Target address must be a valid .onion address (clearnet rejected).")
        if not socks_port:
            raise RuntimeError("Tor SOCKS5 proxy is not ready yet.")

        sanitized = text.replace("\r", " ").replace("\n", " ").strip()
        if not sanitized:
            raise ValueError("Message text cannot be empty.")

        self._on_log(f"Dialing {normalized}:{target_port} via SOCKS5 127.0.0.1:{socks_port}...")
        sock = dial_tor_socks5(
            socks_port=socks_port,
            target_onion=normalized,
            target_port=target_port,
            connect_timeout=self.SOCKS_CONNECT_TIMEOUT_S,
            io_timeout=self.SOCKET_IO_TIMEOUT_S,
        )
        try:
            payload = (sanitized + "\n").encode("utf-8")
            sock.sendall(payload)
            self._on_log(f"P2P message delivered to {normalized}")
        finally:
            try:
                sock.close()
            except OSError:
                pass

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
            with client_sock.makefile("r", encoding="utf-8", errors="replace", newline="\n") as reader:
                while not self._stop_event.is_set():
                    line = reader.readline(MAX_MESSAGE_CHARS + 2)
                    if not line:
                        break
                    trimmed = line.strip()[:MAX_MESSAGE_CHARS]
                    if not trimmed:
                        continue
                    self._on_log(f"P2P received ({len(trimmed)} chars) on local Onion TCP listener.")
                    self._on_incoming(IncomingP2PMessage(content=trimmed))
        except OSError as exc:
            logger.debug("Incoming P2P TCP client closed: %s", exc)
        finally:
            try:
                client_sock.close()
            except OSError:
                pass
