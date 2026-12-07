"""Pure-Python Tor Control Port client & dynamic v3 ADD_ONION manager.

Mirrors Android's TorControlClient.kt:
1. Connects to 127.0.0.1:<control_port> and authenticates with CookieAuthentication.
2. Sends TAKEOWNERSHIP so Tor shuts down automatically if the desktop app exits.
3. Executes synchronous commands (`GETINFO net/listeners/socks`, `ADD_ONION`, `GETINFO status/bootstrap-phase`)
   BEFORE enabling `SETEVENTS` so async `650` lines never collide with `250` replies.
4. Streams `STATUS_CLIENT`, `HS_DESC`, `NOTICE`, `WARN`, `ERR` events on a background thread.
"""

from __future__ import annotations

import re
import socket
import threading
from collections.abc import Callable
from pathlib import Path

from toronion.config import DEFAULT_ONION_VIRTUAL_PORT
from toronion.data.kdf import wipe_bytearray
from toronion.data.vault import VaultRepository
from toronion.tor.models import AddOnionResult

PROGRESS_RE = re.compile(r"PROGRESS=(\d+)")
SUMMARY_RE = re.compile(r'SUMMARY="([^"]*)"')


class TorControlError(RuntimeError):
    """Raised when a Tor Control Port command returns an error or the socket fails."""


class TorControlClient:
    """Lightweight, race-free Tor Control Protocol (v1) client."""

    KEY_SPEC_NEW_ED25519_V3 = "NEW:ED25519-V3"
    CONNECT_TIMEOUT_S = 10.0
    CMD_TIMEOUT_S = 15.0

    def __init__(
        self,
        on_bootstrap_progress: Callable[[int, str], None],
        on_log: Callable[[str], None],
    ) -> None:
        self._on_bootstrap_progress = on_bootstrap_progress
        self._on_log = on_log
        self._sock: socket.socket | None = None
        self._reader = None
        self._lock = threading.Lock()
        self._event_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._last_newnym_monotonic: float = 0.0

    def connect_and_authenticate(self, control_port: int, cookie_file: Path) -> None:
        if not cookie_file.exists() or cookie_file.stat().st_size == 0:
            raise TorControlError(f"Tor auth cookie missing or empty: {cookie_file}")

        sock = socket.create_connection(("127.0.0.1", control_port), timeout=self.CONNECT_TIMEOUT_S)
        sock.settimeout(self.CMD_TIMEOUT_S)
        reader = sock.makefile("r", encoding="utf-8", errors="replace", newline="\n")

        cookie_buf = bytearray(cookie_file.read_bytes())
        try:
            hex_cookie = cookie_buf.hex()
            self._sock = sock
            self._reader = reader
            self._send_command_sync(f"AUTHENTICATE {hex_cookie}")
        except Exception:
            self._close_socket()
            raise
        finally:
            wipe_bytearray(cookie_buf)

        # Ensure Tor terminates if our control socket closes unexpectedly.
        try:
            self._send_command_sync("TAKEOWNERSHIP")
        except TorControlError as exc:
            self._on_log(f"TAKEOWNERSHIP warning: {exc}")

        self._on_log(f"ControlPort authenticated on 127.0.0.1:{control_port} (CookieAuthentication).")

    def query_socks_port(self) -> int | None:
        lines = self._send_command_sync("GETINFO net/listeners/socks")
        for line in lines:
            if line.startswith("net/listeners/socks="):
                raw_val = line.split("=", 1)[1]
                port = self.parse_socks_listener_port(raw_val)
                if port is not None:
                    return port
        return None

    def query_bootstrap_phase(self) -> tuple[int, str] | None:
        lines = self._send_command_sync("GETINFO status/bootstrap-phase")
        for line in lines:
            if "BOOTSTRAP" in line:
                return self.parse_bootstrap_status(line)
        return None

    def restore_or_generate_onion_service(
        self,
        local_port: int,
        vault_repo: VaultRepository,
        virtual_port: int = DEFAULT_ONION_VIRTUAL_PORT,
    ) -> AddOnionResult:
        vault_unlocked = vault_repo.is_unlocked
        existing = vault_repo.get_onion_identity() if vault_unlocked else None
        target = f"127.0.0.1:{local_port}"

        if existing is not None and existing.onion_private_key.strip():
            self._on_log(f"Restoring persisted v3 Onion Service from SQLCipher vault -> {target}")
            result = self._execute_add_onion(
                key_spec=existing.onion_private_key.strip(),
                virtual_port=virtual_port,
                target=target,
            )
            self._on_log(f"Onion Service restored: {result.onion_address} (port {virtual_port} -> {target})")
            return result

        self._on_log(f"Creating new Ed25519-V3 Onion Service via ADD_ONION -> {target}")
        result = self._execute_add_onion(
            key_spec=self.KEY_SPEC_NEW_ED25519_V3,
            virtual_port=virtual_port,
            target=target,
        )
        if not result.private_key:
            raise TorControlError("Tor ADD_ONION succeeded but did not return a PrivateKey.")

        if vault_unlocked:
            vault_repo.save_onion_identity(
                onion_address=result.onion_address,
                onion_private_key=result.private_key,
            )
            self._on_log(f"Saved new v3 Onion identity ({result.onion_address}) into SQLCipher vault.")
        else:
            self._on_log(
                f"Warning: Vault locked; new Onion identity ({result.onion_address}) is ephemeral."
            )
        return result

    def subscribe_to_events(self) -> None:
        """Query initial bootstrap phase, subscribe to async events, and start reader thread."""
        phase = self.query_bootstrap_phase()
        if phase is not None:
            self._on_bootstrap_progress(phase[0], phase[1])

        self._send_command_sync("SETEVENTS STATUS_CLIENT NOTICE WARN ERR HS_DESC")
        self._on_log("Subscribed to STATUS_CLIENT & Tor diagnostic events.")

        if self._sock is not None:
            self._sock.settimeout(1.0)

        self._stop_event.clear()
        self._event_thread = threading.Thread(
            target=self._event_loop,
            name="tor-control-events",
            daemon=True,
        )
        self._event_thread.start()

    def signal_newnym_if_allowed(self, min_interval_s: float = 15.0) -> bool:
        """Send rate-limited `SIGNAL NEWNYM` to flush stale Tor v3 HS descriptors."""
        import time as _time

        now = _time.monotonic()
        with self._lock:
            if self._sock is None:
                return False
            if now - self._last_newnym_monotonic < min_interval_s:
                return False
            try:
                self._sock.sendall(b"SIGNAL NEWNYM\r\n")
                self._last_newnym_monotonic = now
                self._on_log("Sent SIGNAL NEWNYM to refresh Tor v3 descriptor cache.")
                return True
            except OSError:
                return False

    def shutdown(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.sendall(b"SIGNAL SHUTDOWN\r\n")
            except OSError:
                pass
        self._close_socket()
        if self._event_thread is not None and self._event_thread.is_alive():
            self._event_thread.join(timeout=2.0)
        self._event_thread = None

    # -------------------------------------------------------------------------
    # Low-Level Control Protocol Helpers
    # -------------------------------------------------------------------------

    def _execute_add_onion(
        self,
        key_spec: str,
        virtual_port: int,
        target: str,
    ) -> AddOnionResult:
        cmd = f"ADD_ONION {key_spec} Port={virtual_port},{target}"
        lines = self._send_command_sync(cmd)

        service_id: str | None = None
        private_key: str | None = None
        for line in lines:
            if line.startswith("ServiceID="):
                service_id = line.split("=", 1)[1].strip()
            elif line.startswith("PrivateKey="):
                private_key = line.split("=", 1)[1].strip()

        if not service_id:
            raise TorControlError("Tor ADD_ONION response did not contain ServiceID.")

        onion_address = service_id if service_id.endswith(".onion") else f"{service_id}.onion"
        return AddOnionResult(
            service_id=service_id,
            onion_address=onion_address,
            private_key=private_key,
        )

    def _send_command_sync(self, command: str) -> list[str]:
        """Send a synchronous control command and return all 250 payload lines."""
        with self._lock:
            if self._sock is None or self._reader is None:
                raise TorControlError("Tor Control Port is not connected.")

            try:
                self._sock.sendall(f"{command}\r\n".encode("utf-8"))
            except OSError as exc:
                raise TorControlError(f"Failed to send command: {exc}") from exc

            payload_lines: list[str] = []
            while True:
                raw = self._reader.readline()
                if not raw:
                    raise TorControlError("Tor Control Port closed connection unexpectedly.")
                line = raw.rstrip("\r\n")
                if len(line) < 3:
                    continue

                code = line[:3]
                sep = line[3:4]
                body = line[4:] if len(line) > 4 else ""

                if code == "650":
                    # Handle any unsolicited async event line without failing the sync reply
                    self._dispatch_async_line(body)
                    continue

                if code == "250":
                    if body and body != "OK":
                        payload_lines.append(body)
                    if sep == " ":
                        return payload_lines
                    if sep == "+":
                        # Multi-line data block terminated by a single "." line
                        while True:
                            data_raw = self._reader.readline()
                            if not data_raw:
                                raise TorControlError("Unexpected EOF inside multi-line control reply.")
                            data_line = data_raw.rstrip("\r\n")
                            if data_line == ".":
                                break
                            payload_lines.append(data_line)
                    continue

                raise TorControlError(f"Tor Control Port error ({code}): {body}")

    def _event_loop(self) -> None:
        while not self._stop_event.is_set():
            reader = self._reader
            if reader is None:
                break
            try:
                raw = reader.readline()
            except socket.timeout:
                continue
            except OSError:
                break

            if not raw:
                break

            line = raw.rstrip("\r\n")
            if line.startswith("650"):
                body = line[4:] if len(line) > 4 else ""
                self._dispatch_async_line(body)

    def _dispatch_async_line(self, body: str) -> None:
        trimmed = body.strip()
        if not trimmed:
            return

        parts = trimmed.split(" ", 1)
        keyword = parts[0]
        data = parts[1].strip() if len(parts) > 1 else ""

        if keyword == "STATUS_CLIENT":
            parsed = self.parse_bootstrap_status(data)
            if parsed is not None:
                progress, summary = parsed
                self._on_bootstrap_progress(progress, summary)
                self._on_log(f"Bootstrap {progress}%: {summary}")
            else:
                self._on_log(f"STATUS_CLIENT: {data}")
        elif keyword == "HS_DESC":
            self._on_log(f"HS_DESC: {data}")
        elif keyword in ("WARN", "ERR"):
            self._on_log(f"[{keyword}] {data}")
        elif keyword == "NOTICE":
            lower = data.lower()
            if "bootstrapped" in lower or "opened" in lower or "onion" in lower:
                self._on_log(f"[NOTICE] {data}")

    def _close_socket(self) -> None:
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass
            self._reader = None
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    # -------------------------------------------------------------------------
    # Static Parsers (matching Android TorControlClient.kt)
    # -------------------------------------------------------------------------

    @staticmethod
    def parse_socks_listener_port(raw: str) -> int | None:
        """Parse Tor's `GETINFO net/listeners/socks` value, preferring IPv4 127.0.0.1."""
        tokens = [t.strip().strip('"') for t in raw.strip().split() if t.strip()]
        fallback: int | None = None
        for token in tokens:
            if ":" not in token:
                continue
            port_str = token.rsplit(":", 1)[1]
            if not port_str.isdigit():
                continue
            port = int(port_str)
            if 1 <= port <= 65535:
                if token.startswith("127.0.0.1:"):
                    return port
                if fallback is None:
                    fallback = port
        return fallback

    @staticmethod
    def parse_bootstrap_status(event_data: str) -> tuple[int, str] | None:
        """Parse `NOTICE BOOTSTRAP PROGRESS=50 TAG=... SUMMARY="..."`."""
        if "BOOTSTRAP" not in event_data:
            return None
        match_p = PROGRESS_RE.search(event_data)
        if not match_p:
            return None
        progress = max(0, min(100, int(match_p.group(1))))
        match_s = SUMMARY_RE.search(event_data)
        summary = match_s.group(1).strip() if match_s and match_s.group(1).strip() else "Bootstrapping..."
        return progress, summary
