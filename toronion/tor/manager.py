"""Private Tor Daemon Subprocess Manager for Ubuntu.

Spawns Ubuntu's installed `tor` binary (`sudo apt install tor`) as a user-private
child process with an isolated `torrc` and `DataDirectory` under `~/.local/share/toronion/tor`.
No root privileges required and zero conflict with system `/etc/tor/torrc`.
"""

from __future__ import annotations

import datetime
import os
import shutil
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path

from toronion.config import MAX_LOG_LINES, restrict_path_permissions
from toronion.crypto.session_manager import E2EESessionManager
from toronion.data.vault import VaultRepository
from toronion.tor.control import TorControlClient
from toronion.tor.models import IncomingP2PMessage, TorState, TorStatusKind
from toronion.tor.transport import TorP2PTransport


class TorManager:
    """Owns the private Tor subprocess, ControlClient, and P2P TCP transport lifecycle."""

    PORT_WAIT_TIMEOUT_S = 25.0
    PORT_POLL_INTERVAL_S = 0.15

    def __init__(
        self,
        data_dir: Path,
        vault_repo: VaultRepository,
        e2ee_manager: E2EESessionManager | None = None,
        on_state_changed: Callable[[TorState], None] | None = None,
        on_onion_changed: Callable[[str | None], None] | None = None,
        on_ports_changed: Callable[[int | None, int | None, int | None], None] | None = None,
        on_log: Callable[[str], None] | None = None,
        on_incoming_message: Callable[[IncomingP2PMessage], None] | None = None,
    ) -> None:
        self._data_dir = Path(data_dir)
        self._vault_repo = vault_repo
        self._e2ee_manager = e2ee_manager

        self._on_state_changed = on_state_changed
        self._on_onion_changed = on_onion_changed
        self._on_ports_changed = on_ports_changed
        self._on_log_cb = on_log
        self._on_incoming_cb = on_incoming_message

        self._lock = threading.RLock()
        self._state = TorState(kind=TorStatusKind.STOPPED, progress=0, summary="Stopped")
        self._onion_address: str | None = None
        self._socks_port: int | None = None
        self._control_port: int | None = None
        self._local_p2p_port: int | None = None
        self._logs: deque[str] = deque(maxlen=MAX_LOG_LINES)

        self._process: subprocess.Popen[str] | None = None
        self._control_client: TorControlClient | None = None
        self._startup_thread: threading.Thread | None = None
        self._stdout_thread: threading.Thread | None = None
        self._stop_requested = threading.Event()
        self._bootstrap_complete = False
        self._onion_service_ready = False

        self._transport = TorP2PTransport(
            on_incoming=self._handle_incoming_message,
            on_log=self._append_log,
            vault_repo=self._vault_repo,
            e2ee_manager=self._e2ee_manager,
        )

    # -------------------------------------------------------------------------
    # Properties
    # -------------------------------------------------------------------------

    @property
    def state(self) -> TorState:
        with self._lock:
            return self._state

    @property
    def onion_address(self) -> str | None:
        with self._lock:
            return self._onion_address

    @property
    def socks_port(self) -> int | None:
        with self._lock:
            return self._socks_port

    @property
    def control_port(self) -> int | None:
        with self._lock:
            return self._control_port

    @property
    def local_p2p_port(self) -> int | None:
        with self._lock:
            return self._local_p2p_port

    @property
    def logs(self) -> list[str]:
        with self._lock:
            return list(self._logs)

    @property
    def transport(self) -> TorP2PTransport:
        return self._transport

    # -------------------------------------------------------------------------
    # Public Lifecycle
    # -------------------------------------------------------------------------

    def start(self) -> None:
        """Start the private Tor daemon and v3 Onion Service asynchronously."""
        with self._lock:
            if self._state.is_running:
                return
            self._stop_requested.clear()

        self._startup_thread = threading.Thread(
            target=self._run_lifecycle,
            name="tor-manager-startup",
            daemon=True,
        )
        self._startup_thread.start()

    def stop(self) -> None:
        """Gracefully stop the P2P listener, send SIGNAL SHUTDOWN, and terminate Tor."""
        self._stop_requested.set()
        self._append_log("Stopping private Tor daemon...")

        self._transport.stop_server()

        with self._lock:
            client = self._control_client
            self._control_client = None
        if client is not None:
            try:
                client.shutdown()
            except Exception:
                pass

        self._terminate_process()

        with self._lock:
            self._bootstrap_complete = False
            self._onion_service_ready = False
            self._onion_address = None
            self._socks_port = None
            self._control_port = None
            self._local_p2p_port = None
            self._state = TorState(kind=TorStatusKind.STOPPED, progress=0, summary="Stopped")

        self._notify_state()
        self._notify_onion()
        self._notify_ports()
        self._append_log("Tor daemon stopped.")

    def signal_newnym_if_allowed(self, min_interval_s: float = 15.0) -> bool:
        with self._lock:
            client = self._control_client
        if client is None:
            return False
        return client.signal_newnym_if_allowed(min_interval_s)

    def send_p2p_message(self, target_onion: str, text: str) -> None:
        """Synchronously send a UTF-8 message to `<target_onion>:80` via Tor SOCKS5."""
        port = self.socks_port
        if not self.state.is_ready or port is None:
            raise RuntimeError("Tor daemon is not ready yet.")
        self._transport.send_message(target_onion=target_onion, text=text, socks_port=port)

    # -------------------------------------------------------------------------
    # Internal Lifecycle
    # -------------------------------------------------------------------------

    def _run_lifecycle(self) -> None:
        with self._lock:
            self._bootstrap_complete = False
            self._onion_service_ready = False
            self._onion_address = None
            self._state = TorState(kind=TorStatusKind.STARTING, progress=0, summary="Starting Tor...")
        self._notify_state()
        self._notify_onion()
        self._append_log("Initializing private Tor daemon...")

        try:
            tor_bin = self.find_tor_binary()
            if not tor_bin:
                raise FileNotFoundError(
                    "Tor binary not found. On Ubuntu, install it with: sudo apt install tor"
                )

            tor_dir = self._data_dir / "tor"
            tor_data_dir = tor_dir / "data"
            tor_dir.mkdir(parents=True, exist_ok=True)
            tor_data_dir.mkdir(parents=True, exist_ok=True)
            restrict_path_permissions(tor_dir, is_dir=True)
            restrict_path_permissions(tor_data_dir, is_dir=True)

            control_port_file = tor_dir / "control.port"
            cookie_auth_file = tor_dir / "control_auth_cookie"
            torrc_file = tor_dir / "torrc"

            for stale in (control_port_file, cookie_auth_file):
                if stale.exists():
                    stale.unlink()

            torrc_text = self.build_torrc(
                data_dir=tor_data_dir,
                control_port_file=control_port_file,
                cookie_auth_file=cookie_auth_file,
            )
            torrc_file.write_text(torrc_text, encoding="utf-8")
            restrict_path_permissions(torrc_file, is_dir=False)
            self._append_log(f"Generated private torrc in {tor_dir}")

            self._append_log(f"Launching {tor_bin} -f {torrc_file}")
            proc = subprocess.Popen(
                [tor_bin, "-f", str(torrc_file)],
                cwd=str(tor_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            with self._lock:
                self._process = proc

            self._stdout_thread = threading.Thread(
                target=self._stream_stdout,
                args=(proc,),
                name="tor-stdout",
                daemon=True,
            )
            self._stdout_thread.start()

            control_port = self._wait_for_port_file(control_port_file, proc)
            self._wait_for_cookie_file(cookie_auth_file, proc)

            with self._lock:
                self._control_port = control_port
            self._notify_ports()
            self._append_log(f"Tor bound ControlPort=127.0.0.1:{control_port}")

            client = TorControlClient(
                on_bootstrap_progress=self._handle_bootstrap_update,
                on_log=self._append_log,
            )
            with self._lock:
                self._control_client = client

            client.connect_and_authenticate(control_port=control_port, cookie_file=cookie_auth_file)

            socks_port = self._query_socks_port_with_retry(client)
            if socks_port is None:
                raise RuntimeError("Tor did not report a SOCKS5 listener via GETINFO net/listeners/socks.")
            with self._lock:
                self._socks_port = socks_port
            self._notify_ports()
            self._append_log(f"Tor SOCKS5 listener discovered via GETINFO: 127.0.0.1:{socks_port}")

            local_p2p_port = self._transport.start_server()
            with self._lock:
                self._local_p2p_port = local_p2p_port
            self._notify_ports()

            onion_res = client.restore_or_generate_onion_service(
                local_port=local_p2p_port,
                vault_repo=self._vault_repo,
            )
            with self._lock:
                self._onion_address = onion_res.onion_address
                self._onion_service_ready = True
            self._notify_onion()

            client.subscribe_to_events()
            self._check_and_mark_ready()

        except Exception as exc:
            if self._stop_requested.is_set():
                return
            msg = str(exc) or "Failed to start Tor daemon."
            self._append_log(f"ERROR: {msg}")
            with self._lock:
                self._state = TorState(
                    kind=TorStatusKind.ERROR,
                    progress=0,
                    summary="Error",
                    error_message=msg,
                )
            self._notify_state()
            self._terminate_process()

    def _handle_bootstrap_update(self, progress: int, summary: str) -> None:
        if self._stop_requested.is_set():
            return
        with self._lock:
            if progress >= 100:
                self._bootstrap_complete = True
            else:
                self._state = TorState(
                    kind=TorStatusKind.BOOTSTRAPPING,
                    progress=progress,
                    summary=summary,
                )
        if progress >= 100:
            self._check_and_mark_ready()
        else:
            self._notify_state()

    def _check_and_mark_ready(self) -> None:
        became_ready = False
        with self._lock:
            if self._bootstrap_complete and self._onion_service_ready:
                if self._state.kind != TorStatusKind.READY:
                    self._state = TorState(kind=TorStatusKind.READY, progress=100, summary="Ready (100%)")
                    became_ready = True
        if became_ready:
            self._append_log("Tor daemon is 100% bootstrapped and Onion Service v3 is active.")
            self._notify_state()

    def _handle_incoming_message(self, incoming: IncomingP2PMessage) -> None:
        if self._on_incoming_cb is not None:
            self._on_incoming_cb(incoming)

    def _stream_stdout(self, proc: subprocess.Popen[str]) -> None:
        if proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                trimmed = line.strip()
                if trimmed:
                    self._append_log(f"tor: {trimmed}")
        except OSError:
            pass

    def _wait_for_port_file(self, file_path: Path, proc: subprocess.Popen[str]) -> int:
        deadline = time.monotonic() + self.PORT_WAIT_TIMEOUT_S
        while time.monotonic() < deadline:
            if self._stop_requested.is_set():
                raise RuntimeError("Tor startup cancelled.")
            if proc.poll() is not None:
                raise RuntimeError(f"Tor exited prematurely (code={proc.returncode}) before writing ControlPort.")
            if file_path.exists() and file_path.stat().st_size > 0:
                parsed = self.parse_port_file_content(file_path.read_text(encoding="utf-8", errors="replace"))
                if parsed is not None:
                    return parsed
            time.sleep(self.PORT_POLL_INTERVAL_S)
        raise TimeoutError(f"Timed out waiting for Tor ControlPort file: {file_path.name}")

    def _wait_for_cookie_file(self, file_path: Path, proc: subprocess.Popen[str]) -> None:
        deadline = time.monotonic() + self.PORT_WAIT_TIMEOUT_S
        while time.monotonic() < deadline:
            if self._stop_requested.is_set():
                raise RuntimeError("Tor startup cancelled.")
            if proc.poll() is not None:
                raise RuntimeError(f"Tor exited prematurely (code={proc.returncode}) before writing auth cookie.")
            if file_path.exists() and file_path.stat().st_size >= 32:
                return
            time.sleep(self.PORT_POLL_INTERVAL_S)
        raise TimeoutError(f"Timed out waiting for Tor CookieAuthFile: {file_path.name}")

    def _query_socks_port_with_retry(self, client: TorControlClient) -> int | None:
        for _ in range(10):
            if self._stop_requested.is_set():
                return None
            port = client.query_socks_port()
            if port is not None:
                return port
            time.sleep(self.PORT_POLL_INTERVAL_S)
        return None

    def _terminate_process(self) -> None:
        with self._lock:
            proc = self._process
            self._process = None
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def _append_log(self, message: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        formatted = f"[{ts}] {message}"
        with self._lock:
            self._logs.append(formatted)
        if self._on_log_cb is not None:
            self._on_log_cb(formatted)

    def _notify_state(self) -> None:
        if self._on_state_changed is not None:
            self._on_state_changed(self.state)

    def _notify_onion(self) -> None:
        if self._on_onion_changed is not None:
            self._on_onion_changed(self.onion_address)

    def _notify_ports(self) -> None:
        if self._on_ports_changed is not None:
            self._on_ports_changed(self.socks_port, self.control_port, self.local_p2p_port)

    # -------------------------------------------------------------------------
    # Static Helpers (matching Android TorManagerService.kt)
    # -------------------------------------------------------------------------

    @staticmethod
    def find_tor_binary() -> str | None:
        env_bin = os.environ.get("TORONION_TOR_BIN")
        if env_bin and Path(env_bin).is_file():
            return env_bin
        found = shutil.which("tor")
        if found:
            return found
        for candidate in ("/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor"):
            if Path(candidate).is_file():
                return candidate
        return None

    @staticmethod
    def build_torrc(data_dir: Path, control_port_file: Path, cookie_auth_file: Path) -> str:
        """Generate the private torrc matching Android's TorManagerService.buildTorrc()."""
        lines = [
            f"DataDirectory {data_dir}",
            "SocksPort auto ExtendedErrors",
            "ControlPort auto",
            f"ControlPortWriteToFile {control_port_file}",
            "CookieAuthentication 1",
            f"CookieAuthFile {cookie_auth_file}",
            "AvoidDiskWrites 1",
        ]
        return "\n".join(lines) + "\n"

    @staticmethod
    def parse_port_file_content(content: str) -> int | None:
        """Parse Tor's `ControlPortWriteToFile` content (e.g. `PORT=127.0.0.1:41923`)."""
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line.startswith("PORT="):
                continue
            endpoint = line[len("PORT=") :].strip()
            if ":" not in endpoint:
                continue
            port_str = endpoint.rsplit(":", 1)[1]
            if port_str.isdigit():
                port = int(port_str)
                if 1 <= port <= 65535:
                    return port
        return None
