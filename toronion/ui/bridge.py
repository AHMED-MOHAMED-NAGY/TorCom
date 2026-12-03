"""Thread-safe Qt signal bridge connecting background Tor & Vault workers to the UI thread."""

from __future__ import annotations

from PySide6.QtCore import QObject, Signal


class AppBridge(QObject):
    """Emits queued signals onto the Qt main event loop from background threads."""

    tor_state_changed = Signal(object)  # TorState
    onion_address_changed = Signal(object)  # str | None
    tor_ports_changed = Signal(object, object, object)  # socks, control, local_p2p
    tor_log_appended = Signal(str)
    incoming_p2p_message = Signal(object)  # IncomingP2PMessage
    message_updated = Signal(object)  # Message
