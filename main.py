#!/usr/bin/env python3
"""TorOnion Desktop — Ubuntu Entry Point with clean Ctrl+C / SIGTERM shutdown."""

from __future__ import annotations

import logging
import signal
import sys

from PySide6.QtCore import QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from toronion.config import get_app_data_dir, get_logo_path
from toronion.ui.main_window import MainWindow
from toronion.ui.preferences import load_ui_preferences
from toronion.ui.theme import build_stylesheet

logger = logging.getLogger(__name__)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    app = QApplication(sys.argv)
    app.setApplicationName("TorOnion Desktop")
    app.setOrganizationName("SakaryaUniversity")

    logo_path = get_logo_path()
    if logo_path.exists():
        app.setWindowIcon(QIcon(str(logo_path)))

    prefs = load_ui_preferences(get_app_data_dir())
    app.setStyleSheet(build_stylesheet(prefs))

    window = MainWindow()
    shutting_down = False

    def handle_terminal_signal(signum: int, _frame: object) -> None:
        nonlocal shutting_down
        if shutting_down:
            return
        shutting_down = True
        sig_name = signal.Signals(signum).name
        logger.info(
            "Received %s — stopping Tor daemon, locking SQLCipher vault & wiping RAM key...",
            sig_name,
        )
        # Schedule clean shutdown on the Qt main thread so closeEvent() runs
        QTimer.singleShot(0, window.close)

    signal.signal(signal.SIGINT, handle_terminal_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handle_terminal_signal)

    # Periodic no-op timer lets Python process terminal Ctrl+C (SIGINT) immediately
    # while Qt's C++ event loop is running.
    signal_timer = QTimer()
    signal_timer.setInterval(200)
    signal_timer.timeout.connect(lambda: None)
    signal_timer.start()

    logger.info("TorOnion Desktop started. Press Ctrl+C in terminal (or Ctrl+Q in app) to exit cleanly.")
    window.show()
    exit_code = app.exec()
    signal_timer.stop()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
