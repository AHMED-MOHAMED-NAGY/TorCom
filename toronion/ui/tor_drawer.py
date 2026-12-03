"""Collapsible Tor v3 & Zero-Knowledge Diagnostics Drawer (ideal for demos & debugging)."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from toronion.tor.models import TorState, TorStatusKind
from toronion.ui.theme import COLORS


class TorDiagnosticsDrawer(QFrame):
    """Right-hand panel displaying live Tor bootstrap, dynamic ports, HS_DESC logs, and queue."""

    start_tor_clicked = Signal()
    stop_tor_clicked = Signal()
    flush_queue_clicked = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("TorDrawer")
        self.setFixedWidth(350)
        self._current_onion: str | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        header = QLabel("Tor v3 & Security Diagnostics")
        header.setStyleSheet("font-size: 14.5px; font-weight: 700; background: transparent;")
        layout.addWidget(header)

        # Tor status + start/stop
        status_row = QHBoxLayout()
        self._status_lbl = QLabel("● STOPPED")
        self._status_lbl.setStyleSheet(
            f"font-weight: 700; font-size: 12px; color: {COLORS['text_secondary']}; background: transparent;"
        )
        status_row.addWidget(self._status_lbl, 1)

        self._toggle_btn = QPushButton("Start Tor")
        self._toggle_btn.setObjectName("PrimaryBtn")
        self._toggle_btn.setStyleSheet("font-size: 12.5px; padding: 6px 12px;")
        self._toggle_btn.clicked.connect(self._on_toggle)
        status_row.addWidget(self._toggle_btn)
        layout.addLayout(status_row)

        self._progress = QProgressBar()
        self._progress.setRange(0, 100)
        self._progress.setValue(0)
        self._progress.setFixedHeight(8)
        self._progress.setTextVisible(False)
        layout.addWidget(self._progress)

        self._summary_lbl = QLabel("Private Tor daemon is stopped.")
        self._summary_lbl.setWordWrap(True)
        self._summary_lbl.setStyleSheet(
            f"font-size: 11.5px; color: {COLORS['text_secondary']}; background: transparent;"
        )
        layout.addWidget(self._summary_lbl)

        # Ports & Vault info card (use #InfoCard so border does not cascade to child QLabels)
        self._info_card = QFrame()
        self._info_card.setObjectName("InfoCard")
        info_layout = QVBoxLayout(self._info_card)
        info_layout.setContentsMargins(10, 8, 10, 8)
        info_layout.setSpacing(6)

        self._ports_lbl = QLabel("SOCKS5: —  |  Ctrl: —  |  P2P: —")
        self._ports_lbl.setWordWrap(True)
        info_layout.addWidget(self._ports_lbl)

        self._vault_lbl = QLabel("Vault: SQLCipher AES-256 • Argon2id")
        self._vault_lbl.setWordWrap(True)
        info_layout.addWidget(self._vault_lbl)

        onion_row = QHBoxLayout()
        onion_row.setSpacing(6)
        self._onion_lbl = QLabel("Onion: not active")
        onion_row.addWidget(self._onion_lbl, 1)

        self._copy_onion_btn = QPushButton("Copy")
        self._copy_onion_btn.setEnabled(False)
        self._copy_onion_btn.setStyleSheet("font-size: 11.5px; padding: 4px 10px;")
        self._copy_onion_btn.clicked.connect(self._copy_onion)
        onion_row.addWidget(self._copy_onion_btn)
        info_layout.addLayout(onion_row)

        layout.addWidget(self._info_card)

        # Store-and-Forward Queue controls
        queue_row = QHBoxLayout()
        self._queue_lbl = QLabel("Pending Queue: 0 messages")
        self._queue_lbl.setStyleSheet(
            f"font-size: 12px; color: {COLORS['text_secondary']}; background: transparent;"
        )
        queue_row.addWidget(self._queue_lbl, 1)

        self._flush_btn = QPushButton("Retry Now")
        self._flush_btn.setStyleSheet("font-size: 12px; padding: 5px 12px;")
        self._flush_btn.clicked.connect(self.flush_queue_clicked.emit)
        queue_row.addWidget(self._flush_btn)
        layout.addLayout(queue_row)

        # Collapsible Tor Console Logs (hidden until clicked)
        self._logs_toggle_btn = QPushButton("▶ Show Console Logs")
        self._logs_toggle_btn.setCheckable(True)
        self._logs_toggle_btn.setChecked(False)
        self._logs_toggle_btn.setStyleSheet("font-size: 12px; padding: 6px 10px; text-align: left;")
        self._logs_toggle_btn.clicked.connect(self._toggle_logs)
        layout.addWidget(self._logs_toggle_btn)

        self._log_view = QPlainTextEdit()
        self._log_view.setReadOnly(True)
        self._log_view.setMaximumBlockCount(120)
        self._log_view.setVisible(False)
        layout.addWidget(self._log_view, 1)

        self._bottom_spacer = QWidget()
        self._bottom_spacer.setStyleSheet("background: transparent;")
        layout.addWidget(self._bottom_spacer, 1)

        self._is_running = False
        self.apply_theme()

    def _toggle_logs(self, checked: bool) -> None:
        self._log_view.setVisible(checked)
        self._bottom_spacer.setVisible(not checked)
        if checked:
            self._logs_toggle_btn.setText("▼ Hide Console Logs")
        else:
            self._logs_toggle_btn.setText("▶ Show Console Logs")

    def apply_theme(self) -> None:
        self._info_card.setStyleSheet(
            f"QFrame#InfoCard {{ background-color: {COLORS['bg_deep']}; "
            f"border: 1px solid {COLORS['border_subtle']}; border-radius: 10px; }}"
        )
        self._ports_lbl.setStyleSheet(
            f"font-family: monospace; font-size: 11px; color: {COLORS['text_primary']}; "
            f"background: transparent; border: none;"
        )
        self._vault_lbl.setStyleSheet(
            f"font-size: 11px; color: {COLORS['green']}; background: transparent; border: none;"
        )
        self._onion_lbl.setStyleSheet(
            f"font-family: monospace; font-size: 11px; color: {COLORS['text_secondary']}; "
            f"background: transparent; border: none;"
        )
        self._summary_lbl.setStyleSheet(
            f"font-size: 11.5px; color: {COLORS['text_secondary']}; background: transparent; border: none;"
        )
        self._log_view.setStyleSheet(
            f"font-family: monospace; font-size: 10.5px; background-color: {COLORS.get('console_bg', '#091018')}; "
            f"color: {COLORS.get('console_text', '#9EB6CC')}; border: 1px solid {COLORS['border_subtle']}; border-radius: 8px;"
        )

    def _on_toggle(self) -> None:
        if self._is_running:
            self.stop_tor_clicked.emit()
        else:
            self.start_tor_clicked.emit()

    def _copy_onion(self) -> None:
        if self._current_onion:
            QGuiApplication.clipboard().setText(self._current_onion)
            self._copy_onion_btn.setText("✓")

    def update_tor_state(self, state: TorState) -> None:
        self._is_running = state.is_running
        self._progress.setValue(state.progress)

        if state.kind == TorStatusKind.READY:
            self._status_lbl.setText("● READY (100%)")
            self._status_lbl.setStyleSheet(
                f"font-weight: 700; font-size: 12px; color: {COLORS['green']}; background: transparent;"
            )
            self._summary_lbl.setText("Tor v3 circuits built & Onion Service active (Port 80).")
            self._toggle_btn.setText("Stop Tor")
            self._toggle_btn.setObjectName("DangerBtn")
        elif state.kind in (TorStatusKind.STARTING, TorStatusKind.BOOTSTRAPPING):
            self._status_lbl.setText(f"● BOOTSTRAPPING ({state.progress}%)")
            self._status_lbl.setStyleSheet(
                f"font-weight: 700; font-size: 12px; color: {COLORS['amber']}; background: transparent;"
            )
            self._summary_lbl.setText(state.summary)
            self._toggle_btn.setText("Stop Tor")
            self._toggle_btn.setObjectName("DangerBtn")
        elif state.kind == TorStatusKind.ERROR:
            self._status_lbl.setText("● ERROR")
            self._status_lbl.setStyleSheet(
                f"font-weight: 700; font-size: 12px; color: {COLORS['red']}; background: transparent;"
            )
            self._summary_lbl.setText(state.error_message or "Tor failed to start.")
            self._toggle_btn.setText("Start Tor")
            self._toggle_btn.setObjectName("PrimaryBtn")
        else:
            self._status_lbl.setText("● STOPPED")
            self._status_lbl.setStyleSheet(
                f"font-weight: 700; font-size: 12px; color: {COLORS['text_secondary']}; background: transparent;"
            )
            self._summary_lbl.setText("Private Tor daemon is stopped.")
            self._toggle_btn.setText("Start Tor")
            self._toggle_btn.setObjectName("PrimaryBtn")

        self._toggle_btn.style().unpolish(self._toggle_btn)
        self._toggle_btn.style().polish(self._toggle_btn)

    def update_ports(self, socks: int | None, ctrl: int | None, p2p: int | None) -> None:
        s = str(socks) if socks else "—"
        c = str(ctrl) if ctrl else "—"
        p = str(p2p) if p2p else "—"
        self._ports_lbl.setText(f"SOCKS5: {s}  |  Ctrl: {c}  |  P2P: {p}")

    def update_onion(self, onion: str | None) -> None:
        self._current_onion = onion
        if onion:
            self._onion_lbl.setText(f"Onion: {onion[:16]}...onion")
            self._onion_lbl.setToolTip(onion)
            self._copy_onion_btn.setEnabled(True)
            self._copy_onion_btn.setText("Copy")
        else:
            self._onion_lbl.setText("Onion: not active")
            self._onion_lbl.setToolTip("")
            self._copy_onion_btn.setEnabled(False)

    def update_vault_info(self, derivation_ms: int | None) -> None:
        ms_str = f"{derivation_ms} ms" if derivation_ms is not None else "active"
        self._vault_lbl.setText(f"Vault: SQLCipher AES-256 • Argon2id ({ms_str})")

    def update_pending_count(self, count: int) -> None:
        suffix = "message" if count == 1 else "messages"
        color = COLORS["amber"] if count > 0 else COLORS["text_secondary"]
        self._queue_lbl.setText(f"Pending Queue: {count} {suffix}")
        self._queue_lbl.setStyleSheet(f"font-size: 12px; color: {color}; background: transparent;")

    def append_log(self, line: str) -> None:
        self._log_view.appendPlainText(line)
