"""Vault Creation & Unlock Screen (Argon2id + SQLCipher AES-256)."""

from __future__ import annotations

import threading

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from toronion.config import get_logo_path
from toronion.data.vault import VaultAuthResult, VaultRepository, is_sqlcipher_available
from toronion.ui.theme import COLORS


class VaultAuthView(QWidget):
    """Centered zero-knowledge passphrase screen for creating or unlocking onion_vault.db."""

    vault_unlocked = Signal(int)  # derivation_time_ms
    _auth_finished = Signal(object)  # VaultAuthResult

    def __init__(self, vault_repo: VaultRepository, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._vault_repo = vault_repo
        self._is_busy = False
        self._auth_finished.connect(self._on_auth_finished)
        self._build_ui()
        self.refresh_mode()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        outer.setContentsMargins(24, 24, 24, 24)

        card = QFrame()
        card.setObjectName("AuthCard")
        card.setMinimumWidth(440)
        card.setMaximumWidth(520)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(14)

        logo_path = get_logo_path()
        if logo_path.exists():
            logo_lbl = QLabel()
            logo_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            logo_lbl.setStyleSheet("background: transparent;")
            pix = QPixmap(str(logo_path)).scaled(
                76,
                76,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            logo_lbl.setPixmap(pix)
            layout.addWidget(logo_lbl)

        badge = QLabel("TORONION DESKTOP")
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setStyleSheet(
            f"color: {COLORS['onion_purple']}; font-size: 12px; font-weight: 700; "
            f"letter-spacing: 2px; background: transparent;"
        )
        layout.addWidget(badge)

        self._title_lbl = QLabel("Unlock Encrypted Vault")
        self._title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._title_lbl.setStyleSheet("font-size: 22px; font-weight: 700; background: transparent;")
        layout.addWidget(self._title_lbl)

        self._subtitle_lbl = QLabel(
            "Enter your master passphrase to derive the 256-bit Argon2id key\n"
            "and decrypt your local SQLCipher vault."
        )
        self._subtitle_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._subtitle_lbl.setWordWrap(True)
        self._subtitle_lbl.setStyleSheet(
            f"color: {COLORS['text_secondary']}; font-size: 12.5px; background: transparent;"
        )
        layout.addWidget(self._subtitle_lbl)

        layout.addSpacing(6)

        pw_row = QHBoxLayout()
        pw_row.setSpacing(8)
        self._pw_input = QLineEdit()
        self._pw_input.setPlaceholderText("Master passphrase...")
        self._pw_input.setEchoMode(QLineEdit.EchoMode.Password)
        self._pw_input.returnPressed.connect(self._handle_submit)
        pw_row.addWidget(self._pw_input)

        self._toggle_pw_btn = QPushButton("Show")
        self._toggle_pw_btn.setMinimumWidth(68)
        self._toggle_pw_btn.clicked.connect(self._toggle_password_visibility)
        pw_row.addWidget(self._toggle_pw_btn)
        layout.addLayout(pw_row)

        self._confirm_input = QLineEdit()
        self._confirm_input.setPlaceholderText("Confirm master passphrase...")
        self._confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm_input.returnPressed.connect(self._handle_submit)
        layout.addWidget(self._confirm_input)

        self._error_lbl = QLabel("")
        self._error_lbl.setWordWrap(True)
        self._error_lbl.setVisible(False)
        self._error_lbl.setStyleSheet(
            f"background-color: #3D1F24; color: #FF8A80; border: 1px solid #6E2D35; "
            f"border-radius: 8px; padding: 8px 10px; font-size: 12px;"
        )
        layout.addWidget(self._error_lbl)

        self._submit_btn = QPushButton("Unlock Vault")
        self._submit_btn.setObjectName("PrimaryBtn")
        self._submit_btn.setMinimumHeight(42)
        self._submit_btn.clicked.connect(self._handle_submit)
        layout.addWidget(self._submit_btn)

        self._status_lbl = QLabel("")
        self._status_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status_lbl.setStyleSheet(
            f"color: {COLORS['text_secondary']}; font-size: 12px; background: transparent;"
        )
        self._status_lbl.setVisible(False)
        layout.addWidget(self._status_lbl)

        specs = QLabel(
            "Argon2id (32 MiB • t=3 • p=1 • 256-bit)  •  SQLCipher AES-256\n"
            "Zero Central Servers  •  Tor v3 Onion Services (Ed25519)"
        )
        specs.setAlignment(Qt.AlignmentFlag.AlignCenter)
        specs.setStyleSheet(
            f"color: {COLORS['text_muted']}; font-size: 11px; margin-top: 8px; background: transparent;"
        )
        layout.addWidget(specs)

        outer.addWidget(card)

    def refresh_mode(self) -> None:
        exists = self._vault_repo.has_existing_vault()
        self._pw_input.clear()
        self._confirm_input.clear()
        self._error_lbl.setVisible(False)
        self._status_lbl.setVisible(False)

        if exists:
            self._title_lbl.setText("Unlock Encrypted Vault")
            self._subtitle_lbl.setText(
                "Enter your master passphrase to derive the 256-bit Argon2id key\n"
                "and open onion_vault.db."
            )
            self._confirm_input.setVisible(False)
            self._submit_btn.setText("Unlock Vault")
        else:
            self._title_lbl.setText("Create Encrypted Vault")
            self._subtitle_lbl.setText(
                "Choose a strong master passphrase. Your messages and Tor v3 identity\n"
                "stay encrypted locally — there is no cloud recovery."
            )
            self._confirm_input.setVisible(True)
            self._submit_btn.setText("Create Zero-Knowledge Vault")

        if not is_sqlcipher_available():
            self._show_error(
                "SQLCipher Python library (sqlcipher3) is not installed.\n"
                "Run ./install_ubuntu.sh or: pip install sqlcipher3-binary"
            )
            self._submit_btn.setEnabled(False)
        else:
            self._submit_btn.setEnabled(True)

        self._pw_input.setFocus()

    def _toggle_password_visibility(self) -> None:
        is_hidden = self._pw_input.echoMode() == QLineEdit.EchoMode.Password
        mode = QLineEdit.EchoMode.Normal if is_hidden else QLineEdit.EchoMode.Password
        self._pw_input.setEchoMode(mode)
        self._confirm_input.setEchoMode(mode)
        self._toggle_pw_btn.setText("Hide" if is_hidden else "Show")

    def _handle_submit(self) -> None:
        if self._is_busy:
            return

        pw = self._pw_input.text()
        exists = self._vault_repo.has_existing_vault()

        if not pw:
            self._show_error("Please enter a master passphrase.")
            return

        if not exists:
            if len(pw) < 6:
                self._show_error("Passphrase must be at least 6 characters long.")
                return
            if pw != self._confirm_input.text():
                self._show_error("Passphrases do not match.")
                return

        self._is_busy = True
        self._error_lbl.setVisible(False)
        self._submit_btn.setEnabled(False)
        self._pw_input.setEnabled(False)
        self._confirm_input.setEnabled(False)
        self._status_lbl.setText("Deriving 256-bit key with Argon2id (32 MiB, t=3)...")
        self._status_lbl.setVisible(True)

        pw_buf = bytearray(pw.encode("utf-8"))
        self._pw_input.clear()
        self._confirm_input.clear()

        def worker() -> None:
            if exists:
                res = self._vault_repo.unlock_vault(pw_buf)
            else:
                res = self._vault_repo.create_vault(pw_buf)
            self._auth_finished.emit(res)

        threading.Thread(target=worker, name="vault-auth-kdf", daemon=True).start()

    def _on_auth_finished(self, result: VaultAuthResult) -> None:
        self._is_busy = False
        self._submit_btn.setEnabled(True)
        self._pw_input.setEnabled(True)
        self._confirm_input.setEnabled(True)
        self._status_lbl.setVisible(False)

        if result.ok:
            self.vault_unlocked.emit(result.derivation_time_ms)
        else:
            if result.invalid_passphrase:
                self._show_error(
                    f"Incorrect passphrase ({result.derivation_time_ms} ms). Vault remains locked."
                )
            else:
                self._show_error(result.message or "Unable to open vault.")
            self._pw_input.setFocus()

    def _show_error(self, message: str) -> None:
        self._error_lbl.setText(message)
        self._error_lbl.setVisible(True)
