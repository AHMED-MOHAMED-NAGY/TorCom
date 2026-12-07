"""Reusable WhatsApp/Telegram-style chat widgets and dialogs."""

from __future__ import annotations

import datetime

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from toronion.config import UNKNOWN_PEER_ID
from toronion.crypto.session_manager import SessionInfo
from toronion.data.models import Contact, Message, MessageStatus
from toronion.tor.wire_protocol import normalize_onion_address
from toronion.ui.theme import COLORS, avatar_color_for


def format_time_short(timestamp_ms: int) -> str:
    if not timestamp_ms:
        return ""
    dt = datetime.datetime.fromtimestamp(timestamp_ms / 1000.0)
    return dt.strftime("%H:%M")


def initials_for(name: str) -> str:
    parts = [p for p in name.strip().split() if p]
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[1][0]).upper()


class AvatarWidget(QLabel):
    """Circular avatar with deterministic Telegram-style color and initials."""

    def __init__(self, name: str, seed: str, size: int = 42, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(size, size)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_identity(name, seed, size)

    def set_identity(self, name: str, seed: str, size: int = 42) -> None:
        bg = avatar_color_for(seed or name)
        radius = size // 2
        font_px = max(12, size // 3 + 1)
        self.setText(initials_for(name))
        self.setStyleSheet(
            f"background-color: {bg}; color: #FFFFFF; border-radius: {radius}px; "
            f"font-weight: 700; font-size: {font_px}px;"
        )


class ContactRowWidget(QWidget):
    """Sidebar conversation list row (Telegram/WhatsApp style)."""

    context_menu_requested = Signal(str, object)  # peer_onion, QPoint (global)

    def __init__(self, contact: Contact, font_size: int = 13, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.contact = contact
        self.setStyleSheet("background: transparent;")
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(
            lambda pos: self.context_menu_requested.emit(self.contact.onion_address, self.mapToGlobal(pos))
        )

        name_px = max(11, min(17, font_size))
        sub_px = max(10, min(14, font_size - 1))

        root = QHBoxLayout(self)
        root.setContentsMargins(12, 9, 12, 9)
        root.setSpacing(11)

        avatar = AvatarWidget(contact.alias, contact.onion_address, size=44)
        root.addWidget(avatar)

        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(3)

        top_row = QHBoxLayout()
        top_row.setSpacing(6)
        name_text = f"{contact.alias}  [E2EE]" if contact.has_e2ee_session else contact.alias
        name_lbl = QLabel(name_text)
        name_lbl.setStyleSheet(
            f"font-weight: 600; font-size: {name_px}px; color: {COLORS['text_primary']}; background: transparent;"
        )
        top_row.addWidget(name_lbl, 1)

        time_lbl = QLabel(format_time_short(contact.last_message_at))
        time_lbl.setStyleSheet(
            f"font-size: {max(10, sub_px - 1)}px; color: {COLORS['text_muted']}; background: transparent;"
        )
        top_row.addWidget(time_lbl)
        text_col.addLayout(top_row)

        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(6)
        preview = contact.last_message_preview.strip()
        if not preview:
            if contact.onion_address == UNKNOWN_PEER_ID:
                preview = "Incoming Month 2 messages"
            else:
                preview = f"{contact.onion_address[:20]}..."
        elif len(preview) > 30:
            preview = preview[:30] + "..."

        preview_lbl = QLabel(preview)
        preview_lbl.setStyleSheet(
            f"font-size: {sub_px}px; color: {COLORS['text_secondary']}; background: transparent;"
        )
        bottom_row.addWidget(preview_lbl, 1)

        if contact.pending_count > 0:
            pending_pill = QLabel(f"◷ {contact.pending_count}")
            pending_pill.setStyleSheet(
                f"background-color: #3D2E16; color: {COLORS['amber']}; "
                f"border-radius: 9px; padding: 1px 6px; font-size: 10.5px; font-weight: 600;"
            )
            bottom_row.addWidget(pending_pill)

        text_col.addLayout(bottom_row)
        root.addLayout(text_col, 1)


class MessageBubbleWidget(QWidget):
    """WhatsApp/Telegram-style chat bubble with delivery status ticks, retry, and context menu."""

    retry_requested = Signal(object)  # Message
    delete_requested = Signal(object)  # Message

    def __init__(
        self,
        message: Message,
        font_size: int = 13,
        compact: bool = False,
        show_crypto_inspector: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.message = message
        self.setStyleSheet("background: transparent;")

        outer = QHBoxLayout(self)
        v_pad = 1 if compact else 3
        outer.setContentsMargins(16, v_pad, 16, v_pad)

        bubble = QFrame()
        bubble.setObjectName("MsgBubble")
        bubble.setMaximumWidth(560)
        bubble.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred)

        if message.is_outgoing:
            outer.addStretch(1)
            bg = COLORS["bubble_out"]
            text_color = COLORS.get("bubble_out_text", COLORS["text_primary"])
            meta_color = COLORS["text_secondary"] if text_color == "#111B21" else "rgba(245, 247, 250, 0.65)"
            border_radius = "border-radius: 14px; border-bottom-right-radius: 4px;"
        else:
            bg = COLORS["bubble_in"]
            text_color = COLORS["text_primary"]
            meta_color = COLORS["text_muted"]
            border_radius = "border-radius: 14px; border-bottom-left-radius: 4px;"

        bubble.setStyleSheet(
            f"QFrame#MsgBubble {{ background-color: {bg}; {border_radius} "
            f"border: 1px solid {COLORS['border_subtle']}; }}"
        )

        b_layout = QVBoxLayout(bubble)
        if compact:
            b_layout.setContentsMargins(10, 5, 10, 4)
            b_layout.setSpacing(2)
        else:
            b_layout.setContentsMargins(12, 8, 12, 6)
            b_layout.setSpacing(4)

        text_lbl = QLabel(message.content)
        text_lbl.setWordWrap(True)
        text_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        text_lbl.setStyleSheet(
            f"color: {text_color}; font-size: {font_size}px; background: transparent;"
        )
        b_layout.addWidget(text_lbl)

        if show_crypto_inspector and (message.ratchet_number is not None or message.ciphertext_preview):
            dr_str = f"DR #{message.ratchet_number}" if message.ratchet_number is not None else "E2EE"
            ct_str = message.ciphertext_preview or ""
            insp_lbl = QLabel(f"{dr_str} • CT: {ct_str}")
            insp_lbl.setStyleSheet(
                f"font-family: monospace; font-size: {max(9, font_size - 3)}px; "
                f"color: {meta_color}; background: rgba(0, 0, 0, 0.18); "
                f"border-radius: 5px; padding: 2px 6px;"
            )
            b_layout.addWidget(insp_lbl)

        meta_row = QHBoxLayout()
        meta_row.setContentsMargins(0, 0, 0, 0)
        meta_row.setSpacing(6)
        meta_row.addStretch(1)

        if message.is_outgoing and message.status == MessageStatus.PENDING:
            retry_btn = QPushButton(f"Retry (#{message.retry_count})")
            retry_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            retry_btn.setStyleSheet(
                f"QPushButton {{ background: rgba(255, 183, 77, 0.16); color: {COLORS['amber']}; "
                f"border: none; border-radius: 6px; padding: 2px 7px; font-size: {max(10, font_size - 2)}px; }}"
                f"QPushButton:hover {{ background: rgba(255, 183, 77, 0.28); }}"
            )
            retry_btn.clicked.connect(lambda: self.retry_requested.emit(self.message))
            meta_row.addWidget(retry_btn)

        time_lbl = QLabel(format_time_short(message.timestamp))
        time_lbl.setStyleSheet(
            f"color: {meta_color}; font-size: {max(10, font_size - 2)}px; background: transparent;"
        )
        meta_row.addWidget(time_lbl)

        if message.is_outgoing:
            tick_text, tick_color = self._status_icon(message.status)
            tick_lbl = QLabel(tick_text)
            tick_lbl.setToolTip(f"Status: {message.status}")
            tick_lbl.setStyleSheet(
                f"color: {tick_color}; font-size: {max(10, font_size - 2)}px; font-weight: 700; background: transparent;"
            )
            meta_row.addWidget(tick_lbl)

        b_layout.addLayout(meta_row)
        outer.addWidget(bubble)
        if not message.is_outgoing:
            outer.addStretch(1)

        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._show_context_menu)

    def _show_context_menu(self, pos) -> None:
        menu = QMenu(self)
        copy_act = menu.addAction("Copy Text")
        delete_act = menu.addAction("Delete Message")
        chosen = menu.exec(self.mapToGlobal(pos))
        if chosen == copy_act:
            QGuiApplication.clipboard().setText(self.message.content)
        elif chosen == delete_act:
            self.delete_requested.emit(self.message)

    @staticmethod
    def _status_icon(status: str) -> tuple[str, str]:
        if status == MessageStatus.DELIVERED:
            return "✓✓", "#64D2FF"
        if status == MessageStatus.SENT:
            return "✓", "rgba(245, 247, 250, 0.72)"
        if status == MessageStatus.SENDING:
            return "↻", COLORS["amber"]
        if status == MessageStatus.PENDING:
            return "◷", COLORS["amber"]
        if status == MessageStatus.FAILED:
            return "✕", COLORS["red"]
        return "", COLORS["text_muted"]


class AddContactDialog(QDialog):
    """Dialog for adding a new peer by Tor v3 .onion address + alias."""

    def __init__(self, own_onion: str | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._own_onion = own_onion
        self.result_onion: str | None = None
        self.result_alias: str | None = None

        self.setWindowTitle("New Tor v3 Chat")
        self.setMinimumWidth(460)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(12)

        title = QLabel("Add Decentralized Peer")
        title.setStyleSheet("font-size: 17px; font-weight: 700; background: transparent;")
        layout.addWidget(title)

        hint = QLabel(
            "Enter your friend's 56-character Tor v3 .onion address (from their Android or Ubuntu app)."
        )
        hint.setWordWrap(True)
        hint.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 12px; background: transparent;")
        layout.addWidget(hint)

        self._alias_input = QLineEdit()
        self._alias_input.setPlaceholderText("Display Name / Alias (e.g., Friend Android)")
        layout.addWidget(self._alias_input)

        self._onion_input = QLineEdit()
        self._onion_input.setPlaceholderText("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion")
        self._onion_input.textChanged.connect(self._validate)
        layout.addWidget(self._onion_input)

        self._err_lbl = QLabel("")
        self._err_lbl.setStyleSheet(f"color: {COLORS['red']}; font-size: 11.5px; background: transparent;")
        self._err_lbl.setVisible(False)
        layout.addWidget(self._err_lbl)

        if own_onion:
            self_btn = QPushButton("Fill My Own .onion (Self-Ping Test)")
            self_btn.clicked.connect(self._fill_self)
            layout.addWidget(self_btn)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(cancel_btn)

        self._add_btn = QPushButton("Start Chat")
        self._add_btn.setObjectName("PrimaryBtn")
        self._add_btn.setEnabled(False)
        self._add_btn.clicked.connect(self._accept)
        btn_row.addWidget(self._add_btn)
        layout.addLayout(btn_row)

    def _fill_self(self) -> None:
        if self._own_onion:
            self._onion_input.setText(self._own_onion)
            if not self._alias_input.text().strip():
                self._alias_input.setText("Saved Messages (Self-Ping)")

    def _validate(self) -> None:
        raw = self._onion_input.text().strip()
        if not raw:
            self._err_lbl.setVisible(False)
            self._add_btn.setEnabled(False)
            return
        normalized = normalize_onion_address(raw)
        if normalized is None:
            self._err_lbl.setText("Invalid address — only valid .onion addresses are permitted (clearnet blocked).")
            self._err_lbl.setVisible(True)
            self._add_btn.setEnabled(False)
        else:
            self._err_lbl.setVisible(False)
            self._add_btn.setEnabled(True)

    def _accept(self) -> None:
        normalized = normalize_onion_address(self._onion_input.text())
        if not normalized:
            return
        self.result_onion = normalized
        self.result_alias = self._alias_input.text().strip() or normalized[:14]
        self.accept()


class IdentityDialog(QDialog):
    """Shows the user's persistent Tor v3 Ed25519 .onion address for sharing with Android peers."""

    def __init__(self, onion_address: str | None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("My Tor v3 Identity")
        self.setMinimumWidth(500)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)

        title = QLabel("Your Anonymous Tor v3 Identity")
        title.setStyleSheet("font-size: 17px; font-weight: 700; background: transparent;")
        layout.addWidget(title)

        desc = QLabel(
            "Share this 56-character .onion address with your friend's Android TorOnion app. "
            "Your Ed25519 private key stays encrypted inside onion_vault.db and never leaves this device."
        )
        desc.setWordWrap(True)
        desc.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 12px; background: transparent;")
        layout.addWidget(desc)

        addr_box = QLineEdit(onion_address or "Start Tor to generate/restore your .onion identity...")
        addr_box.setReadOnly(True)
        addr_box.setStyleSheet(
            f"font-family: monospace; font-size: 12px; padding: 10px; "
            f"background-color: {COLORS['bg_deep']}; color: {COLORS['green']};"
        )
        layout.addWidget(addr_box)

        row = QHBoxLayout()
        row.addStretch(1)
        copy_btn = QPushButton("Copy .onion Address")
        copy_btn.setObjectName("PrimaryBtn")
        copy_btn.setEnabled(bool(onion_address))
        copy_btn.clicked.connect(lambda: self._copy(onion_address or "", copy_btn))
        row.addWidget(copy_btn)

        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        row.addWidget(close_btn)
        layout.addLayout(row)

    @staticmethod
    def _copy(text: str, btn: QPushButton) -> None:
        QGuiApplication.clipboard().setText(text)
        btn.setText("Copied ✓")


class SafetyNumberDialog(QDialog):
    """Displays Noise_XX Safety Number, Double Ratchet counters, and Rename/Reset actions."""

    def __init__(
        self,
        peer_onion: str,
        current_alias: str,
        session_info: SessionInfo | None,
        on_rename,
        on_reset_session,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._peer_onion = peer_onion
        self._on_rename = on_rename
        self._on_reset_session = on_reset_session
        self.setWindowTitle("Encryption & Safety Number")
        self.setMinimumWidth(480)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(12)

        title = QLabel("Noise_XX & Double Ratchet Security")
        title.setStyleSheet("font-size: 17px; font-weight: 700; background: transparent;")
        layout.addWidget(title)

        onion_lbl = QLabel(peer_onion)
        onion_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        onion_lbl.setStyleSheet(
            f"font-family: monospace; font-size: 11px; color: {COLORS['text_secondary']}; background: transparent;"
        )
        layout.addWidget(onion_lbl)

        # Rename Contact row
        rename_row = QHBoxLayout()
        self._alias_input = QLineEdit(current_alias)
        self._alias_input.setPlaceholderText("Local contact name...")
        rename_row.addWidget(self._alias_input, 1)

        save_name_btn = QPushButton("Rename")
        save_name_btn.clicked.connect(self._save_name)
        rename_row.addWidget(save_name_btn)
        layout.addLayout(rename_row)

        if session_info is not None:
            status_lbl = QLabel("● Noise_XX Verified • Signal Double Ratchet Active")
            status_lbl.setStyleSheet(
                f"color: {COLORS['green']}; font-weight: 700; font-size: 12.5px; background: transparent;"
            )
            layout.addWidget(status_lbl)

            groups = session_info.safety_number.split("-")
            formatted = "  ".join(groups[:4]) + "\n" + "  ".join(groups[4:])
            fp_box = QLabel(formatted)
            fp_box.setAlignment(Qt.AlignmentFlag.AlignCenter)
            fp_box.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            fp_box.setStyleSheet(
                f"font-family: monospace; font-size: 16px; font-weight: 700; letter-spacing: 1px; "
                f"background-color: {COLORS['bg_deep']}; color: {COLORS['text_primary']}; "
                f"border: 1px solid {COLORS['border_subtle']}; border-radius: 10px; padding: 14px;"
            )
            layout.addWidget(fp_box)

            counters = QLabel(
                f"Double Ratchet Counters:  Ns: {session_info.send_count}  •  "
                f"Nr: {session_info.recv_count}  •  PN: {session_info.previous_send_count}  •  "
                f"Skipped: {session_info.skipped_key_count}\n"
                f"Peer Static Key: {session_info.peer_static_public_key_b64[:28]}..."
            )
            counters.setStyleSheet(
                f"font-family: monospace; font-size: 11px; color: {COLORS['text_secondary']}; background: transparent;"
            )
            layout.addWidget(counters)
        else:
            no_sess = QLabel(
                "No E2EE session established yet. Send a message (or wait for the peer to message you) "
                "to run the automatic 3-message Noise_XX handshake."
            )
            no_sess.setWordWrap(True)
            no_sess.setStyleSheet(
                f"color: {COLORS['amber']}; font-size: 12px; background: transparent;"
            )
            layout.addWidget(no_sess)

        btn_row = QHBoxLayout()
        if session_info is not None:
            reset_btn = QPushButton("Reset E2EE Session")
            reset_btn.setObjectName("DangerBtn")
            reset_btn.clicked.connect(self._reset)
            btn_row.addWidget(reset_btn)
        btn_row.addStretch(1)
        close_btn = QPushButton("Done")
        close_btn.setObjectName("PrimaryBtn")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

    def _save_name(self) -> None:
        new_name = self._alias_input.text().strip()
        if new_name:
            self._on_rename(self._peer_onion, new_name)
            self.accept()

    def _reset(self) -> None:
        self._on_reset_session(self._peer_onion)
        self.accept()
