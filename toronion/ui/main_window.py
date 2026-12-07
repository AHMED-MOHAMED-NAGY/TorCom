"""Main WhatsApp/Telegram-Style Desktop Window for TorOnion."""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QCloseEvent, QGuiApplication, QIcon, QKeyEvent, QKeySequence, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from toronion.config import UNKNOWN_PEER_ID, get_app_data_dir, get_logo_path
from toronion.crypto.session_manager import E2EESessionManager
from toronion.data.models import Contact, Message, MessageStatus
from toronion.data.vault import VaultRepository
from toronion.tor.manager import TorManager
from toronion.tor.models import IncomingP2PMessage, TorState, TorStatusKind
from toronion.tor.store_forward import StoreAndForwardWorker
from toronion.ui.appearance_dialog import AppearanceDialog
from toronion.ui.bridge import AppBridge
from toronion.ui.chat_widgets import (
    AddContactDialog,
    AvatarWidget,
    ContactRowWidget,
    IdentityDialog,
    MessageBubbleWidget,
    SafetyNumberDialog,
)
from toronion.ui.preferences import (
    DEFAULT_FONT_SIZE,
    UIPreferences,
    load_ui_preferences,
    save_ui_preferences,
)
from toronion.ui.theme import COLORS, build_stylesheet
from toronion.ui.tor_drawer import TorDiagnosticsDrawer
from toronion.ui.vault_auth_view import VaultAuthView


class ComposerTextEdit(QTextEdit):
    """Telegram-style composer: Enter sends, Shift+Enter inserts newline."""

    def __init__(self, on_enter_send, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._on_enter_send = on_enter_send
        self.setMinimumHeight(44)
        self.setMaximumHeight(96)
        self.setPlaceholderText("Write an anonymous Tor v3 message... (Enter to send)")

    def update_height_for_font(self, font_px: int) -> None:
        target = max(44, font_px * 2 + 22)
        self.setMinimumHeight(target)
        self.setMaximumHeight(max(96, target + 40))

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            if not (event.modifiers() & Qt.KeyboardModifier.ShiftModifier):
                self._on_enter_send()
                return
        super().keyPressEvent(event)


class MainWindow(QMainWindow):
    """Top-level TorOnion Desktop application window."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("TorOnion — Decentralized Tor v3 P2P Messenger")
        logo_path = get_logo_path()
        if logo_path.exists():
            self.setWindowIcon(QIcon(str(logo_path)))
        self.resize(1220, 760)
        self.setMinimumSize(920, 600)

        self._data_dir = get_app_data_dir()
        self._prefs = load_ui_preferences(self._data_dir)
        self._vault = VaultRepository(self._data_dir)
        self._e2ee = E2EESessionManager(self._vault)
        self._bridge = AppBridge(self)
        self._shortcuts: list[QShortcut] = []
        self._show_crypto_inspector = False

        self._tor = TorManager(
            data_dir=self._data_dir,
            vault_repo=self._vault,
            e2ee_manager=self._e2ee,
            on_state_changed=lambda s: self._bridge.tor_state_changed.emit(s),
            on_onion_changed=lambda o: self._bridge.onion_address_changed.emit(o),
            on_ports_changed=lambda s, c, p: self._bridge.tor_ports_changed.emit(s, c, p),
            on_log=lambda line: self._bridge.tor_log_appended.emit(line),
            on_incoming_message=lambda msg: self._bridge.incoming_p2p_message.emit(msg),
        )
        self._worker = StoreAndForwardWorker(
            vault_repo=self._vault,
            tor_manager=self._tor,
            e2ee_manager=self._e2ee,
            on_message_updated=lambda m: self._bridge.message_updated.emit(m),
            on_log=lambda line: self._bridge.tor_log_appended.emit(line),
        )

        self._active_peer: str | None = None
        self._contacts_cache: list[Contact] = []

        self._build_ui()
        self._connect_signals()
        self._setup_shortcuts()
        self.apply_preferences(self._prefs, persist=False)

    # -------------------------------------------------------------------------
    # UI Construction
    # -------------------------------------------------------------------------

    def _build_ui(self) -> None:
        self._stack = QStackedWidget()
        self.setCentralWidget(self._stack)

        # Page 0: Vault Auth / Lock Screen
        self._auth_view = VaultAuthView(self._vault)
        self._stack.addWidget(self._auth_view)

        # Page 1: Main WhatsApp/Telegram-style Chat Workspace
        self._workspace = QWidget()
        ws_layout = QHBoxLayout(self._workspace)
        ws_layout.setContentsMargins(0, 0, 0, 0)
        ws_layout.setSpacing(0)

        self._sidebar = self._build_sidebar()
        ws_layout.addWidget(self._sidebar)
        ws_layout.addWidget(self._build_chat_pane(), 1)

        self._tor_drawer = TorDiagnosticsDrawer()
        self._tor_drawer.setVisible(self._prefs.show_tor_drawer)
        ws_layout.addWidget(self._tor_drawer)

        self._stack.addWidget(self._workspace)
        self._stack.setCurrentWidget(self._auth_view)

    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setMinimumWidth(310)
        sidebar.setMaximumWidth(350)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Top Bar
        top_bar = QFrame()
        top_bar.setObjectName("HeaderBar")
        top_bar.setMinimumHeight(58)
        top_layout = QHBoxLayout(top_bar)
        top_layout.setContentsMargins(10, 6, 8, 6)
        top_layout.setSpacing(4)

        logo_path = get_logo_path()
        if logo_path.exists():
            brand_icon = QLabel()
            brand_icon.setStyleSheet("background: transparent;")
            brand_icon.setPixmap(
                QPixmap(str(logo_path)).scaled(
                    26,
                    26,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
            )
            top_layout.addWidget(brand_icon)

        brand = QLabel("TorOnion")
        brand.setStyleSheet("font-size: 16px; font-weight: 700; background: transparent;")
        top_layout.addWidget(brand, 1)

        self._tor_pill = QPushButton("● Stopped")
        self._tor_pill.setToolTip("Toggle Tor v3 Diagnostics Drawer")
        self._tor_pill.setStyleSheet(
            f"background-color: {COLORS['bg_elevated']}; color: {COLORS['text_secondary']}; "
            f"border-radius: 12px; padding: 4px 10px; font-size: 11px; font-weight: 600;"
        )
        self._tor_pill.clicked.connect(self._toggle_drawer)
        top_layout.addWidget(self._tor_pill)

        id_btn = QPushButton("ID")
        id_btn.setObjectName("IconBtn")
        id_btn.setToolTip("Show & Copy My Tor v3 .onion Identity (Ctrl+I)")
        id_btn.clicked.connect(self._open_identity_dialog)
        top_layout.addWidget(id_btn)

        settings_btn = QPushButton("⚙")
        settings_btn.setObjectName("IconBtn")
        settings_btn.setToolTip("Appearance, Font Size & View Panel (Ctrl+,)")
        settings_btn.clicked.connect(self._open_appearance_dialog)
        top_layout.addWidget(settings_btn)

        lock_btn = QPushButton("Lock")
        lock_btn.setObjectName("IconBtn")
        lock_btn.setToolTip("Lock Vault & Wipe RAM Key (Ctrl+L)")
        lock_btn.clicked.connect(self._lock_vault)
        top_layout.addWidget(lock_btn)

        layout.addWidget(top_bar)

        # Search + New Chat row
        controls = QWidget()
        controls.setStyleSheet(f"background-color: {COLORS['bg_panel']};")
        c_layout = QHBoxLayout(controls)
        c_layout.setContentsMargins(10, 10, 10, 8)
        c_layout.setSpacing(8)

        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Search peers or .onion...")
        self._search_input.textChanged.connect(self._render_contact_list)
        c_layout.addWidget(self._search_input, 1)

        new_chat_btn = QPushButton("+ New")
        new_chat_btn.setObjectName("PrimaryBtn")
        new_chat_btn.setToolTip("Add a new Tor v3 .onion contact")
        new_chat_btn.clicked.connect(self._open_add_contact_dialog)
        c_layout.addWidget(new_chat_btn)
        layout.addWidget(controls)

        # Contact List
        self._contact_list = QListWidget()
        self._contact_list.itemClicked.connect(self._on_contact_clicked)
        self._contact_list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._contact_list.customContextMenuRequested.connect(self._show_contact_context_menu)
        layout.addWidget(self._contact_list, 1)

        return sidebar

    def _build_chat_pane(self) -> QWidget:
        pane = QWidget()
        layout = QVBoxLayout(pane)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Incoming notification banner (when a Month 2 message arrives while another chat is open)
        self._incoming_banner = QPushButton("")
        self._incoming_banner.setVisible(False)
        self._incoming_banner.setCursor(Qt.CursorShape.PointingHandCursor)
        self._incoming_banner.setStyleSheet(
            f"background-color: #1D3B2A; color: #A5D6A7; border: none; "
            f"padding: 8px 14px; font-weight: 600; text-align: left;"
        )
        self._incoming_banner.clicked.connect(self._open_unknown_peer_chat)
        layout.addWidget(self._incoming_banner)

        # Chat Header
        self._chat_header = QFrame()
        self._chat_header.setObjectName("HeaderBar")
        self._chat_header.setMinimumHeight(60)
        self._chat_header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._chat_header.customContextMenuRequested.connect(
            lambda pos: self._show_active_chat_menu_at(self._chat_header.mapToGlobal(pos))
        )
        h_layout = QHBoxLayout(self._chat_header)
        h_layout.setContentsMargins(14, 8, 14, 8)
        h_layout.setSpacing(10)

        self._sidebar_btn = QPushButton("☰")
        self._sidebar_btn.setObjectName("IconBtn")
        self._sidebar_btn.setToolTip("Toggle Contacts Sidebar (Ctrl+B)")
        self._sidebar_btn.clicked.connect(self._toggle_sidebar)
        h_layout.addWidget(self._sidebar_btn)

        self._peer_avatar = AvatarWidget("?", "", size=38)
        h_layout.addWidget(self._peer_avatar)

        peer_col = QVBoxLayout()
        peer_col.setSpacing(1)
        self._peer_name_lbl = QLabel("Select a chat")
        self._peer_name_lbl.setStyleSheet("font-size: 14.5px; font-weight: 700; background: transparent;")
        peer_col.addWidget(self._peer_name_lbl)

        self._peer_onion_lbl = QLabel("Zero-Knowledge Tor v3 P2P")
        self._peer_onion_lbl.setStyleSheet(
            f"font-family: monospace; font-size: 11px; color: {COLORS['text_secondary']}; background: transparent;"
        )
        peer_col.addWidget(self._peer_onion_lbl)
        h_layout.addLayout(peer_col, 1)

        self._safety_btn = QPushButton("Safety #")
        self._safety_btn.setToolTip("View Noise_XX Safety Number, Double Ratchet Counters & Rename Contact")
        self._safety_btn.setVisible(False)
        self._safety_btn.clicked.connect(self._open_safety_dialog)
        h_layout.addWidget(self._safety_btn)

        self._inspector_btn = QPushButton("DR")
        self._inspector_btn.setCheckable(True)
        self._inspector_btn.setToolTip("Toggle Crypto Inspector (show DR #N and ciphertext preview in bubbles)")
        self._inspector_btn.setVisible(False)
        self._inspector_btn.toggled.connect(self._toggle_crypto_inspector)
        h_layout.addWidget(self._inspector_btn)

        self._copy_peer_btn = QPushButton("Copy .onion")
        self._copy_peer_btn.setVisible(False)
        self._copy_peer_btn.clicked.connect(self._copy_active_peer)
        h_layout.addWidget(self._copy_peer_btn)

        self._chat_menu_btn = QPushButton("⋮")
        self._chat_menu_btn.setObjectName("IconBtn")
        self._chat_menu_btn.setToolTip("Chat Options (Rename, Clear History, Delete Chat)")
        self._chat_menu_btn.setVisible(False)
        self._chat_menu_btn.clicked.connect(self._show_active_chat_menu)
        h_layout.addWidget(self._chat_menu_btn)

        self._self_ping_btn = QPushButton("Self-Ping Test")
        self._self_ping_btn.setToolTip("Send a live test message to your own Tor v3 .onion address")
        self._self_ping_btn.clicked.connect(self._send_self_ping)
        h_layout.addWidget(self._self_ping_btn)

        layout.addWidget(self._chat_header)

        # Stacked empty state vs message feed
        self._chat_stack = QStackedWidget()

        # Empty Welcome Page
        empty = QWidget()
        e_layout = QVBoxLayout(empty)
        e_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        e_layout.setSpacing(10)

        e_icon = QLabel()
        e_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        e_icon.setStyleSheet("background: transparent;")
        logo_path = get_logo_path()
        if logo_path.exists():
            e_icon.setPixmap(
                QPixmap(str(logo_path)).scaled(
                    96,
                    96,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
            )
        e_layout.addWidget(e_icon)

        e_title = QLabel("End-to-End Anonymous Tor v3 Messaging")
        e_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        e_title.setStyleSheet("font-size: 18px; font-weight: 700; background: transparent;")
        e_layout.addWidget(e_title)

        e_sub = QLabel(
            "Select a peer on the left or click '+ New' to start chatting with an Android or Ubuntu peer.\n"
            "All messages travel directly over Tor v3 SOCKS5 TCP (Port 80) with zero central servers."
        )
        e_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        e_sub.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 12.5px; background: transparent;")
        e_layout.addWidget(e_sub)

        self._chat_stack.addWidget(empty)

        # Message Scroll Area
        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        self._msg_container = QWidget()
        self._msg_container.setStyleSheet(f"background-color: {COLORS['bg_deep']};")
        self._msg_container.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._msg_container.customContextMenuRequested.connect(
            lambda pos: self._show_active_chat_menu_at(self._msg_container.mapToGlobal(pos))
        )
        self._msg_layout = QVBoxLayout(self._msg_container)
        self._msg_layout.setContentsMargins(0, 12, 0, 12)
        self._msg_layout.setSpacing(4)
        self._msg_layout.addStretch(1)

        self._scroll.setWidget(self._msg_container)
        self._chat_stack.addWidget(self._scroll)

        layout.addWidget(self._chat_stack, 1)

        # Composer Bar
        self._composer_bar = QFrame()
        self._composer_bar.setObjectName("ComposerBar")
        self._composer_bar.setMinimumHeight(64)
        comp_layout = QHBoxLayout(self._composer_bar)
        comp_layout.setContentsMargins(14, 10, 14, 10)
        comp_layout.setSpacing(10)

        self._composer = ComposerTextEdit(self._send_current_message)
        comp_layout.addWidget(self._composer, 1)

        self._send_btn = QPushButton("Send ➤")
        self._send_btn.setObjectName("PrimaryBtn")
        self._send_btn.setMinimumHeight(44)
        self._send_btn.setMinimumWidth(88)
        self._send_btn.clicked.connect(self._send_current_message)
        comp_layout.addWidget(self._send_btn)

        self._composer_bar.setEnabled(False)
        layout.addWidget(self._composer_bar)

        return pane

    # -------------------------------------------------------------------------
    # Signal Wiring
    # -------------------------------------------------------------------------

    def _connect_signals(self) -> None:
        self._auth_view.vault_unlocked.connect(self._on_vault_unlocked)

        self._bridge.tor_state_changed.connect(self._on_tor_state_changed)
        self._bridge.onion_address_changed.connect(self._on_onion_changed)
        self._bridge.tor_ports_changed.connect(self._tor_drawer.update_ports)
        self._bridge.tor_log_appended.connect(self._tor_drawer.append_log)
        self._bridge.incoming_p2p_message.connect(self._on_incoming_p2p_message)
        self._bridge.message_updated.connect(self._on_message_updated)

        self._tor_drawer.start_tor_clicked.connect(self._tor.start)
        self._tor_drawer.stop_tor_clicked.connect(self._tor.stop)
        self._tor_drawer.flush_queue_clicked.connect(self._worker.flush_now)

    # -------------------------------------------------------------------------
    # Vault & Tor Event Handlers
    # -------------------------------------------------------------------------

    def _on_vault_unlocked(self, derivation_ms: int) -> None:
        self._stack.setCurrentWidget(self._workspace)
        self._tor_drawer.update_vault_info(derivation_ms)
        self._refresh_contacts()
        self._refresh_pending_badge()
        self._worker.start()
        # Automatically start Tor daemon once the encrypted vault is unlocked
        self._tor.start()

    def _lock_vault(self) -> None:
        self._worker.stop()
        self._tor.stop()
        self._vault.lock_vault()
        self._active_peer = None
        self._contacts_cache = []
        self._contact_list.clear()
        self._clear_messages_view()
        self._chat_stack.setCurrentIndex(0)
        self._composer_bar.setEnabled(False)
        self._incoming_banner.setVisible(False)
        self._auth_view.refresh_mode()
        self._stack.setCurrentWidget(self._auth_view)

    def _on_tor_state_changed(self, state: TorState) -> None:
        self._tor_drawer.update_tor_state(state)

        if state.kind == TorStatusKind.READY:
            self._tor_pill.setText("● Tor Ready")
            self._tor_pill.setStyleSheet(
                f"background-color: #1B3A24; color: {COLORS['green']}; "
                f"border-radius: 12px; padding: 4px 10px; font-size: 11px; font-weight: 700;"
            )
            # Trigger Store-and-Forward worker immediately when Tor reaches 100%
            self._worker.flush_now()
        elif state.kind in (TorStatusKind.STARTING, TorStatusKind.BOOTSTRAPPING):
            self._tor_pill.setText(f"● Tor {state.progress}%")
            self._tor_pill.setStyleSheet(
                f"background-color: #3D2E16; color: {COLORS['amber']}; "
                f"border-radius: 12px; padding: 4px 10px; font-size: 11px; font-weight: 700;"
            )
        elif state.kind == TorStatusKind.ERROR:
            self._tor_pill.setText("● Tor Error")
            self._tor_pill.setStyleSheet(
                f"background-color: #3D1F24; color: {COLORS['red']}; "
                f"border-radius: 12px; padding: 4px 10px; font-size: 11px; font-weight: 700;"
            )
        else:
            self._tor_pill.setText("● Stopped")
            self._tor_pill.setStyleSheet(
                f"background-color: {COLORS['bg_elevated']}; color: {COLORS['text_secondary']}; "
                f"border-radius: 12px; padding: 4px 10px; font-size: 11px; font-weight: 600;"
            )

    def _on_onion_changed(self, onion: str | None) -> None:
        self._tor_drawer.update_onion(onion)

    def _on_incoming_p2p_message(self, incoming: IncomingP2PMessage) -> None:
        if not self._vault.is_unlocked:
            return

        peer_id = incoming.peer_hint
        own_onion = self._tor.onion_address
        if own_onion and incoming.content.startswith("SELF-PING") and self._active_peer == own_onion:
            peer_id = own_onion

        # Month 3 TOV1|MSG frames are already persisted inside TorP2PTransport before ACK
        if not incoming.already_persisted:
            self._vault.insert_message(
                peer_onion_address=peer_id,
                content=incoming.content,
                is_outgoing=False,
                status=MessageStatus.RECEIVED,
                timestamp=incoming.received_at,
            )
        self._refresh_contacts()

        if self._active_peer == peer_id:
            self._load_chat(peer_id)
        else:
            self._last_incoming_peer = peer_id
            preview = incoming.content[:60] + ("..." if len(incoming.content) > 60 else "")
            self._incoming_banner.setText(f"● New E2EE message from {peer_id[:12]}: \"{preview}\" — Click to open")
            self._incoming_banner.setVisible(True)

    def _on_message_updated(self, msg: Message) -> None:
        self._refresh_pending_badge()
        self._refresh_contacts()
        if self._active_peer == msg.peer_onion_address:
            self._load_chat(msg.peer_onion_address)

    # -------------------------------------------------------------------------
    # Contacts & Chat Actions
    # -------------------------------------------------------------------------

    def _refresh_contacts(self) -> None:
        if not self._vault.is_unlocked:
            return
        self._contacts_cache = self._vault.get_all_contacts()
        self._render_contact_list()

    def _render_contact_list(self) -> None:
        query = self._search_input.text().strip().lower()
        self._contact_list.clear()

        for contact in self._contacts_cache:
            if query and (
                query not in contact.alias.lower() and query not in contact.onion_address.lower()
            ):
                continue

            item = QListWidgetItem(self._contact_list)
            row_widget = ContactRowWidget(contact, font_size=self._prefs.clamped_font_size())
            row_widget.context_menu_requested.connect(self._exec_chat_options_menu)
            item.setSizeHint(row_widget.sizeHint())
            item.setData(Qt.ItemDataRole.UserRole, contact.onion_address)
            self._contact_list.addItem(item)
            self._contact_list.setItemWidget(item, row_widget)

            if contact.onion_address == self._active_peer:
                item.setSelected(True)

    def _on_contact_clicked(self, item: QListWidgetItem) -> None:
        peer = item.data(Qt.ItemDataRole.UserRole)
        if peer:
            self._open_chat(str(peer))

    def _open_unknown_peer_chat(self) -> None:
        self._incoming_banner.setVisible(False)
        target = getattr(self, "_last_incoming_peer", UNKNOWN_PEER_ID)
        self._open_chat(target)

    def _open_chat(self, peer_onion: str) -> None:
        self._active_peer = peer_onion
        if peer_onion == UNKNOWN_PEER_ID:
            self._incoming_banner.setVisible(False)

        alias = peer_onion[:16]
        for c in self._contacts_cache:
            if c.onion_address == peer_onion:
                alias = c.alias
                break

        self._peer_avatar.set_identity(alias, peer_onion, size=38)
        self._peer_name_lbl.setText(alias)
        if peer_onion == UNKNOWN_PEER_ID:
            self._peer_onion_lbl.setText("Unattributed incoming legacy Tor v3 messages (Port 80)")
            self._copy_peer_btn.setVisible(False)
            self._safety_btn.setVisible(False)
            self._inspector_btn.setVisible(False)
            self._chat_menu_btn.setVisible(True)
            self._composer_bar.setEnabled(False)
            self._composer.setPlaceholderText(
                "Add the sender's .onion address via '+ New' to reply..."
            )
        else:
            has_e2ee = self._e2ee.has_session(peer_onion)
            prefix = "Encrypted (Noise_XX + Double Ratchet) • " if has_e2ee else "Tor v3 P2P • "
            self._peer_onion_lbl.setText(f"{prefix}{peer_onion}")
            self._copy_peer_btn.setVisible(True)
            self._safety_btn.setVisible(True)
            self._inspector_btn.setVisible(True)
            self._chat_menu_btn.setVisible(True)
            self._composer_bar.setEnabled(True)
            self._composer.setPlaceholderText("Write an E2EE Tor v3 message... (Enter to send)")

        self._chat_stack.setCurrentIndex(1)
        self._load_chat(peer_onion)
        self._render_contact_list()

    def _load_chat(self, peer_onion: str) -> None:
        if not self._vault.is_unlocked:
            return
        self._clear_messages_view()
        messages = self._vault.get_messages_for_peer(peer_onion)
        for msg in messages:
            bubble = MessageBubbleWidget(
                msg,
                font_size=self._prefs.clamped_font_size(),
                compact=self._prefs.compact_bubbles,
                show_crypto_inspector=self._show_crypto_inspector,
            )
            bubble.retry_requested.connect(self._worker.retry_message_now)
            bubble.delete_requested.connect(self._delete_single_message)
            self._msg_layout.addWidget(bubble)
        QTimer.singleShot(20, self._scroll_to_bottom)

    def _clear_messages_view(self) -> None:
        while self._msg_layout.count() > 1:
            item = self._msg_layout.takeAt(1)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

    def _scroll_to_bottom(self) -> None:
        bar = self._scroll.verticalScrollBar()
        bar.setValue(bar.maximum())

    def _send_current_message(self) -> None:
        if not self._active_peer or self._active_peer == UNKNOWN_PEER_ID:
            return
        text = self._composer.toPlainText().strip()
        if not text:
            return
        self._composer.clear()
        self._worker.send_or_queue(self._active_peer, text)

    def _send_self_ping(self) -> None:
        own_onion = self._tor.onion_address
        if not own_onion or not self._tor.state.is_ready:
            QMessageBox.information(
                self,
                "Tor Not Ready",
                "Wait until Tor reaches READY (100%) and publishes your v3 .onion address first.",
            )
            return

        self._vault.save_contact(own_onion, "Saved Messages (Self-Ping)")
        self._refresh_contacts()
        self._open_chat(own_onion)
        self._worker.send_or_queue(own_onion, "SELF-PING over Tor v3 SOCKS5 TCP (Ubuntu Desktop)")

    def _open_add_contact_dialog(self) -> None:
        dlg = AddContactDialog(own_onion=self._tor.onion_address, parent=self)
        if dlg.exec() and dlg.result_onion and dlg.result_alias:
            self._vault.save_contact(dlg.result_onion, dlg.result_alias)
            self._refresh_contacts()
            self._open_chat(dlg.result_onion)

    def _open_identity_dialog(self) -> None:
        dlg = IdentityDialog(self._tor.onion_address, parent=self)
        dlg.exec()

    def _open_safety_dialog(self) -> None:
        if not self._active_peer or self._active_peer == UNKNOWN_PEER_ID:
            return
        alias = self._peer_name_lbl.text()
        info = self._e2ee.get_session_info(self._active_peer)
        dlg = SafetyNumberDialog(
            peer_onion=self._active_peer,
            current_alias=alias,
            session_info=info,
            on_rename=self._rename_contact,
            on_reset_session=self._reset_peer_session,
            parent=self,
        )
        dlg.exec()

    def _rename_contact(self, peer_onion: str, new_alias: str) -> None:
        self._vault.rename_contact(peer_onion, new_alias)
        self._refresh_contacts()
        if self._active_peer == peer_onion:
            self._open_chat(peer_onion)

    def _reset_peer_session(self, peer_onion: str) -> None:
        self._e2ee.delete_session(peer_onion)
        self._refresh_contacts()
        if self._active_peer == peer_onion:
            self._open_chat(peer_onion)

    def _toggle_crypto_inspector(self, checked: bool) -> None:
        self._show_crypto_inspector = checked
        if self._active_peer:
            self._load_chat(self._active_peer)

    def _show_active_chat_menu(self) -> None:
        if not self._active_peer:
            return
        pos = self._chat_menu_btn.mapToGlobal(self._chat_menu_btn.rect().bottomLeft())
        self._exec_chat_options_menu(self._active_peer, pos)

    def _show_active_chat_menu_at(self, global_pos) -> None:
        if not self._active_peer:
            return
        self._exec_chat_options_menu(self._active_peer, global_pos)

    def _show_contact_context_menu(self, pos) -> None:
        item = self._contact_list.itemAt(pos)
        if item is None:
            return
        peer = item.data(Qt.ItemDataRole.UserRole)
        if peer:
            self._exec_chat_options_menu(str(peer), self._contact_list.mapToGlobal(pos))

    def _exec_chat_options_menu(self, peer_onion: str, global_pos) -> None:
        is_legacy = peer_onion == UNKNOWN_PEER_ID
        menu = QMenu(self)

        rename_act = None if is_legacy else menu.addAction("Rename Contact...")
        copy_act = None if is_legacy else menu.addAction("Copy .onion Address")
        safety_act = None if is_legacy else menu.addAction("Safety Number & E2EE Info...")
        reset_e2ee_act = None if is_legacy else menu.addAction("Reset E2EE Session")
        if not is_legacy:
            menu.addSeparator()
        clear_act = menu.addAction("Clear Chat Messages")
        delete_act = menu.addAction("Delete Chat" if is_legacy else "Delete Chat & Contact")

        chosen = menu.exec(global_pos)
        if chosen is None:
            return
        if chosen == rename_act:
            self._prompt_rename_contact(peer_onion)
        elif chosen == copy_act:
            QGuiApplication.clipboard().setText(peer_onion)
        elif chosen == safety_act:
            self._open_chat(peer_onion)
            self._open_safety_dialog()
        elif chosen == reset_e2ee_act:
            ans = QMessageBox.question(
                self,
                "Reset E2EE Session",
                "Delete the Double Ratchet session with this peer?\n"
                "A fresh Noise_XX handshake will run automatically on the next message.",
            )
            if ans == QMessageBox.StandardButton.Yes:
                self._reset_peer_session(peer_onion)
        elif chosen == clear_act:
            ans = QMessageBox.question(
                self,
                "Clear Chat Messages",
                "Permanently delete all local messages in this chat from onion_vault.db?",
            )
            if ans == QMessageBox.StandardButton.Yes:
                self._clear_chat_messages(peer_onion)
        elif chosen == delete_act:
            ans = QMessageBox.question(
                self,
                "Delete Chat",
                "Permanently remove this chat, its messages, and its E2EE session from onion_vault.db?",
            )
            if ans == QMessageBox.StandardButton.Yes:
                self._delete_chat(peer_onion)

    def _prompt_rename_contact(self, peer_onion: str) -> None:
        current = peer_onion[:12]
        for c in self._contacts_cache:
            if c.onion_address == peer_onion:
                current = c.alias
                break
        new_name, ok = QInputDialog.getText(
            self,
            "Rename Contact",
            f"Enter local display name for:\n{peer_onion[:28]}...",
            text=current,
        )
        if ok and new_name.strip():
            self._rename_contact(peer_onion, new_name.strip())

    def _clear_chat_messages(self, peer_onion: str) -> None:
        self._vault.clear_messages_for_peer(peer_onion)
        self._refresh_pending_badge()
        self._refresh_contacts()
        if self._active_peer == peer_onion:
            self._load_chat(peer_onion)

    def _delete_chat(self, peer_onion: str) -> None:
        if peer_onion != UNKNOWN_PEER_ID:
            self._e2ee.delete_session(peer_onion)
        self._vault.delete_contact(peer_onion, delete_messages=True)
        if self._active_peer == peer_onion:
            self._active_peer = None
            self._clear_messages_view()
            self._chat_stack.setCurrentIndex(0)
            self._composer_bar.setEnabled(False)
            self._copy_peer_btn.setVisible(False)
            self._safety_btn.setVisible(False)
            self._inspector_btn.setVisible(False)
            self._chat_menu_btn.setVisible(False)
            self._peer_name_lbl.setText("Select a chat")
            self._peer_onion_lbl.setText("Zero-Knowledge Tor v3 P2P")
            self._peer_avatar.set_identity("?", "", size=38)
        self._refresh_pending_badge()
        self._refresh_contacts()

    def _delete_single_message(self, msg: Message) -> None:
        self._vault.delete_message(msg.id)
        self._refresh_pending_badge()
        self._refresh_contacts()
        if self._active_peer == msg.peer_onion_address:
            self._load_chat(msg.peer_onion_address)

    def _copy_active_peer(self) -> None:
        if self._active_peer and self._active_peer != UNKNOWN_PEER_ID:
            QGuiApplication.clipboard().setText(self._active_peer)
            self._copy_peer_btn.setText("Copied ✓")
            QTimer.singleShot(1500, lambda: self._copy_peer_btn.setText("Copy .onion"))

    def _toggle_drawer(self) -> None:
        self._prefs.show_tor_drawer = not self._tor_drawer.isVisible()
        self._tor_drawer.setVisible(self._prefs.show_tor_drawer)
        save_ui_preferences(self._data_dir, self._prefs)

    def _toggle_sidebar(self) -> None:
        self._prefs.show_sidebar = not self._sidebar.isVisible()
        self._sidebar.setVisible(self._prefs.show_sidebar)
        save_ui_preferences(self._data_dir, self._prefs)

    def _open_appearance_dialog(self) -> None:
        dlg = AppearanceDialog(self._prefs, parent=self)
        dlg.preferences_changed.connect(self.apply_preferences)
        dlg.exec()

    def apply_preferences(self, prefs: UIPreferences, persist: bool = True) -> None:
        """Apply theme, accent color, font size, and panel visibility live across the UI."""
        self._prefs = prefs
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(build_stylesheet(prefs))

        self._sidebar.setVisible(prefs.show_sidebar)
        self._tor_drawer.setVisible(prefs.show_tor_drawer)
        self._tor_drawer.apply_theme()
        self._composer.update_height_for_font(prefs.clamped_font_size())
        self._msg_container.setStyleSheet(f"background-color: {COLORS['bg_deep']};")
        self._peer_name_lbl.setStyleSheet(
            f"font-size: {min(18, prefs.clamped_font_size() + 1)}px; font-weight: 700; background: transparent;"
        )
        self._peer_onion_lbl.setStyleSheet(
            f"font-family: monospace; font-size: {max(10, min(14, prefs.clamped_font_size() - 2))}px; "
            f"color: {COLORS['text_secondary']}; background: transparent;"
        )

        if self._vault.is_unlocked:
            self._render_contact_list()
            if self._active_peer:
                self._load_chat(self._active_peer)

        if persist:
            save_ui_preferences(self._data_dir, prefs)

    def _adjust_font_size(self, delta: int | None) -> None:
        if delta is None:
            self._prefs.font_size = DEFAULT_FONT_SIZE
        else:
            self._prefs.font_size = self._prefs.clamped_font_size() + delta
        self._prefs.font_size = self._prefs.clamped_font_size()
        self.apply_preferences(self._prefs)

    def _setup_shortcuts(self) -> None:
        bindings = [
            ("Ctrl+N", self._open_add_contact_dialog),
            ("Ctrl+F", lambda: (self._sidebar.setVisible(True), self._search_input.setFocus())),
            ("Ctrl+L", lambda: self._lock_vault() if self._vault.is_unlocked else None),
            ("Ctrl+D", self._toggle_drawer),
            ("Ctrl+B", self._toggle_sidebar),
            ("Ctrl+I", self._open_identity_dialog),
            ("Ctrl+,", self._open_appearance_dialog),
            ("Ctrl++", lambda: self._adjust_font_size(+1)),
            ("Ctrl+=", lambda: self._adjust_font_size(+1)),
            ("Ctrl+-", lambda: self._adjust_font_size(-1)),
            ("Ctrl+0", lambda: self._adjust_font_size(None)),
            ("Ctrl+Q", self.close),
        ]
        for seq, handler in bindings:
            sc = QShortcut(QKeySequence(seq), self)
            sc.activated.connect(handler)
            self._shortcuts.append(sc)

    def _refresh_pending_badge(self) -> None:
        if self._vault.is_unlocked:
            self._tor_drawer.update_pending_count(self._vault.get_pending_count())

    # -------------------------------------------------------------------------
    # Clean Shutdown
    # -------------------------------------------------------------------------

    def closeEvent(self, event: QCloseEvent) -> None:
        self._worker.stop()
        self._tor.stop()
        self._vault.lock_vault()
        super().closeEvent(event)
