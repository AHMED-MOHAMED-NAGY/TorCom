"""Appearance, Theme, Font Size & View Panel Settings Dialog with Live Preview."""

from __future__ import annotations

from dataclasses import replace

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QColorDialog,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSlider,
    QVBoxLayout,
    QWidget,
)

from toronion.ui.preferences import (
    DEFAULT_FONT_SIZE,
    MAX_FONT_SIZE,
    MIN_FONT_SIZE,
    UIPreferences,
)
from toronion.ui.theme import ACCENT_SWATCHES, COLORS, THEMES


class AppearanceDialog(QDialog):
    """Live-preview UI/UX customization panel (theme, accent color, font size, view toggles)."""

    preferences_changed = Signal(object)  # UIPreferences

    def __init__(self, prefs: UIPreferences, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._prefs = replace(prefs)
        self.setWindowTitle("Appearance & View Settings")
        self.setMinimumWidth(500)
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(14)

        title = QLabel("Appearance & View Panel")
        title.setStyleSheet("font-size: 18px; font-weight: 700; background: transparent;")
        layout.addWidget(title)

        sub = QLabel("Customize color theme, accent bubbles, font size, and panel layout live.")
        sub.setStyleSheet(f"color: {COLORS['text_secondary']}; background: transparent;")
        layout.addWidget(sub)

        # --- Theme Preset ---
        theme_row = QHBoxLayout()
        theme_lbl = QLabel("Color Theme")
        theme_lbl.setStyleSheet("font-weight: 600; background: transparent;")
        theme_row.addWidget(theme_lbl, 1)

        self._theme_combo = QComboBox()
        self._theme_combo.setMinimumWidth(200)
        for key, data in THEMES.items():
            self._theme_combo.addItem(data["label"], key)
        idx = self._theme_combo.findData(self._prefs.theme_name)
        if idx >= 0:
            self._theme_combo.setCurrentIndex(idx)
        self._theme_combo.currentIndexChanged.connect(self._on_theme_changed)
        theme_row.addWidget(self._theme_combo)
        layout.addLayout(theme_row)

        # --- Accent / Bubble Color Swatches ---
        accent_lbl = QLabel("Accent & Outgoing Bubble Color")
        accent_lbl.setStyleSheet("font-weight: 600; background: transparent;")
        layout.addWidget(accent_lbl)

        swatch_row = QHBoxLayout()
        swatch_row.setSpacing(8)
        for label, hex_val in ACCENT_SWATCHES:
            btn = QPushButton("Auto" if not hex_val else "")
            btn.setToolTip(label)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            if not hex_val:
                btn.setFixedHeight(30)
                btn.setMinimumWidth(52)
            else:
                btn.setFixedSize(30, 30)
                btn.setStyleSheet(
                    f"QPushButton {{ background-color: {hex_val}; border-radius: 15px; "
                    f"border: 2px solid rgba(255,255,255,0.25); padding: 0px; }}"
                    f"QPushButton:hover {{ border: 2px solid #FFFFFF; }}"
                )
            btn.clicked.connect(lambda _=False, c=hex_val: self._set_accent(c))
            swatch_row.addWidget(btn)

        custom_btn = QPushButton("Custom...")
        custom_btn.clicked.connect(self._pick_custom_color)
        swatch_row.addWidget(custom_btn)
        swatch_row.addStretch(1)
        layout.addLayout(swatch_row)

        # --- Font Size Slider ---
        font_hdr = QHBoxLayout()
        font_lbl = QLabel("Font Size")
        font_lbl.setStyleSheet("font-weight: 600; background: transparent;")
        font_hdr.addWidget(font_lbl, 1)

        self._font_val_lbl = QLabel(f"{self._prefs.font_size} px")
        self._font_val_lbl.setStyleSheet(
            f"font-family: monospace; color: {COLORS['accent']}; font-weight: 700; background: transparent;"
        )
        font_hdr.addWidget(self._font_val_lbl)
        layout.addLayout(font_hdr)

        slider_row = QHBoxLayout()
        small_a = QLabel("A")
        small_a.setStyleSheet("font-size: 11px; background: transparent;")
        slider_row.addWidget(small_a)

        self._font_slider = QSlider(Qt.Orientation.Horizontal)
        self._font_slider.setRange(MIN_FONT_SIZE, MAX_FONT_SIZE)
        self._font_slider.setValue(self._prefs.clamped_font_size())
        self._font_slider.setTickPosition(QSlider.TickPosition.TicksBelow)
        self._font_slider.setTickInterval(2)
        self._font_slider.valueChanged.connect(self._on_font_changed)
        slider_row.addWidget(self._font_slider, 1)

        big_a = QLabel("A")
        big_a.setStyleSheet("font-size: 18px; font-weight: 700; background: transparent;")
        slider_row.addWidget(big_a)
        layout.addLayout(slider_row)

        # --- View Panel Toggles ---
        view_lbl = QLabel("View Panels & Chat Density")
        view_lbl.setStyleSheet("font-weight: 600; background: transparent;")
        layout.addWidget(view_lbl)

        self._chk_drawer = QCheckBox("Show Tor v3 & Security Diagnostics Drawer (Ctrl+D)")
        self._chk_drawer.setChecked(self._prefs.show_tor_drawer)
        self._chk_drawer.toggled.connect(self._on_toggles_changed)
        layout.addWidget(self._chk_drawer)

        self._chk_sidebar = QCheckBox("Show Contacts Sidebar (Ctrl+B)")
        self._chk_sidebar.setChecked(self._prefs.show_sidebar)
        self._chk_sidebar.toggled.connect(self._on_toggles_changed)
        layout.addWidget(self._chk_sidebar)

        self._chk_compact = QCheckBox("Compact chat bubbles (fit more messages on screen)")
        self._chk_compact.setChecked(self._prefs.compact_bubbles)
        self._chk_compact.toggled.connect(self._on_toggles_changed)
        layout.addWidget(self._chk_compact)

        # --- Keyboard & Terminal Shortcuts Cheat Sheet ---
        shortcuts_box = QFrame()
        shortcuts_box.setObjectName("ShortcutsBox")
        shortcuts_box.setStyleSheet(
            f"QFrame#ShortcutsBox {{ background-color: {COLORS['bg_deep']}; "
            f"border: 1px solid {COLORS['border_subtle']}; border-radius: 10px; }}"
        )
        sb_layout = QVBoxLayout(shortcuts_box)
        sb_layout.setContentsMargins(12, 10, 12, 10)
        sb_layout.setSpacing(4)

        sc_title = QLabel("Keyboard & Terminal Shortcuts")
        sc_title.setStyleSheet("font-weight: 700; font-size: 12px; background: transparent;")
        sb_layout.addWidget(sc_title)

        sc_text = QLabel(
            "• Ctrl+C (Terminal): Cleanly stop Tor daemon, lock vault & exit\n"
            "• Ctrl+N: New Tor v3 chat   • Ctrl+F: Search peers   • Ctrl+L: Lock vault\n"
            "• Ctrl+D: Toggle Tor Drawer • Ctrl+B: Toggle Sidebar • Ctrl+I: My .onion ID\n"
            "• Ctrl++ / Ctrl+- / Ctrl+0: Zoom font size   • Ctrl+Q: Quit cleanly"
        )
        sc_text.setStyleSheet(
            f"font-family: monospace; font-size: 11px; color: {COLORS['text_secondary']}; background: transparent;"
        )
        sb_layout.addWidget(sc_text)
        layout.addWidget(shortcuts_box)

        # --- Footer Buttons ---
        btn_row = QHBoxLayout()
        reset_btn = QPushButton("Reset Defaults")
        reset_btn.clicked.connect(self._reset_defaults)
        btn_row.addWidget(reset_btn)

        btn_row.addStretch(1)
        close_btn = QPushButton("Done")
        close_btn.setObjectName("PrimaryBtn")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

    def _on_theme_changed(self) -> None:
        key = self._theme_combo.currentData()
        if key:
            self._prefs.theme_name = str(key)
            self._emit()

    def _set_accent(self, hex_color: str) -> None:
        self._prefs.accent_color = hex_color
        self._emit()

    def _pick_custom_color(self) -> None:
        initial = QColor(self._prefs.accent_color or COLORS["accent"])
        chosen = QColorDialog.getColor(initial, self, "Choose Accent Color")
        if chosen.isValid():
            self._prefs.accent_color = chosen.name()
            self._emit()

    def _on_font_changed(self, value: int) -> None:
        self._prefs.font_size = value
        self._font_val_lbl.setText(f"{value} px")
        self._emit()

    def _on_toggles_changed(self) -> None:
        self._prefs.show_tor_drawer = self._chk_drawer.isChecked()
        self._prefs.show_sidebar = self._chk_sidebar.isChecked()
        self._prefs.compact_bubbles = self._chk_compact.isChecked()
        self._emit()

    def _reset_defaults(self) -> None:
        self._prefs = UIPreferences(font_size=DEFAULT_FONT_SIZE)
        idx = self._theme_combo.findData(self._prefs.theme_name)
        if idx >= 0:
            self._theme_combo.setCurrentIndex(idx)
        self._font_slider.setValue(self._prefs.font_size)
        self._chk_drawer.setChecked(self._prefs.show_tor_drawer)
        self._chk_sidebar.setChecked(self._prefs.show_sidebar)
        self._chk_compact.setChecked(self._prefs.compact_bubbles)
        self._emit()

    def _emit(self) -> None:
        self.preferences_changed.emit(replace(self._prefs))
        self.adjustSize()
