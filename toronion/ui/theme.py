"""Multi-theme & dynamic font-size stylesheet generator for TorOnion Desktop."""

from __future__ import annotations

from toronion.ui.preferences import UIPreferences

THEMES: dict[str, dict[str, str]] = {
    "telegram_dark": {
        "label": "Telegram Dark",
        "bg_deep": "#0E1621",
        "bg_panel": "#17212B",
        "bg_elevated": "#1F2C38",
        "bg_hover": "#202B36",
        "bg_selected": "#2B5278",
        "bubble_out": "#2B5278",
        "bubble_in": "#182533",
        "bubble_out_text": "#F5F7FA",
        "border": "#101921",
        "border_subtle": "#23303E",
        "text_primary": "#F5F7FA",
        "text_secondary": "#8E9FAD",
        "text_muted": "#6C7E8E",
        "accent": "#5288C1",
        "accent_hover": "#6299D3",
        "green": "#4CAF50",
        "amber": "#FFB74D",
        "red": "#EF5350",
        "onion_purple": "#9C6ADE",
        "console_bg": "#091018",
        "console_text": "#9EB6CC",
    },
    "whatsapp_dark": {
        "label": "WhatsApp Dark",
        "bg_deep": "#0B141A",
        "bg_panel": "#111B21",
        "bg_elevated": "#202C33",
        "bg_hover": "#202C33",
        "bg_selected": "#2A3942",
        "bubble_out": "#005C4B",
        "bubble_in": "#202C33",
        "bubble_out_text": "#E9EDEF",
        "border": "#080F14",
        "border_subtle": "#222E35",
        "text_primary": "#E9EDEF",
        "text_secondary": "#8696A0",
        "text_muted": "#667781",
        "accent": "#00A884",
        "accent_hover": "#06CF9C",
        "green": "#00A884",
        "amber": "#FFB74D",
        "red": "#F15C6D",
        "onion_purple": "#B388FF",
        "console_bg": "#070D11",
        "console_text": "#9CB3B0",
    },
    "tor_midnight": {
        "label": "Tor Midnight",
        "bg_deep": "#0F0C18",
        "bg_panel": "#171224",
        "bg_elevated": "#221B35",
        "bg_hover": "#261E3B",
        "bg_selected": "#3B2866",
        "bubble_out": "#512DA8",
        "bubble_in": "#1F1830",
        "bubble_out_text": "#F6F3FF",
        "border": "#0A0810",
        "border_subtle": "#2E2447",
        "text_primary": "#F3EEFF",
        "text_secondary": "#A599C4",
        "text_muted": "#7C7099",
        "accent": "#9C6ADE",
        "accent_hover": "#B287ED",
        "green": "#4CAF50",
        "amber": "#FFB74D",
        "red": "#EF5350",
        "onion_purple": "#BA8CFF",
        "console_bg": "#0A0712",
        "console_text": "#B9A9DB",
    },
    "clean_light": {
        "label": "Clean Light",
        "bg_deep": "#ECEFF4",
        "bg_panel": "#FFFFFF",
        "bg_elevated": "#F2F5F8",
        "bg_hover": "#E6ECF2",
        "bg_selected": "#D6E8FA",
        "bubble_out": "#D9FDD3",
        "bubble_in": "#FFFFFF",
        "bubble_out_text": "#111B21",
        "border": "#D8DEE9",
        "border_subtle": "#CBD5E1",
        "text_primary": "#111B21",
        "text_secondary": "#54656F",
        "text_muted": "#667781",
        "accent": "#2B7DE9",
        "accent_hover": "#1B6BD4",
        "green": "#1B8A5A",
        "amber": "#C77700",
        "red": "#D32F2F",
        "onion_purple": "#7E57C2",
        "console_bg": "#182028",
        "console_text": "#D0E0EE",
    },
}

ACCENT_SWATCHES: list[tuple[str, str]] = [
    ("Theme Default", ""),
    ("Telegram Blue", "#5288C1"),
    ("WhatsApp Emerald", "#00A884"),
    ("Tor Purple", "#7E57C2"),
    ("Ocean Teal", "#00897B"),
    ("Coral", "#E05A5A"),
    ("Amber Gold", "#D98A1A"),
]

AVATAR_PALETTE = [
    "#E17076",
    "#FAA774",
    "#A695E7",
    "#7BC862",
    "#6EC9CB",
    "#65AADD",
    "#EE7AAE",
]

# Active palette reference (updated whenever theme changes)
COLORS: dict[str, str] = dict(THEMES["telegram_dark"])


def avatar_color_for(seed: str) -> str:
    if not seed:
        return AVATAR_PALETTE[0]
    total = sum(ord(c) for c in seed)
    return AVATAR_PALETTE[total % len(AVATAR_PALETTE)]


def _darken_hex(hex_color: str, factor: float = 0.72) -> str:
    cleaned = hex_color.lstrip("#")
    if len(cleaned) != 6:
        return hex_color
    try:
        r = max(0, min(255, int(int(cleaned[0:2], 16) * factor)))
        g = max(0, min(255, int(int(cleaned[2:4], 16) * factor)))
        b = max(0, min(255, int(int(cleaned[4:6], 16) * factor)))
        return f"#{r:02X}{g:02X}{b:02X}"
    except ValueError:
        return hex_color


def get_palette(prefs: UIPreferences | None = None) -> dict[str, str]:
    """Return a resolved color dictionary for the given preferences."""
    theme_key = prefs.theme_name if prefs and prefs.theme_name in THEMES else "telegram_dark"
    palette = dict(THEMES[theme_key])
    if prefs and prefs.accent_color.strip():
        custom = prefs.accent_color.strip()
        palette["accent"] = custom
        palette["accent_hover"] = custom
        if theme_key != "clean_light":
            palette["bubble_out"] = _darken_hex(custom, 0.78)
            palette["bg_selected"] = _darken_hex(custom, 0.55)
    return palette


def build_stylesheet(prefs: UIPreferences | None = None) -> str:
    """Build the full Qt QSS stylesheet for the chosen theme, accent, and font size."""
    p = get_palette(prefs)
    COLORS.clear()
    COLORS.update(p)

    font_px = prefs.clamped_font_size() if prefs else 13
    # Keep toolbar/button chrome readable without overflowing fixed-width panels at 18–20px
    chrome_px = max(11, min(15, font_px))

    return f"""
QWidget {{
    background-color: {p["bg_deep"]};
    color: {p["text_primary"]};
    font-family: "Inter", "Ubuntu", "Segoe UI", "Noto Sans", sans-serif;
    font-size: {chrome_px}px;
}}

QMainWindow {{
    background-color: {p["bg_deep"]};
}}

QFrame#Sidebar, QFrame#HeaderBar, QFrame#ComposerBar, QFrame#TorDrawer, QFrame#AuthCard {{
    background-color: {p["bg_panel"]};
}}

QFrame#AuthCard {{
    border: 1px solid {p["border_subtle"]};
    border-radius: 16px;
}}

QFrame#Sidebar {{
    border-right: 1px solid {p["border"]};
}}

QFrame#TorDrawer {{
    border-left: 1px solid {p["border"]};
}}

QFrame#HeaderBar {{
    border-bottom: 1px solid {p["border"]};
}}

QFrame#ComposerBar {{
    border-top: 1px solid {p["border"]};
}}

QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QSpinBox {{
    background-color: {p["bg_elevated"]};
    color: {p["text_primary"]};
    border: 1px solid {p["border_subtle"]};
    border-radius: 10px;
    padding: 7px 12px;
    font-size: {font_px}px;
    selection-background-color: {p["accent"]};
}}

QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus {{
    border: 1px solid {p["accent"]};
}}

QPushButton {{
    background-color: {p["bg_elevated"]};
    color: {p["text_primary"]};
    border: 1px solid {p["border_subtle"]};
    border-radius: 8px;
    padding: 6px 12px;
    font-size: {chrome_px}px;
    font-weight: 500;
}}

QPushButton:hover {{
    background-color: {p["bg_hover"]};
    border-color: {p["accent"]};
}}

QPushButton:disabled {{
    color: {p["text_muted"]};
}}

QPushButton#PrimaryBtn {{
    background-color: {p["accent"]};
    color: #FFFFFF;
    border: none;
    font-weight: 600;
}}

QPushButton#PrimaryBtn:hover {{
    background-color: {p["accent_hover"]};
}}

QPushButton#DangerBtn {{
    background-color: #3D1F24;
    color: #FF8A80;
    border: 1px solid #6E2D35;
}}

QPushButton#DangerBtn:hover {{
    background-color: #53262D;
}}

QPushButton#IconBtn {{
    background-color: transparent;
    border: none;
    border-radius: 8px;
    padding: 5px 7px;
    color: {p["text_secondary"]};
    font-size: {chrome_px}px;
}}

QPushButton#IconBtn:hover {{
    background-color: {p["bg_hover"]};
    color: {p["text_primary"]};
}}

QListWidget {{
    background-color: {p["bg_panel"]};
    border: none;
    outline: none;
}}

QListWidget::item {{
    border: none;
    padding: 0px;
}}

QListWidget::item:selected {{
    background-color: {p["bg_selected"]};
}}

QListWidget::item:hover:!selected {{
    background-color: {p["bg_hover"]};
}}

QScrollArea {{
    background-color: {p["bg_deep"]};
    border: none;
}}

QScrollBar:vertical {{
    background: transparent;
    width: 7px;
    margin: 2px;
}}

QScrollBar::handle:vertical {{
    background: {p["border_subtle"]};
    border-radius: 3px;
    min-height: 28px;
}}

QScrollBar::handle:vertical:hover {{
    background: {p["accent"]};
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
}}

QProgressBar {{
    background-color: {p["bg_deep"]};
    border: 1px solid {p["border_subtle"]};
    border-radius: 5px;
    height: 8px;
    text-align: center;
}}

QProgressBar::chunk {{
    background-color: {p["green"]};
    border-radius: 4px;
}}

QDialog {{
    background-color: {p["bg_panel"]};
}}

QCheckBox {{
    spacing: 8px;
    background: transparent;
}}

QMenu {{
    background-color: {p["bg_panel"]};
    color: {p["text_primary"]};
    border: 1px solid {p["border_subtle"]};
    border-radius: 8px;
    padding: 4px;
}}

QMenu::item {{
    padding: 6px 18px;
    border-radius: 5px;
}}

QMenu::item:selected {{
    background-color: {p["bg_selected"]};
}}

QMenu::separator {{
    height: 1px;
    background: {p["border_subtle"]};
    margin: 4px 8px;
}}
"""


APP_STYLESHEET = build_stylesheet()
