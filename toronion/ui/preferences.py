"""Persisted non-sensitive UI/UX preferences (theme, accent color, font size, view toggles)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

PREFS_FILENAME = "ui_prefs.json"

MIN_FONT_SIZE = 10
MAX_FONT_SIZE = 20
DEFAULT_FONT_SIZE = 13


@dataclass
class UIPreferences:
    """User-customizable appearance and view settings (contains zero secrets)."""

    theme_name: str = "telegram_dark"
    accent_color: str = ""  # Empty string means use the selected theme's default accent
    font_size: int = DEFAULT_FONT_SIZE
    compact_bubbles: bool = False
    show_tor_drawer: bool = False
    show_sidebar: bool = True

    def clamped_font_size(self) -> int:
        return max(MIN_FONT_SIZE, min(MAX_FONT_SIZE, int(self.font_size)))


def load_ui_preferences(data_dir: Path) -> UIPreferences:
    path = Path(data_dir) / PREFS_FILENAME
    if not path.exists():
        return UIPreferences()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return UIPreferences()
        prefs = UIPreferences(
            theme_name=str(raw.get("theme_name", "telegram_dark")),
            accent_color=str(raw.get("accent_color", "")),
            font_size=int(raw.get("font_size", DEFAULT_FONT_SIZE)),
            compact_bubbles=bool(raw.get("compact_bubbles", False)),
            show_tor_drawer=bool(raw.get("show_tor_drawer", False)),
            show_sidebar=bool(raw.get("show_sidebar", True)),
        )
        prefs.font_size = prefs.clamped_font_size()
        return prefs
    except (OSError, ValueError, TypeError):
        return UIPreferences()


def save_ui_preferences(data_dir: Path, prefs: UIPreferences) -> None:
    path = Path(data_dir) / PREFS_FILENAME
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        prefs.font_size = prefs.clamped_font_size()
        path.write_text(json.dumps(asdict(prefs), indent=2), encoding="utf-8")
    except OSError:
        pass
