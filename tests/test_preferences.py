"""Unit tests for UI preferences persistence and dynamic theme/font stylesheet generation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from toronion.ui.preferences import (
    MAX_FONT_SIZE,
    MIN_FONT_SIZE,
    UIPreferences,
    load_ui_preferences,
    save_ui_preferences,
)
from toronion.ui.theme import THEMES, build_stylesheet


class TestUIPreferencesAndThemes(unittest.TestCase):
    def test_save_and_load_roundtrip_and_clamping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            prefs = UIPreferences(
                theme_name="whatsapp_dark",
                accent_color="#00A884",
                font_size=28,  # above MAX_FONT_SIZE -> should clamp
                compact_bubbles=True,
                show_tor_drawer=False,
                show_sidebar=True,
            )
            save_ui_preferences(data_dir, prefs)
            loaded = load_ui_preferences(data_dir)
            self.assertEqual(loaded.theme_name, "whatsapp_dark")
            self.assertEqual(loaded.accent_color, "#00A884")
            self.assertEqual(loaded.font_size, MAX_FONT_SIZE)
            self.assertTrue(loaded.compact_bubbles)
            self.assertFalse(loaded.show_tor_drawer)

    def test_all_themes_generate_valid_stylesheets(self) -> None:
        for theme_key in THEMES:
            prefs = UIPreferences(theme_name=theme_key, font_size=15)
            qss = build_stylesheet(prefs)
            self.assertIn("font-size: 15px;", qss)
            self.assertIn("QFrame#Sidebar", qss)

    def test_min_font_size_clamping(self) -> None:
        prefs = UIPreferences(font_size=4)
        self.assertEqual(prefs.clamped_font_size(), MIN_FONT_SIZE)

    def test_tor_drawer_hidden_by_default(self) -> None:
        prefs = UIPreferences()
        self.assertFalse(prefs.show_tor_drawer)


if __name__ == "__main__":
    unittest.main()
