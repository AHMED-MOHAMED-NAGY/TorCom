"""Application paths, security defaults, and filesystem permission helpers."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_DIR_NAME = "toronion"
DATABASE_FILENAME = "onion_vault.db"
SALT_FILENAME = "vault_salt.b64"
DEFAULT_ONION_VIRTUAL_PORT = 80
MAX_MESSAGE_CHARS = 16_384
MAX_LOG_LINES = 100

# Incoming messages from Month 2 Android peers that do not include a sender header
UNKNOWN_PEER_ID = "tor-peer"


def get_logo_path() -> Path:
    """Return the path to the bundled TorOnion logo PNG asset."""
    return Path(__file__).resolve().parent / "assets" / "logo.png"


def get_app_data_dir() -> Path:
    """Return the user-private data directory for TorOnion (~/.local/share/toronion on Linux)."""
    override = os.environ.get("TORONION_DATA_DIR")
    if override:
        base = Path(override).expanduser().resolve()
    elif sys.platform.startswith("linux"):
        xdg = os.environ.get("XDG_DATA_HOME")
        root = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "share"
        base = root / APP_DIR_NAME
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / APP_DIR_NAME
    else:
        appdata = os.environ.get("LOCALAPPDATA") or str(Path.home())
        base = Path(appdata) / APP_DIR_NAME

    base.mkdir(parents=True, exist_ok=True)
    restrict_path_permissions(base, is_dir=True)
    return base


def restrict_path_permissions(path: Path, is_dir: bool = False) -> None:
    """Restrict file/directory permissions to owner-only (0700 for dirs, 0600 for files) on POSIX."""
    if os.name != "posix":
        return
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        pass
