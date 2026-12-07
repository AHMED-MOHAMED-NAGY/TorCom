#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "=== TorOnion Desktop — Ubuntu Setup ==="
echo "[1/4] Installing system packages (tor, Python venv, Qt6/XCB, SQLCipher)..."
sudo apt-get update
sudo apt-get install -y \
    tor \
    python3-venv \
    python3-pip \
    libsqlcipher-dev \
    libxcb-cursor0 \
    libxkbcommon-x11-0 \
    libegl1 \
    libgl1

echo "[2/4] Creating Python virtual environment (.venv)..."
python3 -m venv .venv
source .venv/bin/activate

echo "[3/4] Installing Python dependencies..."
pip install --upgrade pip
if ! pip install -r requirements.txt; then
    echo "Fallback: installing sqlcipher3 from source against libsqlcipher-dev..."
    pip install PySide6 argon2-cffi cryptography sqlcipher3
fi

echo "[4/4] Creating desktop launcher..."
chmod +x "$SCRIPT_DIR/run.sh"
DESKTOP_DIR="${HOME}/.local/share/applications"
mkdir -p "$DESKTOP_DIR"
cat > "${DESKTOP_DIR}/toronion-desktop.desktop" <<EOF
[Desktop Entry]
Name=TorOnion Desktop
Comment=Decentralized Zero-Knowledge Tor v3 P2P Messenger
Exec=${SCRIPT_DIR}/run.sh
Icon=${SCRIPT_DIR}/toronion/assets/logo.png
Terminal=false
Type=Application
Categories=Network;InstantMessaging;
EOF

echo ""
echo "Setup complete! Launch the app with:"
echo "  ./run.sh"
