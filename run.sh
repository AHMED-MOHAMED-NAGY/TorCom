#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ ! -d ".venv" ]]; then
    echo "Virtual environment not found. Run ./install_ubuntu.sh first."
    exit 1
fi

if ! "$SCRIPT_DIR/.venv/bin/python" -c "import cryptography" 2>/dev/null; then
    echo "Installing missing Month 3 dependency (cryptography)..."
    "$SCRIPT_DIR/.venv/bin/pip" install -q "cryptography>=42.0.0"
fi

exec "$SCRIPT_DIR/.venv/bin/python" "$SCRIPT_DIR/main.py" "$@"
