#!/usr/bin/env bash
set -euo pipefail
PREFIX="${PREFIX:-$HOME/.local/share/axyron-core}"
VENV="$PREFIX/venv"
python3 -m venv "$VENV"
"$VENV/bin/pip" install --upgrade pip
"$VENV/bin/pip" install .
echo "Installed. Run: $VENV/bin/axyron-core bootstrap-admin --principal-id <id>"
