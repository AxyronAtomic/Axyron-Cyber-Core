#!/usr/bin/env bash
set -euo pipefail
PREFIX="${PREFIX:-$HOME/Library/Application Support/Axyron-Core}"
VENV="$PREFIX/venv"
python3 -m venv "$VENV"
"$VENV/bin/pip" install --upgrade pip
"$VENV/bin/pip" install .
echo "Installed. Create launchd agent from core.service.os_service.render_launchd_plist output."
