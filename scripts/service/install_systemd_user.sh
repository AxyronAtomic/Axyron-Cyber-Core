#!/usr/bin/env bash
set -euo pipefail
PORT="${PORT:-8765}"
EXEC_START="${EXEC_START:-axyron-core serve --port ${PORT}}"
UNIT_PATH="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/axyron-core.service"
python3 - <<PY
from core.service.systemd import write_systemd_user_unit
write_systemd_user_unit("${UNIT_PATH}", exec_start="${EXEC_START}")
print("${UNIT_PATH}")
PY
systemctl --user daemon-reload
systemctl --user enable --now axyron-core.service
systemctl --user status --no-pager axyron-core.service || true
