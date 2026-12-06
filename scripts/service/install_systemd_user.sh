#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

if ! command -v systemctl >/dev/null 2>&1 || ! systemctl --user show-environment >/dev/null 2>&1; then
  echo "A running systemd user manager is required; no unit was written." >&2
  exit 2
fi

SYSTEMD_VERSION="$(systemctl --version 2>/dev/null | awk 'NR == 1 { print $2 }')" || SYSTEMD_VERSION=""
if [[ ! "$SYSTEMD_VERSION" =~ ^[0-9]+$ ]] || (( SYSTEMD_VERSION < 233 )); then
  echo "systemd >= 233 is required for the configured service sandbox; no unit was written." >&2
  exit 2
fi

PREFIX="${PREFIX:-$HOME/.local/share/axyron-core}"
VENV="$PREFIX/venv"
CONFIG="$PREFIX/config/service.json"
UNIT_PATH="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/axyron-core.service"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/axyron-core/state"

# Never replace an existing unit implicitly: it may be managed by another
# installation or contain operator changes. Require the explicit uninstall
# path before installing a different unit.
if [[ -e "$UNIT_PATH" || -L "$UNIT_PATH" ]]; then
  echo "A user unit already exists at $UNIT_PATH; refusing to overwrite it." >&2
  echo "Review it, then run scripts/service/uninstall_systemd_user.sh before reinstalling." >&2
  exit 4
fi

UNIT_INSTALLED=0
UNIT_DEVICE_INODE=""
resolved_fragment_path() {
  systemctl --user show --property=FragmentPath --value axyron-core.service 2>/dev/null || true
}
cleanup_failed_install() {
  local status=$?
  local fragment="" current_identity=""
  if (( status != 0 && UNIT_INSTALLED == 1 )); then
    fragment="$(resolved_fragment_path)"
    # Never stop/disable a different provider's service with the same unit
    # name. Only touch systemd when it resolves to this exact installed path.
    if [[ "$fragment" == "$UNIT_PATH" ]]; then
      systemctl --user disable --now axyron-core.service >/dev/null 2>&1 || true
    fi
    if [[ -n "$UNIT_DEVICE_INODE" && -f "$UNIT_PATH" && ! -L "$UNIT_PATH" ]]; then
      current_identity="$(stat -c '%d:%i' -- "$UNIT_PATH" 2>/dev/null || true)"
      if [[ "$current_identity" == "$UNIT_DEVICE_INODE" ]]; then
        rm -- "$UNIT_PATH"
      fi
    fi
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  return "$status"
}
trap cleanup_failed_install EXIT

if [[ ! -x "$VENV/bin/axyron-core" || ! -x "$VENV/bin/python" ]]; then
  echo "Axyron-Core virtual environment is missing: run scripts/install/linux.sh first." >&2
  exit 2
fi
if [[ ! -f "$CONFIG" ]]; then
  echo "Service config is missing: $CONFIG" >&2
  exit 2
fi

# Do not install/start a customer service without its pinned license trust file.
KEYS_PATH="$("$VENV/bin/python" - "$CONFIG" <<'PY'
import json
import pathlib
import sys

config = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if not isinstance(config, dict) or config.get("license_required") is not True:
    raise SystemExit("service config must enforce license_required=true")
keys = config.get("license_public_keys_path")
if not isinstance(keys, str) or not keys.strip():
    raise SystemExit("service config must define license_public_keys_path")
key_path = pathlib.Path(keys).expanduser()
if not key_path.is_absolute():
    raise SystemExit("license_public_keys_path must be absolute")
if not key_path.is_file():
    raise SystemExit(f"pinned license public-key file is missing: {key_path}")
print(key_path)
PY
)"

# Keep mutable state confined to the installation and documented per-user state root.
mkdir -p "$STATE_DIR" "$PREFIX/trust"
chmod 700 "$PREFIX" "$PREFIX/config" "$PREFIX/trust" "$STATE_DIR"

# Quote executable and config as systemd ExecStart arguments (not shell syntax).
EXEC_START="\"$VENV/bin/axyron-core\" serve --config \"$CONFIG\""
"$VENV/bin/python" - "$UNIT_PATH" "$EXEC_START" "$PREFIX" "$STATE_DIR" "$CONFIG" <<'PY'
import json
import os
import pathlib
import stat
import sys
from core.service.systemd import write_systemd_user_unit

unit_path, exec_start, prefix, state_dir, config_path = sys.argv[1:]
config = json.loads(pathlib.Path(config_path).read_text(encoding="utf-8"))
if not isinstance(config, dict):
    raise SystemExit("service config must be a JSON object")

prefix_root = pathlib.Path(prefix).resolve(strict=True)
state_root = pathlib.Path(state_dir).resolve(strict=True)
allowed_roots = (prefix_root, state_root)
writable = {prefix_root, state_root}

for name in (
    "state_db", "identity_db", "audit_db", "capability_db",
    "tool_permission_db", "assessment_outbox_alert_path",
):
    configured = config.get(name)
    if configured in (None, ""):
        continue
    if not isinstance(configured, str) or "\x00" in configured:
        raise SystemExit(f"{name} must be a valid filesystem path")
    db_path = pathlib.Path(configured).expanduser()
    if not db_path.is_absolute():
        db_path = prefix_root / db_path

    # A customer config must not widen the systemd sandbox to arbitrary host
    # directories. Resolve existing symlink components before checking scope.
    parent = db_path.parent.resolve(strict=False)
    if not any(parent == root or root in parent.parents for root in allowed_roots):
        raise SystemExit(
            f"{name} resolves outside the permitted installation/state directories: {parent}"
        )

    try:
        info = db_path.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and (
        stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
    ):
        raise SystemExit(f"{name} must be a regular file and must not be a symlink")

    parent.mkdir(parents=True, exist_ok=True)
    writable.add(parent)

write_systemd_user_unit(
    unit_path,
    exec_start=exec_start,
    working_directory=prefix,
    environment={"XDG_STATE_HOME": str(pathlib.Path(state_dir).parent.parent)},
    read_write_paths=[str(path) for path in writable],
)
print(unit_path)
PY
UNIT_INSTALLED=1
UNIT_DEVICE_INODE="$(stat -c '%d:%i' -- "$UNIT_PATH")"

systemctl --user daemon-reload
FRAGMENT_PATH="$(resolved_fragment_path)"
if [[ "$FRAGMENT_PATH" != "$UNIT_PATH" ]]; then
  echo "systemd resolved axyron-core.service to an unexpected unit; refusing to enable it." >&2
  echo "Resolved FragmentPath: ${FRAGMENT_PATH:-<empty>}" >&2
  echo "Expected unit path: $UNIT_PATH" >&2
  exit 4
fi
systemctl --user enable --now axyron-core.service
systemctl --user is-active --quiet axyron-core.service
echo "Axyron-Core user service is active."
echo "Unit: $UNIT_PATH"
echo "Config: $CONFIG"
echo "Pinned license key: $KEYS_PATH"
echo "State directory: $STATE_DIR"
trap - EXIT
PORT="$("$VENV/bin/python" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("port",8765))' "$CONFIG")"
echo "Check health with: $VENV/bin/axyron-core status --port $PORT"
