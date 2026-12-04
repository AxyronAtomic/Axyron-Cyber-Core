#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"
PREFIX="${PREFIX:-$HOME/Library/Application Support/Axyron-Core}"
VENV="$PREFIX/venv"
UV_DIR="$PREFIX/bin"
PYTHON_INSTALL_DIR="$PREFIX/python"
CONFIG_DIR="$PREFIX/config"
TRUST_DIR="$PREFIX/trust"
CONFIG="$CONFIG_DIR/service.json"
KEYS="$TRUST_DIR/core-license-keys.json"
RELEASE_PUBLIC_KEY="$TRUST_DIR/axyron-release-ed25519.pub"

mkdir -p "$CONFIG_DIR" "$TRUST_DIR" "$UV_DIR" "$PYTHON_INSTALL_DIR"
chmod 700 "$PREFIX" "$CONFIG_DIR" "$TRUST_DIR" "$UV_DIR" "$PYTHON_INSTALL_DIR"
# uv is a verified standalone binary; use it to provision the pinned CPython
# runtime so installation does not depend on a preinstalled system Python.
export UV_INSTALL_DIR="$UV_DIR"
export UV_PYTHON_INSTALL_DIR="$PYTHON_INSTALL_DIR"
export UV_NO_MODIFY_PATH=1
export UV_PROJECT_ENVIRONMENT="$VENV"
bash "$ROOT_DIR/scripts/install/install_uv_verified.sh"
"$UV_DIR/uv" --version
"$UV_DIR/uv" python install 3.12.16 --managed-python
"$UV_DIR/uv" venv --python 3.12.16 --managed-python "$VENV"
"$UV_DIR/uv" lock --project "$ROOT_DIR"
"$UV_DIR/uv" sync --project "$ROOT_DIR" --python "$VENV/bin/python" --no-dev --no-editable

# Optional first-client bootstrap from an independently authenticated source.
if [[ -n "${AXYRON_CORE_LICENSE_KEYRING_SOURCE:-}" ]]; then
  "$VENV/bin/python" "$ROOT_DIR/scripts/install/provision_license_keyring.py" \
    --source "$AXYRON_CORE_LICENSE_KEYRING_SOURCE" --destination "$KEYS"
fi


# Fetch and pin the release-verification PUBLIC key from AXYRON Platform.
# The installer fails closed if Platform cannot provide the authenticated key.
"$VENV/bin/python" "$ROOT_DIR/scripts/install/provision_release_public_key.py" "$RELEASE_PUBLIC_KEY"
# Create or migrate service.json with JSON-safe paths and an atomic replacement.
"$VENV/bin/python" - "$CONFIG" "$KEYS" <<'PY'
import json
import os
import pathlib
import stat
import sys
import tempfile

config_path = pathlib.Path(sys.argv[1])
keys_path = sys.argv[2]
parent = config_path.parent
if config_path.is_symlink():
    raise SystemExit("Refusing symlink service config")
if config_path.exists():
    info = config_path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise SystemExit("Service config must be a regular file")
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Invalid existing CORE service config: {exc}")
    if not isinstance(data, dict):
        raise SystemExit("CORE service config must be a JSON object")
else:
    data = {"host": "127.0.0.1", "port": 8765}
data["license_required"] = True
data["license_public_keys_path"] = keys_path
fd, temporary_name = tempfile.mkstemp(prefix=".service.json.", dir=parent)
try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(data, indent=2) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary_name, 0o600)
    os.replace(temporary_name, config_path)
    dir_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
finally:
    try:
        os.unlink(temporary_name)
    except FileNotFoundError:
        pass
PY
chmod 600 "$CONFIG"
# Install the launchd agent definition without starting it before license activation.
"$VENV/bin/python" "$ROOT_DIR/scripts/service/install_launchd_user.py" --prefix "$PREFIX"


echo "CORE installed. Production service config: $CONFIG"
echo "Provision the trusted ATOMIC public key at $KEYS, then activate this installation:"
echo "  $VENV/bin/axyron-core core-activate --license-public-keys \"$KEYS\""
echo "After activation, load the native launchd agent:"
echo "  launchctl bootstrap gui/$(id -u) \"$HOME/Library/LaunchAgents/com.axyron.atomic-core.plist\""
echo "To remove only the launchd agent later (preserving all application data):"
echo "  \"$VENV/bin/python\" \"$ROOT_DIR/scripts/service/uninstall_launchd_user.py\" --prefix \"$PREFIX\""
