#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"
PREFIX="${PREFIX:-$HOME/.local/share/axyron-core}"
VENV="$PREFIX/venv"
CONFIG_DIR="$PREFIX/config"
TRUST_DIR="$PREFIX/trust"
CONFIG="$CONFIG_DIR/service.json"
KEYS="$TRUST_DIR/core-license-keys.json"
RELEASE_PUBLIC_KEY="$TRUST_DIR/axyron-release-ed25519.pub"

mkdir -p "$CONFIG_DIR" "$TRUST_DIR"
chmod 700 "$PREFIX" "$CONFIG_DIR" "$TRUST_DIR"
python3 -m venv "$VENV"
export UV_INSTALL_DIR="$VENV/bin"
export UV_NO_MODIFY_PATH=1
export UV_PROJECT_ENVIRONMENT="$VENV"
curl --proto '=https' --tlsv1.2 -LsSf https://astral.sh/uv/0.13.6/install.sh | sh
"$VENV/bin/uv" --version
"$VENV/bin/uv" lock --project "$ROOT_DIR"
"$VENV/bin/uv" sync --project "$ROOT_DIR" --python "$VENV/bin/python" --no-dev --no-editable

# Optional first-client bootstrap: source must come from an independently
# authenticated operator channel, never from the release artifact itself.
if [[ -n "${AXYRON_CORE_LICENSE_KEYRING_SOURCE:-}" ]]; then
  "$VENV/bin/python" "$ROOT_DIR/scripts/install/provision_license_keyring.py" \
    --source "$AXYRON_CORE_LICENSE_KEYRING_SOURCE" --destination "$KEYS"
fi


# Fetch and pin the release-verification PUBLIC key from AXYRON Platform.
# The installer fails closed if Platform cannot provide the authenticated key.
"$VENV/bin/python" "$ROOT_DIR/scripts/install/provision_release_public_key.py" "$RELEASE_PUBLIC_KEY"
# Create or migrate service.json with JSON-safe paths and an atomic replacement.
python3 - "$CONFIG" "$KEYS" <<'PY'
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

# Migrate existing configs without discarding user settings; licensing must fail closed.
python3 - "$CONFIG" "$KEYS" <<'PY'
import json
import pathlib
import sys

config_path = pathlib.Path(sys.argv[1])
keys_path = sys.argv[2]
try:
    data = json.loads(config_path.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as exc:
    raise SystemExit(f"Invalid existing CORE service config: {exc}")
if not isinstance(data, dict):
    raise SystemExit("CORE service config must be a JSON object")
data["license_required"] = True
data["license_public_keys_path"] = keys_path
temporary = config_path.with_suffix(config_path.suffix + ".tmp")
temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
temporary.replace(config_path)
PY
chmod 600 "$CONFIG"

echo "CORE installed. Production service config: $CONFIG"
echo "Provision the trusted ATOMIC public key at $KEYS, then activate this installation:"
echo "  $VENV/bin/axyron-core core-activate --license-public-keys $KEYS"
echo "After activation, start the protected local service:"
echo "  $VENV/bin/axyron-core serve --config $CONFIG"
