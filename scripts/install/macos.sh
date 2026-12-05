#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

LOCKFILE="$ROOT_DIR/uv.lock"
[[ -f "$LOCKFILE" && ! -L "$LOCKFILE" ]] || {
  echo "A reviewed, committed uv.lock is required; refusing dynamic dependency resolution." >&2
  exit 2
}
PREFIX="${PREFIX:-$HOME/Library/Application Support/Axyron-Core}"
VENV="$PREFIX/venv"
UV_DIR="$PREFIX/bin"
PYTHON_INSTALL_DIR="$PREFIX/python"
CONFIG_DIR="$PREFIX/config"
TRUST_DIR="$PREFIX/trust"
CONFIG="$CONFIG_DIR/service.json"
KEYS="$TRUST_DIR/core-license-keys.json"
RELEASE_PUBLIC_KEY="$TRUST_DIR/axyron-release-ed25519.pub"
INTEGRITY_MANIFEST="$TRUST_DIR/integrity-manifest.json"
INTEGRITY_PUBLIC_KEY="$TRUST_DIR/integrity-public.pem"
SITE_PACKAGES="$VENV/lib/python3.12/site-packages"

# Production installs require an independently signed manifest and
# authenticated public key before any filesystem mutation. CI may explicitly
# opt into ephemeral, test-only manifest generation after the exact wheel-based
# runtime has been installed; that mode is never enabled by default.
TEST_MANIFEST_MODE="${AXYRON_CORE_ALLOW_TEST_MANIFEST_GENERATION:-0}"
if [[ "$TEST_MANIFEST_MODE" == "1" ]]; then
  : "${AXYRON_RELEASE_MANIFEST_PRIVATE_KEY:?Test-only manifest generation requires an ephemeral signing key}"
elif [[ "$TEST_MANIFEST_MODE" != "0" ]]; then
  echo "AXYRON_CORE_ALLOW_TEST_MANIFEST_GENERATION must be 0 or 1." >&2
  exit 2
else
  : "${AXYRON_CORE_INTEGRITY_MANIFEST_SOURCE:?Set signed manifest source}"
  : "${AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE:?Set independently authenticated Guardian public key source}"
  [[ -f "$AXYRON_CORE_INTEGRITY_MANIFEST_SOURCE" && ! -L "$AXYRON_CORE_INTEGRITY_MANIFEST_SOURCE" ]] || {
    echo "Guardian manifest must be an existing regular non-symlink file." >&2
    exit 2
  }
  [[ -f "$AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE" && ! -L "$AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE" ]] || {
    echo "Guardian public key must be an existing regular non-symlink file." >&2
    exit 2
  }
fi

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
"$UV_DIR/uv" sync --locked --project "$ROOT_DIR" --python "$VENV/bin/python" --no-dev --no-editable

# Provision the signed Guardian trust pair. Test mode signs the exact
# installed site-packages tree; production mode consumes release-pipeline
# artifacts authenticated before installation.
if [[ "$TEST_MANIFEST_MODE" == "1" ]]; then
  CORE_VERSION="$("$VENV/bin/python" -c 'import pathlib,sys,tomllib; print(tomllib.loads(pathlib.Path(sys.argv[1]).read_text())["project"]["version"])' "$ROOT_DIR/pyproject.toml")"
  "$VENV/bin/python" "$ROOT_DIR/scripts/release/build_integrity_manifest.py" \
    --root "$SITE_PACKAGES" \
    --manifest "$INTEGRITY_MANIFEST" \
    --public-key "$INTEGRITY_PUBLIC_KEY" \
    --version "$CORE_VERSION" \
    --include core --include security --include integrations
else
  "$VENV/bin/python" "$ROOT_DIR/scripts/install/provision_integrity_manifest.py" "$AXYRON_CORE_INTEGRITY_MANIFEST_SOURCE" "$INTEGRITY_MANIFEST"
  "$VENV/bin/python" "$ROOT_DIR/scripts/install/provision_integrity_public_key.py" "$AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE" "$INTEGRITY_PUBLIC_KEY"
fi
[[ -d "$SITE_PACKAGES" && ! -L "$SITE_PACKAGES" ]] || { echo "Managed Python site-packages missing or unsafe: $SITE_PACKAGES" >&2; exit 4; }

# Optional first-client bootstrap from an independently authenticated source.
if [[ -n "${AXYRON_CORE_LICENSE_KEYRING_SOURCE:-}" ]]; then
  "$VENV/bin/python" "$ROOT_DIR/scripts/install/provision_license_keyring.py" \
    --source "$AXYRON_CORE_LICENSE_KEYRING_SOURCE" --destination "$KEYS"
fi


# Fetch and pin the release-verification PUBLIC key from AXYRON Platform.
# The installer fails closed if Platform cannot provide the authenticated key.
"$VENV/bin/python" "$ROOT_DIR/scripts/install/provision_release_public_key.py" "$RELEASE_PUBLIC_KEY"
# Create or migrate service.json with JSON-safe paths and an atomic replacement.
"$VENV/bin/python" - "$CONFIG" "$KEYS" "$INTEGRITY_MANIFEST" "$INTEGRITY_PUBLIC_KEY" "$SITE_PACKAGES" <<'PY'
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
data["integrity_manifest_path"] = sys.argv[3]
data["integrity_public_key_path"] = sys.argv[4]
data["integrity_installation_root"] = sys.argv[5]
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
# Keep the native service lifecycle helpers with the installed client so
# uninstall and PKG post-install do not depend on a source checkout.
INSTALLER_DIR="$PREFIX/share/axyron-core/installer"
for directory in "$PREFIX/share" "$PREFIX/share/axyron-core" "$INSTALLER_DIR"; do
  [[ ! -L "$directory" ]] || { echo "Refusing symlinked installer helper directory: $directory" >&2; exit 5; }
done
mkdir -p "$INSTALLER_DIR"
for helper in install_launchd_user.py uninstall_launchd_user.py; do
  install -m 600 "$ROOT_DIR/scripts/service/$helper" "$INSTALLER_DIR/$helper"
done
install -m 600 "$ROOT_DIR/scripts/release/prepare_macos_pkg_upgrade.py" "$INSTALLER_DIR/prepare_macos_pkg_upgrade.py"
install -m 600 "$ROOT_DIR/scripts/install/uninstall_macos.sh" "$INSTALLER_DIR/uninstall_macos.sh"
install -m 600 "$RELEASE_PUBLIC_KEY" "$INSTALLER_DIR/axyron-release-ed25519.pub"

# Install the launchd agent definition without starting it before license activation.
PYTHONPATH="$SITE_PACKAGES" "$VENV/bin/python" "$INSTALLER_DIR/install_launchd_user.py" --prefix "$PREFIX"


echo "CORE installed. Production service config: $CONFIG"
echo "Provision the trusted ATOMIC public key at $KEYS, then activate this installation:"
echo "  $VENV/bin/axyron-core core-activate --license-public-keys \"$KEYS\""
echo "After activation, load the native launchd agent:"
echo "  launchctl bootstrap gui/$(id -u) \"$HOME/Library/LaunchAgents/com.axyron.atomic-core.plist\""
echo "To remove only the launchd agent later (preserving all application data):"
echo "  \"$VENV/bin/python\" \"$ROOT_DIR/scripts/service/uninstall_launchd_user.py\" --prefix \"$PREFIX\""
