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


# AXYRON Platform supplies only the release-verification PUBLIC key.
# The private signing key must never be sent to or stored on this client.
if [[ -n "${AXYRON_RELEASE_PUBLIC_KEY_PEM:-}" ]]; then
  "$VENV/bin/python" "$ROOT_DIR/scripts/install/provision_release_public_key.py" "$RELEASE_PUBLIC_KEY"
else
  echo "WARNING: Platform release public key not supplied; signed update verification remains unavailable." >&2
fi

if [[ ! -e "$CONFIG" ]]; then
  cat > "$CONFIG" <<EOF
{
  "host": "127.0.0.1",
  "port": 8765,
  "license_required": true,
  "license_public_keys_path": "$KEYS"
}
EOF
  chmod 600 "$CONFIG"
fi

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
data.setdefault("license_public_keys_path", keys_path)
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
