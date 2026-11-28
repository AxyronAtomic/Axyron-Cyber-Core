#!/usr/bin/env bash
set -euo pipefail
PREFIX="${PREFIX:-$HOME/Library/Application Support/Axyron-Core}"
VENV="$PREFIX/venv"
CONFIG_DIR="$PREFIX/config"
TRUST_DIR="$PREFIX/trust"
CONFIG="$CONFIG_DIR/service.json"
KEYS="$TRUST_DIR/core-license-keys.json"

mkdir -p "$CONFIG_DIR" "$TRUST_DIR"
chmod 700 "$PREFIX" "$CONFIG_DIR" "$TRUST_DIR"
python3 -m venv "$VENV"
"$VENV/bin/pip" install --upgrade pip
"$VENV/bin/pip" install .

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

echo "CORE installed. Production service config: $CONFIG"
echo "Provision the trusted ATOMIC public key at $KEYS, then activate this installation:"
echo "  $VENV/bin/axyron-core core-activate --license-public-keys \"$KEYS\""
echo "After activation, start the protected local service:"
echo "  $VENV/bin/axyron-core serve --config \"$CONFIG\""
