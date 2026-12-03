#!/usr/bin/env bash
set -euo pipefail

UNIT_PATH="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/axyron-core.service"

if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemctl is not available; no changes were made." >&2
  exit 2
fi
if ! systemctl --user show-environment >/dev/null 2>&1; then
  echo "The systemd user manager is unavailable; no changes were made." >&2
  exit 2
fi

if ! systemctl --user disable --now axyron-core.service; then
  echo "Could not stop and disable axyron-core.service; unit and data were left untouched." >&2
  exit 3
fi
if [[ -f "$UNIT_PATH" ]]; then
  rm -- "$UNIT_PATH"
fi
systemctl --user daemon-reload
systemctl --user reset-failed axyron-core.service

echo "Axyron-Core systemd user unit removed."
echo "Preserved installation, configuration, trust keys, license state, and databases."
echo "No user data was deleted."
