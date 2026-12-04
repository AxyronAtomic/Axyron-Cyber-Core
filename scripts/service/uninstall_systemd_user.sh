#!/usr/bin/env bash
set -euo pipefail

UNIT_PATH="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/axyron-core.service"
UNIT_DIR="${UNIT_PATH%/*}"

# The service manager path must be an absolute path through real directories.
# Reject relative roots, dot components and symlinked ancestors before asking
# systemd to stop anything; checking only the final unit misses parent links.
require_real_directory_chain() {
  local path="$1"
  local current="/" remainder component

  if [[ "$path" != /* ]]; then
    echo "The managed unit directory must be absolute; no changes were made." >&2
    return 1
  fi

  remainder="${path#/}"
  while [[ -n "$remainder" ]]; do
    component="${remainder%%/*}"
    if [[ "$remainder" == */* ]]; then
      remainder="${remainder#*/}"
    else
      remainder=""
    fi

    if [[ -z "$component" || "$component" == "." || "$component" == ".." ]]; then
      echo "The managed unit directory contains an unsafe path component; no changes were made." >&2
      return 1
    fi

    current="${current%/}/$component"
    if [[ -L "$current" || ! -d "$current" ]]; then
      echo "The managed unit directory contains a symlink or non-directory: $current" >&2
      return 1
    fi
  done
}

require_real_directory_chain "$UNIT_DIR"
if [[ -L "$UNIT_PATH" || ! -f "$UNIT_PATH" ]]; then
  echo "The managed unit must be an existing regular file, not a symlink or other file type." >&2
  echo "No changes were made." >&2
  exit 4
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemctl is not available; no changes were made." >&2
  exit 2
fi
if ! systemctl --user show-environment >/dev/null 2>&1; then
  echo "The systemd user manager is unavailable; no changes were made." >&2
  exit 2
fi

# A .deb owns its unit under /usr/lib/systemd/user (or /lib/systemd/user).
# Never unlink package-owned files outside dpkg; require package-manager removal.
FRAGMENT_PATH="$(systemctl --user show --property=FragmentPath --value axyron-core.service 2>/dev/null || true)"
if [[ "$FRAGMENT_PATH" == /* ]] && command -v dpkg-query >/dev/null 2>&1; then
  if OWNER="$(dpkg-query -S "$FRAGMENT_PATH" 2>/dev/null)"; then
    echo "The service unit is owned by an installed Debian package: $OWNER" >&2
    echo "No changes were made. Remove the package with: sudo apt remove axyron-core" >&2
    exit 4
  fi
elif [[ "$FRAGMENT_PATH" == /usr/lib/systemd/user/* || "$FRAGMENT_PATH" == /lib/systemd/user/* ]]; then
  echo "Cannot establish package ownership for the system unit; no changes were made." >&2
  exit 4
fi

# Do not disable a different provider's unit merely because it shares the
# service name. Only the exact user-config unit managed by this script is ours.
if [[ "$FRAGMENT_PATH" != "$UNIT_PATH" ]]; then
  echo "Cannot prove that axyron-core.service is the exact user-managed unit." >&2
  echo "Resolved FragmentPath: ${FRAGMENT_PATH:-<empty>}" >&2
  echo "Expected managed path: $UNIT_PATH" >&2
  echo "No changes were made; inspect the unit owner before uninstalling." >&2
  exit 4
fi

if [[ -L "$UNIT_PATH" ]]; then
  echo "The user unit path is a symlink; refusing to disable or remove it." >&2
  exit 4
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

echo "Axyron-Core user-managed systemd unit removed."
echo "Preserved installation, configuration, trust keys, license state, and databases."
echo "No user data was deleted."
