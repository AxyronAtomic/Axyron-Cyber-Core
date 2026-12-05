#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-$HOME/Library/Application Support/Axyron-Core}"
EXPECTED_BASE="$HOME/Library/Application Support"
case "$PREFIX" in
  "$EXPECTED_BASE"/*) ;;
  *)
    echo "Refusing macOS uninstall outside the user's Application Support directory." >&2
    exit 2
    ;;
esac
case "/$PREFIX/" in
  */../*|*/./*)
    echo "Installation prefix contains an unsafe path component." >&2
    exit 2
    ;;
esac

# Require every existing prefix component to be a real directory. Never
# resolve a symlinked prefix or traverse a redirected customer-data path.
current="/"
remainder="${PREFIX#/}"
while [[ -n "$remainder" ]]; do
  component="${remainder%%/*}"
  if [[ "$remainder" == */* ]]; then remainder="${remainder#*/}"; else remainder=""; fi
  current="${current%/}/$component"
  if [[ -L "$current" || ! -d "$current" ]]; then
    echo "Unsafe or missing installation path component: $current" >&2
    exit 2
  fi
done

if [[ ! -d "$PREFIX/venv" ]]; then
  echo "Managed AXYRON program runtime is already absent; customer data was not changed."
  exit 0
fi
if [[ -L "$PREFIX/venv" || -L "$PREFIX/bin" || -L "$PREFIX/python" ]]; then
  echo "A managed runtime root is a symlink; refusing removal." >&2
  exit 3
fi

YES=0
if [[ "${1:-}" == "--yes" || "${1:-}" == "-y" ]]; then YES=1
elif [[ $# -ne 0 ]]; then
  echo "Usage: $0 [--yes]" >&2
  exit 2
fi
if [[ "$YES" -ne 1 ]]; then
  if [[ ! -t 0 ]]; then
    echo "Non-interactive uninstall requires --yes." >&2
    exit 2
  fi
  printf 'Remove AXYRON program runtimes and launchd agent while preserving state/config/trust/logs? [y/N] '
  read -r answer
  [[ "$answer" == "y" || "$answer" == "Y" ]] || { echo "Uninstall cancelled."; exit 0; }
fi

PYTHON="$PREFIX/venv/bin/python"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
UNINSTALL_AGENT="$PREFIX/share/axyron-core/installer/uninstall_launchd_user.py"
if [[ ! -f "$UNINSTALL_AGENT" || -L "$UNINSTALL_AGENT" ]]; then
  UNINSTALL_AGENT="$SCRIPT_DIR/../service/uninstall_launchd_user.py"
fi
if [[ ! -f "$UNINSTALL_AGENT" || -L "$UNINSTALL_AGENT" ]]; then
  UNINSTALL_AGENT="$PWD/scripts/service/uninstall_launchd_user.py"
fi
if [[ ! -x "$PYTHON" || ! -f "$UNINSTALL_AGENT" || -L "$UNINSTALL_AGENT" ]]; then
  echo "Managed Python or trusted launchd uninstaller is missing; no files were removed." >&2
  exit 4
fi

# The Python helper validates the launchd plist's ownership and unloads the
# exact per-user service before any executable files are removed.
"$PYTHON" "$UNINSTALL_AGENT" --prefix "$PREFIX"

# Remove only the three installer-owned executable/runtime directories.
# find -P never follows symlinks; -xdev avoids crossing mounted filesystems.
for name in venv bin python share; do
  target="$PREFIX/$name"
  if [[ -e "$target" || -L "$target" ]]; then
    if [[ -L "$target" || ! -d "$target" ]]; then
      echo "Managed runtime path is not a real directory: $target" >&2
      exit 5
    fi
    find -P "$target" -xdev -depth ! -type d -delete
    find -P "$target" -xdev -depth -type d -empty -delete
    if [[ -e "$target" || -L "$target" ]]; then
      echo "Could not completely remove managed runtime directory: $target" >&2
      exit 6
    fi
  fi
done

echo "AXYRON macOS launchd agent and managed program runtimes removed."
echo "Preserved customer state, configuration, trust anchors, license data, and logs at: $PREFIX"
