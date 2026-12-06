#!/usr/bin/env bash
# Transactional entry point for signed Debian installs/upgrades.
# Direct apt/dpkg upgrades are not rollback transactions; production upgrades
# must use this wrapper and supply the exact signed previously-installed .deb.
set -euo pipefail
umask 077

usage() {
  echo "Usage: sudo $0 <new.deb> <new-SHA256SUMS> [previous.deb previous-SHA256SUMS]" >&2
  echo "For upgrades, both previous-package files and their detached .sig are mandatory." >&2
  exit 2
}
[[ $# -eq 2 || $# -eq 4 ]] || usage
[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "Run this transaction wrapper as root (sudo)." >&2; exit 3; }
command -v dpkg >/dev/null 2>&1 || { echo "dpkg is required." >&2; exit 3; }
command -v dpkg-query >/dev/null 2>&1 || { echo "dpkg-query is required." >&2; exit 3; }
: "${AXYRON_RELEASE_COSIGN_PUBLIC_KEY:?Set the independently provisioned Cosign public key path}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VERIFY="$ROOT_DIR/scripts/release/verify_installer.sh"
STATE_ROOT="/var/lib/axyron-core/transactions"
LOCK_FILE="/run/lock/axyron-core-deb-install.lock"
install -d -m 0700 "$STATE_ROOT" "$(dirname "$LOCK_FILE")"
exec 9>"$LOCK_FILE"
flock -x 9

verify_input() {
  local artifact="$1" sums="$2"
  [[ -f "$artifact" && ! -L "$artifact" ]] || { echo "Package must be a regular non-symlink file: $artifact" >&2; return 1; }
  [[ -f "$sums" && ! -L "$sums" ]] || { echo "Checksum manifest must be a regular non-symlink file: $sums" >&2; return 1; }
  [[ -f "${artifact}.sig" && ! -L "${artifact}.sig" ]] || { echo "Detached signature missing or symlinked: ${artifact}.sig" >&2; return 1; }
  AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=0 bash "$VERIFY" "$artifact" "$sums"
}

installed_version() {
  dpkg-query --show --showformat='${Version}' axyron-core 2>/dev/null || true
}

# A previous process may have been killed after dpkg started. A durable
# journal remains "installing" until the new package is fully configured.
# Recover it before accepting another transaction.
shopt -s nullglob
for journal in "$STATE_ROOT"/*/journal; do
  [[ -f "$journal" && ! -L "$journal" ]] || continue
  status="$(sed -n 's/^status=//p' "$journal")"
  [[ "$status" == "installing" ]] || continue
  txn_dir="$(dirname "$journal")"
  had_previous="$(sed -n 's/^had_previous=//p' "$journal")"
  if [[ "$had_previous" == "1" ]]; then
    previous="$txn_dir/previous.deb"
    [[ -s "$previous" && -f "$previous" && ! -L "$previous" ]] || {
      echo "CRITICAL: interrupted Debian transaction has no authenticated previous package: $txn_dir" >&2
      exit 20
    }
    AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=0 bash "$VERIFY" "$previous" "$txn_dir/previous.SHA256SUMS"
    dpkg --install "$previous" || {
      echo "CRITICAL: automatic recovery could not reinstall the previous Debian package." >&2
      exit 21
    }
  else
    if dpkg-query --show axyron-core >/dev/null 2>&1; then
      dpkg --remove axyron-core || {
        echo "CRITICAL: interrupted first installation could not be removed." >&2
        exit 22
      }
    fi
  fi
  printf 'status=recovered\n' > "$journal"
  echo "Recovered interrupted Debian transaction: $txn_dir"
done

NEW_DEB="$(realpath -e -- "$1")"
NEW_SUMS="$(realpath -e -- "$2")"
verify_input "$NEW_DEB" "$NEW_SUMS"
NEW_PACKAGE="$(dpkg-deb --field "$NEW_DEB" Package)"
NEW_VERSION="$(dpkg-deb --field "$NEW_DEB" Version)"
[[ "$NEW_PACKAGE" == "axyron-core" ]] || { echo "Unexpected Debian package name: $NEW_PACKAGE" >&2; exit 4; }

OLD_VERSION="$(installed_version)"
if [[ -n "$OLD_VERSION" ]]; then
  [[ $# -eq 4 ]] || {
    echo "Upgrade refused: supply the exact previously installed signed .deb and its SHA256SUMS as arguments 3 and 4." >&2
    exit 5
  }
  OLD_DEB="$(realpath -e -- "$3")"
  OLD_SUMS="$(realpath -e -- "$4")"
  verify_input "$OLD_DEB" "$OLD_SUMS"
  [[ "$(dpkg-deb --field "$OLD_DEB" Package)" == "axyron-core" ]] || { echo "Previous package name mismatch." >&2; exit 5; }
  [[ "$(dpkg-deb --field "$OLD_DEB" Version)" == "$OLD_VERSION" ]] || {
    echo "Previous package version does not match installed dpkg version ($OLD_VERSION)." >&2
    exit 5
  }
else
  [[ $# -eq 2 ]] || { echo "Previous package supplied but no axyron-core installation exists." >&2; exit 5; }
fi

TXN="$(mktemp -d "$STATE_ROOT/txn.XXXXXX")"
chmod 0700 "$TXN"
cp -- "$NEW_DEB" "$TXN/new.deb"
cp -- "$NEW_SUMS" "$TXN/new.SHA256SUMS"
cp -- "${NEW_DEB}.sig" "$TXN/new.deb.sig"
if [[ -n "$OLD_VERSION" ]]; then
  cp -- "$OLD_DEB" "$TXN/previous.deb"
  cp -- "$OLD_SUMS" "$TXN/previous.SHA256SUMS"
  cp -- "${OLD_DEB}.sig" "$TXN/previous.deb.sig"
fi
chmod 0600 "$TXN"/*
{
  printf 'status=installing\n'
  printf 'had_previous=%s\n' "$([[ -n "$OLD_VERSION" ]] && echo 1 || echo 0)"
  printf 'previous_version=%s\n' "$OLD_VERSION"
  printf 'target_version=%s\n' "$NEW_VERSION"
} > "$TXN/journal.tmp"
sync "$TXN/journal.tmp"
mv "$TXN/journal.tmp" "$TXN/journal"
sync "$TXN"

if dpkg --install "$TXN/new.deb"; then
  ACTUAL_VERSION="$(installed_version)"
  if [[ "$ACTUAL_VERSION" == "$NEW_VERSION" ]] && [[ "$(dpkg-query --show --showformat='${db:Status-Status}' axyron-core 2>/dev/null)" == "installed" ]]; then
    printf 'status=committed\n' > "$TXN/journal.tmp"
    sync "$TXN/journal.tmp"
    mv "$TXN/journal.tmp" "$TXN/journal"
    sync "$TXN"
    echo "Debian package transaction committed: $NEW_VERSION"
    exit 0
  fi
  echo "dpkg returned success but package state/version did not reach the expected configured state." >&2
else
  echo "dpkg installation failed; restoring the previously authenticated package." >&2
fi

if [[ -n "$OLD_VERSION" ]]; then
  AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=0 bash "$VERIFY" "$TXN/previous.deb" "$TXN/previous.SHA256SUMS"
  dpkg --install "$TXN/previous.deb" || {
    echo "CRITICAL: rollback failed. Recovery journal retained at $TXN" >&2
    exit 30
  }
  [[ "$(installed_version)" == "$OLD_VERSION" ]] || {
    echo "CRITICAL: rollback completed without restoring the previous package version. Journal retained at $TXN" >&2
    exit 31
  }
else
  dpkg --remove axyron-core || {
    echo "CRITICAL: first-install cleanup failed. Recovery journal retained at $TXN" >&2
    exit 32
  }
fi
printf 'status=rolled_back\n' > "$TXN/journal.tmp"
sync "$TXN/journal.tmp"
mv "$TXN/journal.tmp" "$TXN/journal"
sync "$TXN"
exit 10
