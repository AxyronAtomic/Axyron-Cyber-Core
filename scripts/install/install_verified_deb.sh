#!/usr/bin/env bash
# Transactional entry point for signed Debian installs/upgrades.
# Direct apt/dpkg upgrades bypass this journal and are not rollback transactions.
set -euo pipefail
umask 077

usage() {
  echo "Usage: sudo $0 <new.deb> <new-SHA256SUMS> [previous.deb previous-SHA256SUMS]" >&2
  echo "For upgrades, the exact previously installed package and its detached .sig are mandatory." >&2
  exit 2
}
[[ $# -eq 2 || $# -eq 4 ]] || usage
[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "Run this transaction wrapper as root (sudo)." >&2; exit 3; }
for tool in dpkg dpkg-query dpkg-deb realpath cp flock sync cosign install sed rm awk sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required." >&2; exit 3; }
done
: "${AXYRON_RELEASE_COSIGN_PUBLIC_KEY:?Set the independently provisioned Cosign public key path}"
[[ -f "$AXYRON_RELEASE_COSIGN_PUBLIC_KEY" && ! -L "$AXYRON_RELEASE_COSIGN_PUBLIC_KEY" ]] || {
  echo "Cosign public key must be a regular, non-symlink file." >&2
  exit 3
}

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VERIFY="$ROOT_DIR/scripts/release/verify_installer.sh"
STATE_ROOT="/var/lib/axyron-core/transactions"
LOCK_FILE="/run/lock/axyron-core-deb-install.lock"
install -d -m 0700 "$STATE_ROOT" "$(dirname "$LOCK_FILE")"
[[ ! -L "$STATE_ROOT" && ! -L "$(dirname "$LOCK_FILE")" ]] || {
  echo "Transaction state and lock directories must not be symlinks." >&2
  exit 3
}
exec 9>"$LOCK_FILE"
flock -x 9

verify_input() {
  local artifact="$1" sums="$2"
  [[ -f "$artifact" && ! -L "$artifact" ]] || { echo "Staged package is not a regular file: $artifact" >&2; return 1; }
  [[ -f "$sums" && ! -L "$sums" ]] || { echo "Staged checksum manifest is not a regular file: $sums" >&2; return 1; }
  [[ -f "${artifact}.sig" && ! -L "${artifact}.sig" ]] || { echo "Staged detached signature is missing: ${artifact}.sig" >&2; return 1; }
  AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=0 bash "$VERIFY" "$artifact" "$sums"
}
installed_version() {
  dpkg-query --show --showformat='${Version}' axyron-core 2>/dev/null || true
}
write_journal() {
  local dir="$1" status="$2" had_previous="$3" previous_version="$4" target_version="$5"
  local tmp="$dir/journal.tmp.$$"
  {
    printf 'status=%s\n' "$status"
    printf 'had_previous=%s\n' "$had_previous"
    printf 'previous_version=%s\n' "$previous_version"
    printf 'target_version=%s\n' "$target_version"
  } > "$tmp"
  chmod 0600 "$tmp"
  sync "$tmp"
  mv -f -- "$tmp" "$dir/journal"
  sync "$dir"
}
stage_artifact() {
  local source="$1" sums="$2" destination="$3"
  [[ -f "$source" && ! -L "$source" ]] || { echo "Source artifact must be a regular non-symlink file: $source" >&2; return 1; }
  [[ -f "$sums" && ! -L "$sums" ]] || { echo "Source checksum manifest must be a regular non-symlink file: $sums" >&2; return 1; }
  [[ -f "${source}.sig" && ! -L "${source}.sig" ]] || { echo "Source detached signature missing or symlinked: ${source}.sig" >&2; return 1; }
  local source_name expected
  source_name="$(basename -- "$source")"
  expected="$(awk -v path="$source_name" '{ name=$2; sub(/^\.\//, "", name); if (name == path) { print $1; exit } }' "$sums")"
  [[ "$expected" =~ ^[[:xdigit:]]{64}$ ]] || { echo "Checksum manifest does not contain a valid SHA-256 entry for $source_name" >&2; return 1; }
  cp -- "$source" "$destination"
  printf '%s  %s\n' "$expected" "$(basename -- "$destination")" > "${destination%.deb}.SHA256SUMS"
  cp -- "${source}.sig" "${destination}.sig"
}

# Recover an interrupted dpkg operation before beginning another transaction.
shopt -s nullglob
for journal in "$STATE_ROOT"/*/journal; do
  [[ -f "$journal" && ! -L "$journal" ]] || continue
  status="$(sed -n 's/^status=//p' "$journal")"
  [[ "$status" == "installing" ]] || continue
  txn_dir="$(dirname "$journal")"
  had_previous="$(sed -n 's/^had_previous=//p' "$journal")"
  previous_version="$(sed -n 's/^previous_version=//p' "$journal")"
  target_version="$(sed -n 's/^target_version=//p' "$journal")"
  if [[ "$had_previous" == "1" ]]; then
    previous="$txn_dir/previous.deb"
    verify_input "$previous" "$txn_dir/previous.SHA256SUMS" || {
      echo "CRITICAL: interrupted transaction's previous package failed authentication: $txn_dir" >&2
      exit 20
    }
    [[ "$(dpkg-deb --field "$previous" Package)" == "axyron-core" ]] || { echo "CRITICAL: journaled rollback package name is invalid." >&2; exit 20; }
    [[ "$(dpkg-deb --field "$previous" Version)" == "$previous_version" ]] || { echo "CRITICAL: journaled rollback package version does not match its journal." >&2; exit 20; }
    dpkg --force-downgrade --install "$previous" || { echo "CRITICAL: automatic recovery could not reinstall the previous Debian package." >&2; exit 21; }
    [[ "$(installed_version)" == "$previous_version" ]] || { echo "CRITICAL: automatic recovery did not restore the journaled version." >&2; exit 21; }
  elif [[ "$had_previous" == "0" ]]; then
    if dpkg-query --show axyron-core >/dev/null 2>&1; then
      dpkg --remove axyron-core || { echo "CRITICAL: interrupted first installation could not be removed." >&2; exit 22; }
    fi
  else
    echo "CRITICAL: transaction journal has an invalid had_previous value: $txn_dir" >&2
    exit 20
  fi
  write_journal "$txn_dir" recovered "$had_previous" "$previous_version" "$target_version"
  echo "Recovered interrupted Debian transaction: $txn_dir"
done

TXN="$(mktemp -d "$STATE_ROOT/txn.XXXXXX")"
chmod 0700 "$TXN"
journal_created=0
cleanup_unjournaled() {
  if [[ "$journal_created" == "0" && -n "${TXN:-}" && -d "$TXN" && ! -L "$TXN" ]]; then rm -rf -- "$TXN"; fi
}
trap cleanup_unjournaled EXIT

# Copy first; authenticate and inspect only the private staged bytes that dpkg
# will consume. This closes the verify-then-copy time-of-check/time-of-use gap.
stage_artifact "$1" "$2" "$TXN/new.deb"
if [[ $# -eq 4 ]]; then stage_artifact "$3" "$4" "$TXN/previous.deb"; fi
chmod 0600 "$TXN"/*
verify_input "$TXN/new.deb" "$TXN/new.SHA256SUMS"
NEW_PACKAGE="$(dpkg-deb --field "$TXN/new.deb" Package)"
NEW_VERSION="$(dpkg-deb --field "$TXN/new.deb" Version)"
[[ "$NEW_PACKAGE" == "axyron-core" ]] || { echo "Unexpected Debian package name: $NEW_PACKAGE" >&2; exit 4; }

OLD_VERSION="$(installed_version)"
if [[ -n "$OLD_VERSION" ]]; then
  [[ $# -eq 4 ]] || { echo "Upgrade refused: supply the exact previously installed signed .deb and its SHA256SUMS." >&2; exit 5; }
  verify_input "$TXN/previous.deb" "$TXN/previous.SHA256SUMS"
  [[ "$(dpkg-deb --field "$TXN/previous.deb" Package)" == "axyron-core" ]] || { echo "Previous package name mismatch." >&2; exit 5; }
  [[ "$(dpkg-deb --field "$TXN/previous.deb" Version)" == "$OLD_VERSION" ]] || { echo "Previous package version does not match installed dpkg version ($OLD_VERSION)." >&2; exit 5; }
  dpkg --compare-versions "$NEW_VERSION" gt "$OLD_VERSION" || { echo "Refusing non-forward upgrade from $OLD_VERSION to $NEW_VERSION." >&2; exit 5; }
else
  [[ $# -eq 2 ]] || { echo "Previous package supplied but no axyron-core installation exists." >&2; exit 5; }
fi

HAD_PREVIOUS=0
[[ -n "$OLD_VERSION" ]] && HAD_PREVIOUS=1
journal_created=1
write_journal "$TXN" installing "$HAD_PREVIOUS" "$OLD_VERSION" "$NEW_VERSION"

if dpkg --install "$TXN/new.deb"; then
  ACTUAL_VERSION="$(installed_version)"
  if [[ "$ACTUAL_VERSION" == "$NEW_VERSION" ]] && [[ "$(dpkg-query --show --showformat='${db:Status-Status}' axyron-core 2>/dev/null)" == "installed" ]]; then
    write_journal "$TXN" committed "$HAD_PREVIOUS" "$OLD_VERSION" "$NEW_VERSION"
    echo "Debian package transaction committed: $NEW_VERSION"
    exit 0
  fi
  echo "dpkg returned success but package state/version did not reach the expected configured state." >&2
else
  echo "dpkg installation failed; restoring the previously authenticated package." >&2
fi

if [[ "$HAD_PREVIOUS" == "1" ]]; then
  verify_input "$TXN/previous.deb" "$TXN/previous.SHA256SUMS"
  dpkg --force-downgrade --install "$TXN/previous.deb" || { echo "CRITICAL: rollback failed. Recovery journal retained at $TXN" >&2; exit 30; }
  [[ "$(installed_version)" == "$OLD_VERSION" ]] || { echo "CRITICAL: rollback did not restore previous version. Journal retained at $TXN" >&2; exit 31; }
else
  dpkg --remove axyron-core || { echo "CRITICAL: first-install cleanup failed. Recovery journal retained at $TXN" >&2; exit 32; }
fi
write_journal "$TXN" rolled_back "$HAD_PREVIOUS" "$OLD_VERSION" "$NEW_VERSION"
exit 10
