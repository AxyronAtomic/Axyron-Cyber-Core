#!/usr/bin/env bash
# Verify publisher signature and checksum before dpkg can execute package scripts.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEB="${1:?Usage: install_verified_deb.sh <package.deb> <SHA256SUMS>}"
SUMS="${2:?Usage: install_verified_deb.sh <package.deb> <SHA256SUMS>}"

[[ -f "$DEB" && ! -L "$DEB" ]] || {
  echo "Debian package must be a regular non-symlink file." >&2
  exit 2
}
[[ -f "$SUMS" && ! -L "$SUMS" ]] || {
  echo "Checksum manifest must be a regular non-symlink file." >&2
  exit 2
}
: "${AXYRON_RELEASE_COSIGN_PUBLIC_KEY:?Set the independently provisioned Cosign public key path}"

# A production install must never inherit the verifier's local unsigned-dev bypass.
AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=0 bash "$ROOT_DIR/scripts/release/verify_installer.sh" "$DEB" "$SUMS"
command -v dpkg >/dev/null 2>&1 || {
  echo "dpkg is required to install the verified Debian package." >&2
  exit 3
}
echo "Publisher signature and SHA-256 verified. Installing package now."
sudo dpkg -i "$DEB"
