#!/usr/bin/env bash
# Verify and install the exact same private staged bytes; never reopen caller-controlled paths after verification.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEB="${1:?Usage: install_verified_deb.sh <package.deb> <SHA256SUMS>}"
SUMS="${2:?Usage: install_verified_deb.sh <package.deb> <SHA256SUMS>}"

[[ -f "$DEB" && ! -L "$DEB" ]] || { echo "Debian package must be a regular non-symlink file." >&2; exit 2; }
[[ -f "$SUMS" && ! -L "$SUMS" ]] || { echo "Checksum manifest must be a regular non-symlink file." >&2; exit 2; }
[[ -f "${DEB}.sig" && ! -L "${DEB}.sig" ]] || { echo "Detached Cosign signature must be a regular non-symlink file." >&2; exit 2; }
: "${AXYRON_RELEASE_COSIGN_PUBLIC_KEY:?Set the independently provisioned Cosign public key path}"

# Stage the artifact, checksum manifest and detached signature in a private
# directory. Verification and dpkg then consume the same staged artifact.
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/axyron-deb-install.XXXXXX")"
chmod 700 "$STAGE"
trap 'rm -rf -- "$STAGE"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Restrict the package to the checksum-manifest directory. This installer
# must not require Python on the target machine before installing the bundled
# runtime. Publisher signature verification below authenticates the staged
# package bytes even if a caller-controlled source path changes during cp.
DEB_REAL="$(realpath -e -- "$DEB")"
SUMS_REAL="$(realpath -e -- "$SUMS")"
SUMS_DIR="$(dirname -- "$SUMS_REAL")"
case "$DEB_REAL" in
  "$SUMS_DIR"/*) ART_REL="${DEB_REAL#"$SUMS_DIR"/}" ;;
  *) echo "Package must be located inside the checksum manifest directory." >&2; exit 2 ;;
esac
STAGED_DEB="$STAGE/$ART_REL"
STAGED_SUMS="$STAGE/$(basename -- "$SUMS_REAL")"
STAGED_SIG="${STAGED_DEB}.sig"
mkdir -p -- "$(dirname -- "$STAGED_DEB")"

# Stage all three inputs into the private 0700 directory. The staged package,
# not the caller path, is the exact file verified and passed to dpkg.
cp -- "$DEB" "$STAGED_DEB"
cp -- "$SUMS" "$STAGED_SUMS"
cp -- "${DEB}.sig" "$STAGED_SIG"
chmod 600 "$STAGED_DEB" "$STAGED_SUMS" "$STAGED_SIG"


AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=0 bash "$ROOT_DIR/scripts/release/verify_installer.sh" "$STAGED_DEB" "$STAGED_SUMS"
command -v dpkg >/dev/null 2>&1 || { echo "dpkg is required to install the verified Debian package." >&2; exit 3; }
echo "Publisher signature and SHA-256 verified. Installing the exact verified staged package."
sudo dpkg -i "$STAGED_DEB"
