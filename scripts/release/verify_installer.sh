#!/usr/bin/env bash
set -euo pipefail

ART="${1:?usage: verify_installer.sh ARTIFACT [SHA256SUMS]}"
SUMS="${2:-dist/SHA256SUMS}"
[ -f "$ART" ] || { echo "missing artifact: $ART" >&2; exit 2; }
[ -f "$SUMS" ] || { echo "missing checksum manifest: $SUMS" >&2; exit 2; }

SUMS_DIR="$(realpath -e -- "$(dirname -- "$SUMS")")"
ART_PATH="$(realpath -e -- "$ART")"
case "$ART_PATH" in
  "$SUMS_DIR"/*) ART_REL="${ART_PATH#"$SUMS_DIR"/}" ;;
  *) echo "artifact must be inside the checksum manifest directory: $ART" >&2; exit 4 ;;
esac
EXPECTED="$(awk -v path="$ART_REL" '{ sub(/^\.\//, "", $2); if ($2 == path) {print $1; exit} }' "$SUMS")"
[ -n "$EXPECTED" ] || { echo "artifact is not listed in checksum manifest: $ART" >&2; exit 4; }
ACTUAL="$(sha256sum "$ART" | awk '{print $1}')"
[ "$EXPECTED" = "$ACTUAL" ] || { echo "sha256 mismatch: $ART" >&2; exit 4; }

case "$ART" in
  *.deb)
    command -v dpkg-deb >/dev/null
    dpkg-deb -I "$ART" >/dev/null
    dpkg-deb -c "$ART" >/dev/null
    ;;
  *.whl)
    python3 -m zipfile -t "$ART" >/dev/null
    ;;
  *.tar.gz)
    tar -tzf "$ART" >/dev/null
    ;;
  *.rpm)
    command -v rpm >/dev/null
    rpm -K "$ART" >/dev/null
    ;;
  *.msi|*.pkg)
    echo "Cosign verifies publisher authenticity; native Authenticode/Developer ID checks remain a separate target-OS gate." >&2
    ;;
  *)
    echo "unknown artifact type: $ART" >&2
    exit 3
    ;;
esac

# Production artifact verification is fail-closed by default. The only bypass
# is an explicit local development artifact; never use it for distribution.
COSIGN_PUBLIC_KEY="${AXYRON_RELEASE_COSIGN_PUBLIC_KEY:-}"
COSIGN_SIGNATURE="${ART}.sig"
ALLOW_UNSIGNED_DEV="${AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE:-0}"

case "$ALLOW_UNSIGNED_DEV" in
  0|1) ;;
  *) echo "AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE must be 0 or 1" >&2; exit 6 ;;
esac

if [ "$ALLOW_UNSIGNED_DEV" = "1" ]; then
  echo "WARNING: explicit development mode; Cosign authenticity is not verified." >&2
else
  [ -n "$COSIGN_PUBLIC_KEY" ] || { echo "AXYRON_RELEASE_COSIGN_PUBLIC_KEY is required" >&2; exit 6; }
  [ -f "$COSIGN_PUBLIC_KEY" ] && [ ! -L "$COSIGN_PUBLIC_KEY" ] || {
    echo "Cosign public key is missing or symlinked" >&2
    exit 6
  }
  [ -f "$COSIGN_SIGNATURE" ] && [ ! -L "$COSIGN_SIGNATURE" ] || {
    echo "Cosign signature is missing or symlinked: $COSIGN_SIGNATURE" >&2
    exit 6
  }
  command -v cosign >/dev/null 2>&1 || { echo "cosign is required to verify release artifacts" >&2; exit 6; }
  # CI and offline package verification use an independently trusted public key;
  # signing explicitly disables Rekor upload, so verification must not require
  # a transparency-log entry. The cryptographic signature remains mandatory.
  cosign verify-blob --insecure-ignore-tlog --key "$COSIGN_PUBLIC_KEY" --signature "$COSIGN_SIGNATURE" "$ART" >/dev/null
fi

echo "checksum, container, and configured publisher-authenticity checks passed: $ART"
