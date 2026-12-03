#!/usr/bin/env bash
set -euo pipefail

ART="${1:?usage: verify_installer.sh ARTIFACT [SHA256SUMS]}"
SUMS="${2:-dist/SHA256SUMS}"
[ -f "$ART" ] || { echo "missing artifact: $ART" >&2; exit 2; }
[ -f "$SUMS" ] || { echo "missing checksum manifest: $SUMS" >&2; exit 2; }

SUMS_DIR="$(cd "$(dirname "$SUMS")" && pwd)"
ART_PATH="$(cd "$(dirname "$ART")" && pwd)/$(basename "$ART")"
ART_REL="$(python3 - "$SUMS_DIR" "$ART_PATH" <<'PY'
from pathlib import Path
import sys
print(Path(sys.argv[2]).resolve().relative_to(Path(sys.argv[1]).resolve()).as_posix())
PY
)"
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
    echo "native Authenticode/Developer ID verification is required on the target OS; not verified here" >&2
    exit 5
    ;;
  *)
    echo "unknown artifact type: $ART" >&2
    exit 3
    ;;
esac

# Optional detached Cosign signature verification. Production callers must set
# AXYRON_RELEASE_REQUIRE_COSIGN=1 and provision the public key out-of-band.
COSIGN_PUBLIC_KEY="${AXYRON_RELEASE_COSIGN_PUBLIC_KEY:-}"
COSIGN_SIGNATURE="${ART}.sig"
REQUIRE_COSIGN="${AXYRON_RELEASE_REQUIRE_COSIGN:-0}"

case "$REQUIRE_COSIGN" in
  0|1) ;;
  *) echo "AXYRON_RELEASE_REQUIRE_COSIGN must be 0 or 1" >&2; exit 6 ;;
esac

if [ "$REQUIRE_COSIGN" = "1" ] || [ -n "$COSIGN_PUBLIC_KEY" ] || [ -f "$COSIGN_SIGNATURE" ]; then
  [ -n "$COSIGN_PUBLIC_KEY" ] || { echo "AXYRON_RELEASE_COSIGN_PUBLIC_KEY is required for signature verification" >&2; exit 6; }
  [ -f "$COSIGN_PUBLIC_KEY" ] || { echo "Cosign public key file is missing" >&2; exit 6; }
  [ -f "$COSIGN_SIGNATURE" ] || { echo "Cosign signature is missing: $COSIGN_SIGNATURE" >&2; exit 6; }
  command -v cosign >/dev/null 2>&1 || { echo "cosign is required to verify signed release artifacts" >&2; exit 6; }
  cosign verify-blob --key "$COSIGN_PUBLIC_KEY" --signature "$COSIGN_SIGNATURE" "$ART" >/dev/null
fi

echo "checksum and container verification passed: $ART"
