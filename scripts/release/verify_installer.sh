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

echo "checksum and container verification passed: $ART"
