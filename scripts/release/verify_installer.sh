#!/usr/bin/env bash
set -euo pipefail

ART="${1:?usage: verify_installer.sh ARTIFACT [SHA256SUMS]}"
SUMS="${2:-dist/SHA256SUMS}"
[ -f "$ART" ] || { echo "missing artifact: $ART" >&2; exit 2; }
[ -f "$SUMS" ] || { echo "missing checksum manifest: $SUMS" >&2; exit 2; }

EXPECTED="$(awk -v name="$(basename "$ART")" '$2 == name || $2 == "*" name {print $1; exit}' "$SUMS")"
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
    echo "Container format recognized; verify OS-native signature on the target OS." >&2
    ;;
  *)
    echo "unknown artifact type: $ART" >&2
    exit 3
    ;;
esac

echo "checksum and container verification passed: $ART"
