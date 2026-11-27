#!/usr/bin/env bash
set -euo pipefail
ART="$1"
SUMS="${2:-dist/SHA256SUMS}"
if [ ! -f "$ART" ]; then echo "missing artifact: $ART"; exit 2; fi
if [ -f "$SUMS" ]; then
  LINE=$(grep " $(basename "$ART")$" "$SUMS" | head -1 || true)
  if [ -n "$LINE" ]; then
    EXPECTED=$(echo "$LINE" | awk '{print $1}')
    ACTUAL=$(sha256sum "$ART" | awk '{print $1}')
    [ "$EXPECTED" = "$ACTUAL" ] || { echo "sha256 mismatch"; exit 4; }
  fi
fi
case "$ART" in
  *.deb) dpkg-deb -I "$ART" >/dev/null; dpkg-deb -c "$ART" >/dev/null ;;
  *.whl|*.tar.gz) python3 -m zipfile -t "$ART" >/dev/null 2>&1 || tar -tzf "$ART" >/dev/null ;;
  *) echo "unknown artifact type: $ART"; exit 3 ;;
esac
echo "ok: $ART"
