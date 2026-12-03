#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

VER="${1:-0.1.0}"
ARCH="${2:-amd64}"

# Reject values that could escape the package metadata or output paths.
if [[ ! "$VER" =~ ^[0-9][A-Za-z0-9.+:~_-]*$ ]]; then
  echo "Invalid Debian package version: $VER" >&2
  exit 2
fi
case "$ARCH" in
  amd64|arm64|armhf|i386) ;;
  *)
    echo "Unsupported Debian architecture: $ARCH" >&2
    exit 2
    ;;
esac

for required in core security integrations pyproject.toml README.md; do
  if [[ ! -e "$required" ]]; then
    echo "Required package source is missing: $required" >&2
    exit 2
  fi
done

OUT_DIR="$ROOT_DIR/dist/pkg"
ROOT="$OUT_DIR/deb/axyron-core_${VER}_${ARCH}"
PACKAGE="$OUT_DIR/axyron-core_${VER}_${ARCH}.deb"

rm -rf "$ROOT"
mkdir -p "$ROOT/DEBIAN" "$ROOT/opt/axyron-core" "$ROOT/usr/bin" "$ROOT/usr/lib/systemd/user" "$ROOT/usr/share/doc/axyron-core"

# Never emit a partial package: copy failures are fatal (no 