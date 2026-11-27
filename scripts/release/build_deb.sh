#!/usr/bin/env bash
set -euo pipefail
VER="${1:-0.1.0}"
ARCH="${2:-amd64}"
ROOT="dist/pkg/deb/axyron-core_${VER}_${ARCH}"
rm -rf "$ROOT"
mkdir -p "$ROOT/DEBIAN" "$ROOT/opt/axyron-core" "$ROOT/usr/bin" "$ROOT/usr/lib/systemd/user"
cp -r core security integrations pyproject.toml README.md "$ROOT/opt/axyron-core/" 2>/dev/null || true
cat > "$ROOT/DEBIAN/control" <<EOF
Package: axyron-core
Version: ${VER}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Axyron Atomic <support@axyron.local>
Depends: python3 (>= 3.12)
Description: Local cybersecurity engine with loopback-only control service
EOF
cat > "$ROOT/usr/bin/axyron-core" <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/python3 -m core.cli "$@"
EOF
chmod 0755 "$ROOT/usr/bin/axyron-core"
python3 - <<PY
from core.service.systemd import write_systemd_user_unit
write_systemd_user_unit("$ROOT/usr/lib/systemd/user/axyron-core.service", exec_start="/usr/bin/axyron-core serve")
PY
mkdir -p dist/pkg
dpkg-deb --build --root-owner-group "$ROOT" "dist/pkg/axyron-core_${VER}_${ARCH}.deb"
