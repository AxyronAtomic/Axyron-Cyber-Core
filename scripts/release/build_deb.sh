#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

VER="${1:-0.1.0}"
ARCH="${2:-amd64}"
RUNTIME_DIR="${AXYRON_PYTHON_RUNTIME_DIR:-}"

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
  [[ -e "$required" ]] || {
    echo "Required package source is missing: $required" >&2
    exit 2
  }
done

# A production .deb must be self-contained. Never fall back to the host's
# Python, apt's python3-cryptography, or a network bootstrap at install time.
[[ -n "$RUNTIME_DIR" ]] || {
  echo "AXYRON_PYTHON_RUNTIME_DIR must point to a prebuilt, relocatable CPython 3.12 runtime bundle." >&2
  exit 3
}
[[ -d "$RUNTIME_DIR" && ! -L "$RUNTIME_DIR" ]] || {
  echo "Python runtime bundle must be a real directory, not a symlink." >&2
  exit 3
}
RUNTIME_DIR="$(cd "$RUNTIME_DIR" && pwd -P)"
PYTHON="$RUNTIME_DIR/bin/python3.12"
[[ -x "$PYTHON" ]] || {
  echo "Runtime bundle is missing executable bin/python3.12." >&2
  exit 3
}
PYTHON_REAL="$(realpath -e "$PYTHON")"
case "$PYTHON_REAL" in
  "$RUNTIME_DIR"/*) ;;
  *)
    echo "Runtime interpreter resolves outside the supplied runtime bundle." >&2
    exit 3
    ;;
esac

RUNTIME_INFO="$("$PYTHON" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
[[ "$RUNTIME_INFO" == "3.12" ]] || {
  echo "Bundled runtime must be Python 3.12; found $RUNTIME_INFO." >&2
  exit 3
}
"$PYTHON" -c 'import cryptography; from importlib.metadata import version; v=tuple(int(x) for x in version("cryptography").split(".")[:3]); assert v >= (49, 0, 1), version("cryptography")' || {
  echo "Bundled runtime must contain cryptography >= 49.0.1." >&2
  exit 3
}

# Validate all release-only prerequisites before deleting or recreating the
# per-version staging directory. A missing or wrong signing key must never
# leave a half-built package tree that looks like a usable release.
: "${AXYRON_RELEASE_MANIFEST_PRIVATE_KEY:?AXYRON_RELEASE_MANIFEST_PRIVATE_KEY must contain the protected Ed25519 release signing key}"
AXYRON_RELEASE_MANIFEST_PRIVATE_KEY="$AXYRON_RELEASE_MANIFEST_PRIVATE_KEY" "$PYTHON" - <<'PY'
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

value = os.environ["AXYRON_RELEASE_MANIFEST_PRIVATE_KEY"]
try:
    key = serialization.load_pem_private_key(
        value.replace("\\n", "\n").encode("utf-8"),
        password=None,
    )
except Exception:
    raise SystemExit("Release signing key is not a valid unencrypted PEM key") from None
if not isinstance(key, Ed25519PrivateKey):
    raise SystemExit("Release signing key must be Ed25519")
PY

command -v dpkg-deb >/dev/null 2>&1 || {
  echo "dpkg-deb is required to build the Debian package." >&2
  exit 3
}

# Cross-architecture packaging is rejected: the runtime must match the host
# package architecture. Build each architecture on a matching native runner.
HOST_ARCH="$(dpkg --print-architecture)"
[[ "$HOST_ARCH" == "$ARCH" ]] || {
  echo "Host architecture ($HOST_ARCH) does not match requested package architecture ($ARCH)." >&2
  exit 3
}

OUT_DIR="$ROOT_DIR/dist/pkg"
ROOT="$OUT_DIR/deb/axyron-core_${VER}_${ARCH}"
PACKAGE="$OUT_DIR/axyron-core_${VER}_${ARCH}.deb"

# The build removes its per-version staging root. Reject symlinked path
# components first so a pre-existing dist/pkg/deb link cannot redirect that
# destructive cleanup outside the checkout.
for path_component in "$ROOT_DIR/dist" "$OUT_DIR" "$OUT_DIR/deb" "$ROOT"; do
  if [[ -L "$path_component" ]]; then
    echo "Refusing symlink in Debian build output path: $path_component" >&2
    exit 4
  fi
done

rm -rf "$ROOT"
mkdir -p "$ROOT/DEBIAN" "$ROOT/opt/axyron-core" "$ROOT/usr/bin" \
  "$ROOT/usr/lib/systemd/user" "$ROOT/usr/lib/axyron-core" \
  "$ROOT/usr/share/doc/axyron-core" "$ROOT/etc/axyron-core/trust" \
  "$ROOT/opt/axyron-core/share/axyron-core"

cp -a core security integrations pyproject.toml README.md "$ROOT/opt/axyron-core/"
if [[ -d config ]]; then cp -a config "$ROOT/opt/axyron-core/"; fi
if [[ -d docs ]]; then cp -a docs "$ROOT/opt/axyron-core/"; fi
cp -a "$RUNTIME_DIR" "$ROOT/opt/axyron-core/runtime"
install -m 0644 scripts/install/provision_license_keyring.py \
  "$ROOT/usr/lib/axyron-core/provision_license_keyring.py"
chmod 0755 "$ROOT/etc/axyron-core" "$ROOT/etc/axyron-core/trust"

# Generate the integrity inventory from the exact application tree being
# packaged. The private signing key exists only in the trusted release process.
"$PYTHON" scripts/release/build_integrity_manifest.py \
  --root "$ROOT/opt/axyron-core" \
  --manifest "$ROOT/opt/axyron-core/share/axyron-core/integrity-manifest.json" \
  --public-key "$ROOT/etc/axyron-core/trust/integrity-public.pem" \
  --include core --include security --include integrations --include pyproject.toml --include runtime
cat > "$ROOT/etc/axyron-core/service.json" <<EOF_CONFIG
{
  "license_required": true,
  "license_public_keys_path": "/etc/axyron-core/trust/core-license-keys.json",
  "integrity_manifest_path": "/opt/axyron-core/share/axyron-core/integrity-manifest.json",
  "integrity_public_key_path": "/etc/axyron-core/trust/integrity-public.pem",
  "integrity_installation_root": "/opt/axyron-core"
}
EOF_CONFIG
chmod 0644 "$ROOT/etc/axyron-core/service.json" "$ROOT/etc/axyron-core/trust/integrity-public.pem"

# Preserve the service configuration on dpkg remove; purge explicitly deletes it.
printf '/etc/axyron-core/service.json\n' > "$ROOT/DEBIAN/conffiles"

cat > "$ROOT/DEBIAN/control" <<EOF
Package: axyron-core
Version: $VER
Section: utils
Priority: optional
Architecture: $ARCH
Depends: libc6, ca-certificates
Maintainer: Axyron Atomic
Description: Axyron local cybersecurity engine
 Self-contained CPython 3.12 runtime; no system Python dependency.
EOF

cat > "$ROOT/usr/bin/axyron-core" <<'EOF'
#!/bin/sh
set -eu
APP_ROOT="/opt/axyron-core"
# Do not inherit Python import paths or user-site configuration from the
# systemd user manager; they could inject modules into the service.
unset PYTHONHOME PYTHONUSERBASE
export PYTHONPATH="$APP_ROOT"
export PYTHONNOUSERSITE=1
exec "$APP_ROOT/runtime/bin/python3.12" -m core.cli "$@"
EOF
chmod 0755 "$ROOT/usr/bin/axyron-core"

cat > "$ROOT/usr/lib/systemd/user/axyron-core.service" <<'EOF'
[Unit]
Description=Axyron Cyber-Core local security service
After=network.target

[Service]
Type=simple
# Never start a packaged customer service without the local signed-license
# keyring. Provision this public-key file through the authenticated operator
# channel before enabling the service; missing/invalid trust fails closed.
ExecStartPre=/usr/bin/install -d -m 0700 %h/.local/share/axyron-core
ExecStart=/usr/bin/axyron-core serve --config /etc/axyron-core/service.json
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%h/.local/share/axyron-core
ReadOnlyPaths=/etc/axyron-core

[Install]
WantedBy=default.target
EOF

cat > "$ROOT/usr/share/doc/axyron-core/README.Debian" <<EOF
Axyron Cyber-Core $VER

This package embeds CPython 3.12 and its cryptography dependency. It does not
install or modify the host Python environment. The runtime bundle was supplied
at build time through AXYRON_PYTHON_RUNTIME_DIR.

Publisher signature verification is mandatory before installation. The
supported transactional entry point is scripts/install/install_verified_deb.sh.
For a first install, provide the signed package and its SHA256SUMS:

  sudo env AXYRON_RELEASE_COSIGN_PUBLIC_KEY=/secure/keys/axyron-cosign.pub \
    bash scripts/install/install_verified_deb.sh axyron-core_VERSION_amd64.deb \
    axyron-core_VERSION_amd64.deb.SHA256SUMS

For an upgrade, also provide the exact signed .deb and SHA256SUMS matching the
currently installed version:

  sudo env AXYRON_RELEASE_COSIGN_PUBLIC_KEY=/secure/keys/axyron-cosign.pub \
    bash scripts/install/install_verified_deb.sh new.deb new.deb.SHA256SUMS \
    previous.deb previous.deb.SHA256SUMS

The wrapper stages and verifies the exact bytes it installs, journals each
transaction under /var/lib/axyron-core/transactions, and attempts to restore
the authenticated previous package after a failed or interrupted upgrade.
Direct apt/dpkg upgrades bypass this transaction journal and are not covered
by automatic rollback. Stop the per-user service before an upgrade and start
it again after the package transaction; service-manager coordination is not
yet automated by this wrapper.

Before enabling the user service, provision the independently authenticated
license PUBLIC-key keyring (never a private key):

  sudo env PYTHONPATH=/opt/axyron-core \\
    /opt/axyron-core/runtime/bin/python3.12 \\
    /usr/lib/axyron-core/provision_license_keyring.py \\
    --source /secure/operator-channel/core-license-keys.json \\
    --destination /etc/axyron-core/trust/core-license-keys.json \\
    --public-readable

The trust directory is mode 0755 and the public keyring is mode 0644 so the
unprivileged systemd user service can read it. The keyring must be delivered
through an independently authenticated operator channel. Do not enable the
service until provisioning succeeds.

Then, from the same logged-in user account that will run Cyber-Core:

  systemctl --user daemon-reload
  systemctl --user enable --now axyron-core.service
  systemctl --user status axyron-core.service --no-pager

The unit is a per-user service. Do not run these commands through sudo.
If the user manager is not available in the current login session, establish
a normal user session first; do not bypass the license gate or run the service
as root.
EOF

chmod 0644 "$ROOT/DEBIAN/control"
dpkg-deb --build --root-owner-group "$ROOT" "$PACKAGE" >/dev/null
dpkg-deb --field "$PACKAGE" Package Version Architecture Depends
echo "Created self-contained Debian package: $PACKAGE"
echo "NOTE: package signing and clean-OS install/upgrade/uninstall acceptance remain separate release gates."
