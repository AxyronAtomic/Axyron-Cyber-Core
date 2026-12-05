#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VERSION="${1:-$(/usr/bin/sed -n 's/^version = "\([^"]*\)".*/\1/p' "$ROOT_DIR/pyproject.toml" | /usr/bin/head -n 1)}"
[[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || {
  echo "macOS PKG version must use major.minor.patch: $VERSION" >&2
  exit 2
}
ARCH="$(uname -m)"
case "$ARCH" in
  arm64|x86_64) ;;
  *) echo "Unsupported macOS PKG architecture: $ARCH" >&2; exit 2 ;;
esac
for tool in pkgbuild productbuild pkgutil ditto python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "Required macOS packaging tool is missing: $tool" >&2; exit 2; }
done

HOME_REAL="$(cd "$HOME" && pwd -P)"
PREFIX="${PREFIX:-$HOME_REAL/Library/Application Support/Axyron-Core}"
EXPECTED_PREFIX="$HOME_REAL/Library/Application Support/Axyron-Core"
[[ "$PREFIX" == "$EXPECTED_PREFIX" ]] || {
  echo "macOS PKG source prefix must be the current user's managed Application Support directory." >&2
  exit 2
}
[[ -d "$PREFIX" && ! -L "$PREFIX" ]] || { echo "Managed macOS installation prefix is missing or unsafe: $PREFIX" >&2; exit 2; }
for required in \
  "$PREFIX/venv/bin/python" \
  "$PREFIX/venv/pyvenv.cfg" \
  "$PREFIX/python" \
  "$PREFIX/bin/uv" \
  "$PREFIX/trust/integrity-manifest.json" \
  "$PREFIX/trust/integrity-public.pem" \
  "$PREFIX/trust/axyron-release-ed25519.pub"; do
  [[ -e "$required" && ! -L "$required" || -L "$required" ]] || {
    echo "Required macOS PKG source artifact is missing: $required" >&2
    exit 2
  }
done
SITE_PACKAGES="$PREFIX/venv/lib/python3.12/site-packages"
[[ -d "$SITE_PACKAGES" && ! -L "$SITE_PACKAGES" ]] || {
  echo "Managed macOS site-packages tree is missing or unsafe." >&2
  exit 2
}

PYTHON="$PREFIX/venv/bin/python"
PYTHONPATH="$SITE_PACKAGES" "$PYTHON" - "$PREFIX" "$VERSION" <<'PY'
from pathlib import Path
import sys
from core.integrity.guardian import IntegrityManifest, verify_integrity
prefix = Path(sys.argv[1])
expected_version = sys.argv[2]
manifest_path = prefix / "trust" / "integrity-manifest.json"
key_path = prefix / "trust" / "integrity-public.pem"
manifest = IntegrityManifest.read(manifest_path)
if manifest.version != expected_version:
    raise SystemExit(f"Guardian manifest version {manifest.version!r} does not match PKG version {expected_version!r}")
report = verify_integrity(
    manifest,
    installation_root=prefix / "venv" / "lib" / "python3.12" / "site-packages",
    trusted_public_key=key_path.read_bytes(),
)
if not report.clean:
    print(f"Guardian signature verification: {report.verified}")
    for finding in report.findings:
        print(f"Guardian finding: {finding.path}: {finding.reason}; expected={finding.expected_sha256}; actual={finding.actual_sha256}")
    raise SystemExit("Guardian signature or staged application hashes failed verification")
print(f"Verified macOS Guardian manifest {manifest.version} ({len(manifest.entries)} files)")
PY

WORK="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/axyron-macos-pkg.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
PKGROOT="$WORK/root"
STAGED_ROOT="$PKGROOT/private/var/tmp/axyron-core-pkg-$VERSION-$ARCH"
PKG_PREFIX="$STAGED_ROOT/Library/Application Support/Axyron-Core"
PKG_SCRIPTS="$WORK/scripts"
mkdir -p "$PKG_PREFIX" "$PKG_SCRIPTS"

# Copy only publisher-owned runtime and trust artifacts. Customer config,
# state, logs, and the provisioned customer license keyring are never packaged.
for directory in venv python bin; do
  /usr/bin/ditto "$PREFIX/$directory" "$PKG_PREFIX/$directory"
done
ENTRYPOINT="$PKG_PREFIX/venv/bin/axyron-core"
[[ -f "$ENTRYPOINT" && ! -L "$ENTRYPOINT" ]] || {
  echo "Managed axyron-core console entrypoint is missing or unsafe." >&2
  exit 2
}
cat > "$ENTRYPOINT" <<'ENTRYPOINT'
#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
exec "$SCRIPT_DIR/python" -m core.cli "$@"
ENTRYPOINT
/bin/chmod 755 "$ENTRYPOINT"

# Rewrite absolute paths embedded in venv text launchers. The postinstall
# helper restores the real current-user home after the package is installed.
python3 - "$PREFIX" "$PKG_PREFIX" <<'PY'
import os
from pathlib import Path
import stat
import sys
import tempfile

source = Path(sys.argv[1]).resolve(strict=True)
stage = Path(sys.argv[2]).resolve(strict=True)
source_bytes = str(source).encode("utf-8")
marker = b"@AXYRON_CORE_PREFIX@"
for candidate in (stage / "venv" / "bin").rglob("*"):
    try:
        info = candidate.lstat()
    except FileNotFoundError:
        continue
    if not stat.S_ISREG(info.st_mode):
        continue
    content = candidate.read_bytes()
    if b"\x00" in content or source_bytes not in content:
        continue
    updated = content.replace(source_bytes, marker)
    fd, temporary = tempfile.mkstemp(prefix=".relocate.", dir=candidate.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(updated)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, stat.S_IMODE(info.st_mode))
        os.replace(temporary, candidate)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
print("macOS venv text launcher relocation markers prepared")
PY

mkdir -p "$PKG_PREFIX/trust" "$PKG_PREFIX/share/axyron-core/installer"
for file in integrity-manifest.json integrity-public.pem; do
  /bin/cp -p "$PREFIX/trust/$file" "$PKG_PREFIX/trust/$file"
done
/bin/cp -p "$PREFIX/trust/axyron-release-ed25519.pub" "$PKG_PREFIX/share/axyron-core/installer/axyron-release-ed25519.pub"
/bin/cp -p "$ROOT_DIR/scripts/service/install_launchd_user.py" "$PKG_PREFIX/share/axyron-core/installer/install_launchd_user.py"
/bin/cp -p "$ROOT_DIR/scripts/service/uninstall_launchd_user.py" "$PKG_PREFIX/share/axyron-core/installer/uninstall_launchd_user.py"
/bin/cp -p "$ROOT_DIR/scripts/install/uninstall_macos.sh" "$PKG_PREFIX/share/axyron-core/installer/uninstall_macos.sh"
/bin/cp -p "$ROOT_DIR/scripts/release/prepare_macos_pkg_upgrade.py" "$PKG_PREFIX/share/axyron-core/installer/prepare_macos_pkg_upgrade.py"
/bin/cp -p "$ROOT_DIR/scripts/release/configure_macos_pkg.py" "$PKG_PREFIX/share/axyron-core/installer/configure_macos_pkg.py"
/bin/cp -p "$ROOT_DIR/scripts/release/set_macos_pkg_owner.py" "$PKG_PREFIX/share/axyron-core/installer/set_macos_pkg_owner.py"
# Transaction helper lives in the package Scripts directory: preinstall must run it before payload replacement.
/bin/cp -p "$ROOT_DIR/scripts/release/macos_pkg_transaction.py" "$PKG_SCRIPTS/macos_pkg_transaction.py"

# Convert only absolute links that point back into the source prefix to
# relative links. External links are accepted only for Apple-managed system
# locations. This makes the user-home package relocatable without rewriting
# Mach-O binaries or following arbitrary filesystem links.
python3 - "$PREFIX" "$PKG_PREFIX" <<'PY'
import os
from pathlib import Path
import sys

source = Path(sys.argv[1]).resolve(strict=True)
stage = Path(sys.argv[2]).resolve(strict=True)
system_roots = (Path("/System/Library"), Path("/usr/lib"), Path("/Library/Apple/System/Library"))

for current, dirs, files in os.walk(stage, followlinks=False):
    entries = [Path(current) / name for name in dirs + files]
    for link in entries:
        if not link.is_symlink():
            continue
        raw = os.readlink(link)
        candidate = Path(raw) if os.path.isabs(raw) else link.parent / raw
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise SystemExit(f"unresolved runtime symlink: {link} -> {raw}: {exc}")
        try:
            resolved.relative_to(stage)
            continue
        except ValueError:
            pass
        try:
            relative_to_source = resolved.relative_to(source)
        except ValueError:
            if not any(resolved == root or root in resolved.parents for root in system_roots):
                raise SystemExit(f"runtime symlink escapes the package prefix: {link} -> {raw} ({resolved})")
            if os.path.isabs(raw):
                continue
            os.unlink(link)
            os.symlink(str(resolved), link)
            continue
        target_in_stage = stage / relative_to_source
        if not target_in_stage.exists():
            raise SystemExit(f"runtime symlink target is absent from staged payload: {link} -> {target_in_stage}")
        if os.path.isabs(raw):
            relative_target = os.path.relpath(target_in_stage, link.parent)
            os.unlink(link)
            os.symlink(relative_target, link)
print("macOS runtime symlink containment and relocation normalization: PASS")
PY

# The virtual environment embeds its source home. Replace every occurrence
# with a token that the per-user postinstall hook resolves to the real home.
python3 - "$PREFIX" "$PKG_PREFIX" <<'PY'
from pathlib import Path
import re
import sys

source = Path(sys.argv[1]).resolve(strict=True)
stage = Path(sys.argv[2]).resolve(strict=True)
cfg = stage / "venv" / "pyvenv.cfg"
text = cfg.read_text(encoding="utf-8")
home = re.search(r"(?m)^home\s*=\s*(.+)$", text)
if not home:
    raise SystemExit("staged macOS venv has no home entry")
source_python = (source / "python").resolve(strict=True)
home_path = Path(home.group(1).strip())
if not home_path.is_absolute():
    raise SystemExit("staged macOS venv base Python home is not absolute")
home_path = home_path.resolve(strict=True)
try:
    relative = home_path.relative_to(source_python)
except ValueError as exc:
    raise SystemExit("staged macOS venv base Python is outside the managed runtime") from exc
if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
    raise SystemExit("staged macOS base Python relative path is unsafe")
text = text.replace(str(source), "@AXYRON_CORE_PREFIX@")
cfg.write_text(text, encoding="utf-8")
print(f"Prepared relocatable macOS venv base path: {relative}")
PY

# Fail the build if customer-specific mutable files entered the package.
for forbidden in \
  "$PKG_PREFIX/config/service.json" \
  "$PKG_PREFIX/state" \
  "$PKG_PREFIX/logs" \
  "$PKG_PREFIX/trust/core-license-keys.json"; do
  [[ ! -e "$forbidden" && ! -L "$forbidden" ]] || {
    echo "Customer-specific data must not be embedded in a macOS PKG: $forbidden" >&2
    exit 3
  }
done

cat > "$PKG_SCRIPTS/postinstall" <<'POSTINSTALL'
#!/bin/bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"
# The postinstall hook is replaced with the repository-owned, reviewed hook
# at build time; this placeholder is never executed in a release artifact.
exit 70
POSTINSTALL
/usr/bin/sed "s/@AXYRON_PACKAGE_ARCH@/$ARCH/g" "$ROOT_DIR/scripts/release/macos_pkg_preinstall" > "$PKG_SCRIPTS/preinstall"
/usr/bin/sed -e "s/@AXYRON_PACKAGE_ARCH@/$ARCH/g" -e "s/@AXYRON_PACKAGE_VERSION@/$VERSION/g" "$ROOT_DIR/scripts/release/macos_pkg_postinstall" > "$PKG_SCRIPTS/postinstall"
/bin/chmod 755 "$PKG_SCRIPTS/preinstall" "$PKG_SCRIPTS/postinstall"

CODE_IDENTITY="$(printenv AXYRON_MACOS_CODE_SIGN_IDENTITY || true)"
INSTALLER_IDENTITY="$(printenv AXYRON_MACOS_INSTALLER_IDENTITY || true)"
NOTARY_PROFILE="$(printenv AXYRON_MACOS_NOTARY_PROFILE || true)"
ALLOW_UNSIGNED="$(printenv AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE || true)"
if [[ -n "$CODE_IDENTITY" || -n "$INSTALLER_IDENTITY" || -n "$NOTARY_PROFILE" ]]; then
  [[ -n "$CODE_IDENTITY" && -n "$INSTALLER_IDENTITY" && -n "$NOTARY_PROFILE" ]] || {
    echo "Production macOS release requires Developer ID Application, Developer ID Installer, and notarization profile credentials together." >&2
    exit 5
  }
  [[ -n "$(printenv AXYRON_RELEASE_MANIFEST_PRIVATE_KEY || true)" ]] || {
    echo "Production code signing requires AXYRON_RELEASE_MANIFEST_PRIVATE_KEY to re-sign the post-signing Guardian manifest." >&2
    exit 5
  }
  for tool in codesign security xcrun file productsign; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Required production signing tool is missing: $tool" >&2; exit 5; }
  done
  security find-identity -v > "$WORK/signing-identities.txt"
  grep -F "$CODE_IDENTITY" "$WORK/signing-identities.txt" | grep -F "Developer ID Application:" >/dev/null || {
    echo "Configured identity is not an available Developer ID Application certificate." >&2
    exit 5
  }
  grep -F "$INSTALLER_IDENTITY" "$WORK/signing-identities.txt" | grep -F "Developer ID Installer:" >/dev/null || {
    echo "Configured identity is not an available Developer ID Installer certificate." >&2
    exit 5
  }

  # Sign embedded Mach-O executables and libraries before signing containing
  # frameworks. The Guardian manifest is regenerated afterwards because code
  # signatures change the bytes of native extension modules.
  python3 - "$PKG_PREFIX" "$CODE_IDENTITY" <<'PY'
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
identity = sys.argv[2]
candidates = []
for path in root.rglob("*"):
    if not path.is_file() or path.is_symlink():
        continue
    if not (path.stat().st_mode & 0o111 or path.suffix in {".so", ".dylib", ".bundle"}):
        continue
    description = subprocess.run(["file", "-b", str(path)], check=True, capture_output=True, text=True).stdout
    if "Mach-O" in description:
        candidates.append(path)
if not candidates:
    raise SystemExit("No embedded Mach-O code was found to sign in the macOS runtime payload")
for path in sorted(candidates, key=lambda item: (len(item.parts), str(item)), reverse=True):
    subprocess.run(
        ["codesign", "--force", "--options", "runtime", "--timestamp", "--sign", identity, str(path)],
        check=True,
    )
frameworks = sorted(
    (path for path in root.rglob("*.framework") if path.is_dir() and not path.is_symlink()),
    key=lambda item: (len(item.parts), str(item)),
    reverse=True,
)
for framework in frameworks:
    subprocess.run(
        ["codesign", "--force", "--options", "runtime", "--timestamp", "--sign", identity, str(framework)],
        check=True,
    )
for path in candidates:
    subprocess.run(["codesign", "--verify", "--strict", str(path)], check=True)
for framework in frameworks:
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(framework)], check=True)
details = subprocess.run(
    ["codesign", "--display", "--verbose=4", str(candidates[0])],
    check=False, capture_output=True, text=True,
)
authority = details.stdout + details.stderr
if "Authority=Developer ID Application:" not in authority:
    raise SystemExit("Embedded Mach-O code is not signed with a Developer ID Application certificate")
print(f"Developer ID Application signatures verified for {len(candidates)} Mach-O files and {len(frameworks)} frameworks")
PY

  # Re-sign post-codesign bytes with the already provisioned Guardian key.
  # Never replace the trust anchor shipped through the independent channel.
  PYTHONPATH="$PKG_PREFIX/venv/lib/python3.12/site-packages" "$PYTHON" "$ROOT_DIR/scripts/release/build_integrity_manifest.py" \
    --root "$PKG_PREFIX/venv/lib/python3.12/site-packages" \
    --manifest "$WORK/post-signing-integrity-manifest.json" \
    --public-key "$WORK/post-signing-integrity-public.pem" \
    --version "$VERSION" \
    --include core --include security --include integrations
  python3 - "$PKG_PREFIX/trust/integrity-public.pem" "$WORK/post-signing-integrity-public.pem" <<'PY'
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def raw_key(path: str) -> bytes:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise SystemExit(f"Guardian public key is not Ed25519: {path}")
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

if raw_key(sys.argv[1]) != raw_key(sys.argv[2]):
    raise SystemExit("Post-signing manifest key does not match the independently provisioned Guardian trust anchor")
PY
  /bin/cp "$WORK/post-signing-integrity-manifest.json" "$PKG_PREFIX/trust/integrity-manifest.json"

else
  [[ "$ALLOW_UNSIGNED" == "1" ]] || {
    echo "A Developer ID Application identity, Developer ID Installer identity, and notarization profile are required for production PKG output." >&2
    exit 5
  }
fi

COMPONENT="$WORK/axyron-core-component.pkg"
OUTPUT_DIR="${OUTPUT_DIR:-$ROOT_DIR/dist/macos}"
mkdir -p "$OUTPUT_DIR"
OUTPUT="$OUTPUT_DIR/axyron-core-$VERSION-$ARCH.pkg"
[[ ! -e "$OUTPUT" ]] || { echo "Refusing to overwrite existing PKG: $OUTPUT" >&2; exit 4; }

pkgbuild \
  --root "$PKGROOT" \
  --identifier "com.axyron.atomic-core" \
  --version "$VERSION" \
  --install-location "/" \
  --scripts "$PKG_SCRIPTS" \
  --ownership recommended \
  "$COMPONENT"

cat > "$WORK/distribution.dist" <<DIST
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>AXYRON Cyber Core</title>
  <options customize="never" require-scripts="false"/>
  <domains enable_anywhere="true" enable_currentUserHome="false" enable_localSystem="true"/>
  <choices-outline>
    <line choice="default"/>
  </choices-outline>
  <choice id="default" title="AXYRON Cyber Core">
    <pkg-ref id="com.axyron.atomic-core"/>
  </choice>
  <pkg-ref id="com.axyron.atomic-core" version="$VERSION">axyron-core-component.pkg</pkg-ref>
</installer-gui-script>
DIST

if [[ -n "$INSTALLER_IDENTITY" ]]; then
  COMPONENT_SIGNED="$WORK/axyron-core-component-signed.pkg"
  productsign --sign "$INSTALLER_IDENTITY" "$COMPONENT" "$COMPONENT_SIGNED"
  COMPONENT_SIGNATURE="$(pkgutil --check-signature "$COMPONENT_SIGNED" 2>&1)"
  grep -F "Developer ID Installer:" <<< "$COMPONENT_SIGNATURE" >/dev/null || {
    echo "Component PKG is not signed by a Developer ID Installer certificate." >&2
    exit 6
  }
  /bin/mv "$COMPONENT_SIGNED" "$COMPONENT"
  productbuild --sign "$INSTALLER_IDENTITY" --distribution "$WORK/distribution.dist" --package-path "$WORK" "$OUTPUT"
  SIGNATURE="$(pkgutil --check-signature "$OUTPUT" 2>&1)"
  printf '%s\\n' "$SIGNATURE"
  grep -F "Developer ID Installer:" <<< "$SIGNATURE" >/dev/null || {
    echo "PKG is not signed by a Developer ID Installer certificate." >&2
    exit 6
  }
  xcrun notarytool submit "$OUTPUT" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$OUTPUT"
  xcrun stapler validate "$OUTPUT"
else
  productbuild --distribution "$WORK/distribution.dist" --package-path "$WORK" "$OUTPUT"
fi


EXPANDED="$WORK/expanded"
pkgutil --expand "$OUTPUT" "$EXPANDED"
[[ -s "$EXPANDED/Distribution" ]] || { echo "Product PKG is missing its Distribution definition." >&2; exit 7; }
grep -F 'enable_anywhere="true"' "$EXPANDED/Distribution" >/dev/null
grep -F 'enable_currentUserHome="false"' "$EXPANDED/Distribution" >/dev/null
grep -F 'enable_localSystem="true"' "$EXPANDED/Distribution" >/dev/null
grep -F 'axyron-core-component.pkg' "$EXPANDED/Distribution" >/dev/null
pkgutil --payload-files "$COMPONENT" > "$WORK/payload-files.txt"
grep -F 'venv/bin/python' "$WORK/payload-files.txt" >/dev/null
grep -F 'python/' "$WORK/payload-files.txt" >/dev/null
if grep -E '(^|/)(config/service\.json|state/|logs/|trust/core-license-keys\.json)$' "$WORK/payload-files.txt"; then
  echo "PKG payload unexpectedly contains mutable customer data." >&2
  exit 8
fi

echo "Built per-user AXYRON Cyber Core macOS PKG: $OUTPUT"
if [[ -n "$INSTALLER_IDENTITY" ]]; then
  echo "Developer ID Installer signature and notarization: verified"
else
  echo "Unsigned development PKG only; Developer ID signing and notarization remain mandatory for public distribution."
fi
