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

ART_REL="$(python3 - "$SUMS" "$DEB" <<'PY'
from pathlib import Path
import sys
sums_dir = Path(sys.argv[1]).resolve(strict=True).parent
artifact = Path(sys.argv[2]).resolve(strict=True)
try:
    relative = artifact.relative_to(sums_dir)
except ValueError:
    raise SystemExit("Package must be located inside the checksum manifest directory.")
if not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
    raise SystemExit("Unsafe package path relative to checksum manifest.")
print(relative.as_posix())
PY
)"
STAGED_DEB="$STAGE/$ART_REL"
STAGED_SUMS="$STAGE/$(basename "$SUMS")"
STAGED_SIG="${STAGED_DEB}.sig"

python3 - "$DEB" "$SUMS" "${DEB}.sig" "$STAGED_DEB" "$STAGED_SUMS" "$STAGED_SIG" <<'PY'
import errno
import os
import stat
import sys

def retry_interrupted(operation, *args):
    while True:
        try:
            return operation(*args)
        except InterruptedError:
            continue
        except OSError as exc:
            if exc.errno != errno.EINTR:
                raise

def identity(info):
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_size,
        info.st_mtime_ns, info.st_ctime_ns,
    )

def copy_regular(source, destination):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(source, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SystemExit(f"Refusing non-regular input: {source}")
        os.makedirs(os.path.dirname(destination), mode=0o700, exist_ok=True)
        out = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        copied = 0
        try:
            while True:
                chunk = retry_interrupted(os.read, fd, 1024 * 1024)
                if not chunk:
                    break
                copied += len(chunk)
                view = memoryview(chunk)
                while view:
                    written = retry_interrupted(os.write, out, view)
                    if written <= 0:
                        raise OSError(f"Unable to finish staging input: {source}")
                    view = view[written:]
            after = os.fstat(fd)
            if copied != info.st_size or identity(info) != identity(after):
                raise SystemExit(f"Input changed while being staged: {source}")
            os.fsync(out)
        finally:
            os.close(out)
    finally:
        os.close(fd)

for source, destination in zip(sys.argv[1:4], sys.argv[4:7]):
    copy_regular(source, destination)
PY

AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=0 bash "$ROOT_DIR/scripts/release/verify_installer.sh" "$STAGED_DEB" "$STAGED_SUMS"
command -v dpkg >/dev/null 2>&1 || { echo "dpkg is required to install the verified Debian package." >&2; exit 3; }
echo "Publisher signature and SHA-256 verified. Installing the exact verified staged package."
sudo dpkg -i "$STAGED_DEB"
