#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

# This first acquisition target is deliberately narrow. Other architectures
# require their own independently pinned archive and wheel set.
[[ "$(uname -s)" == "Linux" ]] || { echo "Linux host required." >&2; exit 2; }
[[ "$(uname -m)" == "x86_64" ]] || { echo "Only x86_64 is pinned by this script." >&2; exit 2; }
command -v curl >/dev/null
command -v sha256sum >/dev/null
command -v python3.12 >/dev/null

RELEASE_TAG="20261201"
ARCHIVE="cpython-3.12.16+20261201-x86_64-unknown-linux-gnu-install_only.tar.gz"
ARCHIVE_SHA256="ed82eead6b80ced86c75b6c7ecaa204e2dc4cb5b780eea0475f68414595afe55"
ARCHIVE_URL="https://github.com/astral-sh/python-build-standalone/releases/download/${RELEASE_TAG}/cpython-3.12.16%2B20261201-x86_64-unknown-linux-gnu-install_only.tar.gz"

OUTPUT_DIR="${AXYRON_RUNTIME_OUTPUT_DIR:-$ROOT_DIR/dist/runtime}"
RUNTIME_DIR="$OUTPUT_DIR/python-3.12.16-linux-x86_64"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$OUTPUT_DIR"
[[ ! -e "$RUNTIME_DIR" ]] || {
  echo "Refusing to overwrite existing runtime: $RUNTIME_DIR" >&2
  exit 3
}

curl --fail --location --proto '=https' --tlsv1.2 --output "$WORK_DIR/$ARCHIVE" "$ARCHIVE_URL"
printf '%s  %s\n' "$ARCHIVE_SHA256" "$WORK_DIR/$ARCHIVE" | sha256sum --check --status || {
  echo "CPython archive SHA-256 mismatch." >&2
  exit 4
}

# Validate archive paths and extract with Python 3.12's data filter. This
# rejects path traversal and unsafe links before anything reaches the output.
python3.12 - "$WORK_DIR/$ARCHIVE" "$WORK_DIR/unpacked" <<'PY'
import sys
import tarfile
from pathlib import PurePosixPath

archive, destination = sys.argv[1:]
with tarfile.open(archive, "r:gz") as bundle:
    members = bundle.getmembers()
    if not members:
        raise SystemExit("Runtime archive is empty")
    for member in members:
        path = PurePosixPath(member.name)
        if path.is_absolute() or not path.parts or path.parts[0] != "python":
            raise SystemExit(f"Unexpected archive root: {member.name!r}")
        if any(part in ("", ".", "..") for part in path.parts):
            raise SystemExit(f"Unsafe archive path: {member.name!r}")
    bundle.extractall(destination, members=members, filter="data")
PY

[[ -x "$WORK_DIR/unpacked/python/bin/python3.12" ]] || {
  echo "Verified archive does not contain python/bin/python3.12." >&2
  exit 5
}
# The Integrity Guardian currently inventories regular files only. Convert
# safe relative file symlinks into independent copies before hashing; reject
# absolute, escaping, unresolved, directory and special-file links.
python3.12 scripts/release/normalize_runtime_symlinks.py "$WORK_DIR/unpacked/python"
mkdir -p "$RUNTIME_DIR"
cp -a "$WORK_DIR/unpacked/python/." "$RUNTIME_DIR/"

PYTHON="$RUNTIME_DIR/bin/python3.12"
"$PYTHON" -c 'import sys; assert sys.version_info[:3] == (3, 12, 16), sys.version'
if ! "$PYTHON" -m pip --version >/dev/null 2>&1; then
  "$PYTHON" -m ensurepip --upgrade
fi
"$PYTHON" -m pip --version >/dev/null

# Fetch only fixed wheel versions. Their SHA-256 values are read from the
# matching PyPI release metadata over verified HTTPS, then checked against
# each downloaded wheel before offline installation.
mkdir -p "$WORK_DIR/wheels"
"$PYTHON" - "$WORK_DIR/wheels" <<'PY'
import hashlib
import json
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

wheelhouse = Path(sys.argv[1])
packages = {
    "cryptography": (
        "51.0.0",
        "cryptography-51.0.0-cp39-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
    ),
    "cffi": (
        "2.0.0",
        "cffi-2.0.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
    ),
    "pycparser": ("2.23", "pycparser-2.23-py3-none-any.whl"),
}

def get(url: str) -> tuple[bytes, str]:
    request = urllib.request.Request(url, headers={"User-Agent": "axyron-core-runtime-builder/1"})
    with urllib.request.urlopen(request, timeout=60) as response:
        final_url = response.geturl()
        if urlparse(final_url).scheme != "https":
            raise SystemExit("Refusing non-HTTPS package metadata or wheel URL")
        return response.read(), final_url

for package, (version, filename) in packages.items():
    metadata_bytes, metadata_url = get(f"https://pypi.org/pypi/{package}/{version}/json")
    if urlparse(metadata_url).hostname != "pypi.org":
        raise SystemExit(f"Unexpected PyPI metadata host: {metadata_url}")
    metadata = json.loads(metadata_bytes)
    matches = [item for item in metadata["urls"] if item["filename"] == filename]
    if len(matches) != 1:
        raise SystemExit(f"Expected exactly one pinned wheel for {package} {version}: {filename}")
    item = matches[0]
    expected = item["digests"]["sha256"]
    if len(expected) != 64 or any(ch not in "0123456789abcdef" for ch in expected):
        raise SystemExit(f"Invalid PyPI SHA-256 metadata for {filename}")
    wheel_bytes, final_url = get(item["url"])
    if urlparse(final_url).hostname != "files.pythonhosted.org":
        raise SystemExit(f"Unexpected wheel host for {filename}: {final_url}")
    actual = hashlib.sha256(wheel_bytes).hexdigest()
    if actual != expected:
        raise SystemExit(f"SHA-256 mismatch for {filename}")
    (wheelhouse / filename).write_bytes(wheel_bytes)
    print(f"verified {filename} sha256:{actual}")
PY

"$PYTHON" -m pip install --no-index --no-deps --only-binary=:all: \
  --target "$RUNTIME_DIR/lib/python3.12/site-packages" "$WORK_DIR"/wheels/*.whl

"$PYTHON" - <<'PY'
import cffi
import cryptography
from importlib.metadata import version
assert tuple(map(int, version("cryptography").split(".")[:3])) >= (49, 0, 1)
print("Embedded runtime:", __import__("sys").version.split()[0])
print("cryptography:", version("cryptography"))
print("cffi:", cffi.__version__)
PY

echo "Prepared verified runtime bundle: $RUNTIME_DIR"
echo "Next: AXYRON_PYTHON_RUNTIME_DIR='$RUNTIME_DIR' bash scripts/release/build_deb.sh"
echo "No package was built or installed by this script."
