#!/usr/bin/env bash
# Verify and stage a signed Linux wheel into an isolated runtime.
# This command deliberately does not switch the live service or restart it.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

PREFIX="${PREFIX:-$HOME/.local/share/axyron-core}"
MANIFEST="${1:?Usage: stage_verified_linux.sh <manifest.json> <wheel.whl>}"
WHEEL="${2:?Usage: stage_verified_linux.sh <manifest.json> <wheel.whl>}"
PUBLIC_KEY="${AXYRON_RELEASE_PUBLIC_KEY:-$PREFIX/trust/axyron-release-ed25519.pub}"
BASE_VENV="$PREFIX/venv"
RUNTIME_ROOT="$PREFIX/runtimes"

for file in "$MANIFEST" "$WHEEL" "$PUBLIC_KEY"; do
  [[ -f "$file" && ! -L "$file" ]] || {
    echo "Required regular file missing or symlinked: $file" >&2
    exit 2
  }
done
[[ -x "$BASE_VENV/bin/axyron-core" ]] || {
  echo "Existing Axyron-Core CLI is required at $BASE_VENV/bin/axyron-core." >&2
  exit 2
}

# Verify the detached Cosign signature before the artifact reaches pip.
# The public key must be provisioned independently of this release.
COSIGN_PUBLIC_KEY="${AXYRON_RELEASE_COSIGN_PUBLIC_KEY:-$PREFIX/trust/axyron-release-cosign.pub}"
COSIGN_SIGNATURE="${WHEEL}.sig"
[[ -f "$COSIGN_PUBLIC_KEY" && ! -L "$COSIGN_PUBLIC_KEY" ]] || {
  echo "Independently provisioned Cosign public key is missing or symlinked: $COSIGN_PUBLIC_KEY" >&2
  exit 3
}
[[ -f "$COSIGN_SIGNATURE" && ! -L "$COSIGN_SIGNATURE" ]] || {
  echo "Detached artifact signature is missing or symlinked: $COSIGN_SIGNATURE" >&2
  exit 3
}
command -v cosign >/dev/null 2>&1 || {
  echo "Cosign is required to verify the release artifact before staging." >&2
  exit 3
}
cosign verify-blob --key "$COSIGN_PUBLIC_KEY" --signature "$COSIGN_SIGNATURE" "$WHEEL" >/dev/null || {
  echo "Cosign signature verification failed; artifact will not be passed to pip." >&2
  exit 4
}

# Also verify the signed CORE release manifest and the exact artifact digest.
VERIFY_JSON="$("$BASE_VENV/bin/axyron-core" verify-release \
  --manifest "$MANIFEST" --artifact "$WHEEL" --public-key "$PUBLIC_KEY")" || {
  echo "Release signature/hash verification failed; nothing was staged." >&2
  exit 4
}
VERSION="$(python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("ok") is True; print(d["version"])' <<<"$VERIFY_JSON")"
[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$ && "$VERSION" != "." && "$VERSION" != ".." ]] || {
  echo "Signed release version is not a safe runtime directory name." >&2
  exit 4
}

[[ ! -L "$PREFIX" && ! -L "$RUNTIME_ROOT" ]] || {
  echo "Installation prefix and runtime root must not be symlinks." >&2
  exit 2
}
mkdir -p "$RUNTIME_ROOT"
chmod 700 "$PREFIX" "$RUNTIME_ROOT"
TARGET="$RUNTIME_ROOT/$VERSION"
[[ ! -e "$TARGET" && ! -L "$TARGET" ]] || {
  echo "Runtime already exists for version $VERSION; refusing to overwrite." >&2
  exit 5
}
STAGING="$(mktemp -d "$RUNTIME_ROOT/.staging-$VERSION.XXXXXX")"
cleanup() {
  if [[ -n "${STAGING:-}" && -d "$STAGING" ]]; then rm -rf -- "$STAGING"; fi
}
trap cleanup EXIT

python3 -m venv "$STAGING/venv"
"$STAGING/venv/bin/python" -m pip install --disable-pip-version-check "$WHEEL"
INSTALLED_VERSION="$("$STAGING/venv/bin/python" -c 'from importlib.metadata import version; print(version("axyron-core"))')"
[[ "$INSTALLED_VERSION" == "$VERSION" ]] || {
  echo "Installed wheel version ($INSTALLED_VERSION) differs from signed manifest ($VERSION)." >&2
  exit 6
}
"$STAGING/venv/bin/axyron-core" runtime-check >/dev/null

# Finalize the immutable version directory. No active pointer is changed here.
chmod -R go-rwx "$STAGING"
mv -- "$STAGING" "$TARGET"
STAGING=""
trap - EXIT
printf 'Verified runtime staged: %s\n' "$TARGET"
printf 'Live service unchanged. Activation/restart remains a separate guarded operation.\n'
