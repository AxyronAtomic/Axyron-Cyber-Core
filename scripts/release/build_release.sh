#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

# Production release signing is fail-closed. An unsigned build is permitted
# only when the operator explicitly marks it as a development artifact.
python3 - <<'PY'
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

private_pem = os.environ.get("AXYRON_RELEASE_MANIFEST_PRIVATE_KEY")
if not private_pem:
    if os.environ.get("AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE") == "1":
        print("Explicit development-only unsigned release mode enabled")
    else:
        raise SystemExit("AXYRON_RELEASE_MANIFEST_PRIVATE_KEY is required; refusing unsigned production release")
else:
    try:
        key = serialization.load_pem_private_key(private_pem.replace("\\n", "\n").encode("utf-8"), password=None)
    except Exception:
        raise SystemExit("Configured release-manifest signing key could not be loaded") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("Configured release-manifest signing key is not Ed25519")
PY

# Cosign publisher signing is mandatory for production builds. The only
# bypass is the explicit development-only unsigned release switch above.
COSIGN_KEY="${AXYRON_RELEASE_COSIGN_KEY:-}"
if [[ "${AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE:-0}" != "1" ]]; then
  [[ -n "$COSIGN_KEY" && -f "$COSIGN_KEY" && ! -L "$COSIGN_KEY" ]] || {
    echo "AXYRON_RELEASE_COSIGN_KEY must reference an independently protected regular key file for production releases." >&2
    exit 2
  }
  COSIGN_PUBLIC_KEY="${AXYRON_RELEASE_COSIGN_PUBLIC_KEY:-}"
  [[ -n "$COSIGN_PUBLIC_KEY" && -f "$COSIGN_PUBLIC_KEY" && ! -L "$COSIGN_PUBLIC_KEY" ]] || {
    echo "AXYRON_RELEASE_COSIGN_PUBLIC_KEY must reference the independently provisioned matching public key." >&2
    exit 2
  }
  command -v cosign >/dev/null 2>&1 || {
    echo "cosign is required for production release signing." >&2
    exit 2
  }
fi

VERSION="$(python3 - <<'PY'
import tomllib
from pathlib import Path
print(tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"])
PY
)"

python3 -m pip install --upgrade build cyclonedx-bom pip-audit
rm -rf dist build ./*.egg-info
python3 -m build

mkdir -p dist/sbom
python3 -m cyclonedx_py environment --output-format JSON --output-file dist/sbom/sbom.cdx.json || bash scripts/release/sbom.sh dist/sbom
if ! python3 -m pip_audit --progress-spinner off --format json --output dist/sbom/pip-audit.json; then
  echo "WARNING: pip-audit reported vulnerabilities or could not complete; inspect dist/sbom/pip-audit.json before release." >&2
fi

python3 - <<'PY'
from pathlib import Path
import base64
import hashlib
import json
import os
import tomllib

from core.service.update import ReleaseArtifact, ReleaseManifest, write_manifest

dist = Path("dist")
patterns = ("*.whl", "*.tar.gz", "*.deb", "*.rpm", "*.msi", "*.pkg")
artifacts = sorted({p for pattern in patterns for p in dist.rglob(pattern) if p.is_file()})
if not artifacts:
    raise SystemExit("No release artifacts were produced")

lines = []
entries = []
for artifact in artifacts:
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    relative = artifact.relative_to(dist).as_posix()
    lines.append(f"{digest}  {relative}")
    entries.append(ReleaseArtifact(artifact=relative, sha256=digest))

(dist / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
version = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
manifest = ReleaseManifest(version=version, artifacts=tuple(entries))

# AXYRON Platform supplies its protected release Ed25519 private key only to
# its publishing process at build/sign time. It is never stored in this repo
# or included in the client installation or release output.
private_pem = os.environ.get("AXYRON_RELEASE_MANIFEST_PRIVATE_KEY")
if private_pem:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_pem = private_pem.replace("\\n", "\n").encode("utf-8")
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SystemExit("Configured Platform release signing key is not Ed25519")
    signature_bytes = private_key.sign(manifest.signing_payload())
    private_key.public_key().verify(signature_bytes, manifest.signing_payload())
    signature = base64.b64encode(signature_bytes).decode("ascii")
    manifest = ReleaseManifest(
        version=manifest.version,
        artifacts=manifest.artifacts,
        signature=signature,
    )
    write_manifest(dist / "release-manifest.json", manifest)
    print(f"Signed and locally verified release manifest with dedicated release-manifest Ed25519 key ({len(entries)} artifact(s))")
else:
    write_manifest(dist / "release-manifest.json", manifest)
    print(f"WARNING: unsigned release manifest ({len(entries)} artifact(s)); not production-ready")
PY

# Sign every distributable artifact only after the final bytes and checksum
# manifest exist. Cosign private material remains outside the repository.
if [[ -n "$COSIGN_KEY" ]]; then
  RELEASE_ARTIFACTS=()
  while IFS= read -r artifact; do
    RELEASE_ARTIFACTS+=("$artifact")
  done < <(find dist -type f \( -name '*.whl' -o -name '*.tar.gz' -o -name '*.deb' -o -name '*.rpm' -o -name '*.msi' -o -name '*.pkg' \) -print | sort)
  [[ "${#RELEASE_ARTIFACTS[@]}" -gt 0 ]] || { echo "No release artifacts found for signing." >&2; exit 3; }
  for artifact in "${RELEASE_ARTIFACTS[@]}"; do
    cosign sign-blob --key "$COSIGN_KEY" \
      --output-signature "${artifact}.sig" "$artifact" >/dev/null
    cosign verify-blob --key "$COSIGN_PUBLIC_KEY" \
      --signature "${artifact}.sig" "$artifact" >/dev/null
  done
elif [[ "${AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE:-0}" == "1" ]]; then
  echo "WARNING: explicit development mode: release artifacts are not Cosign-signed." >&2
fi

echo "Release artifacts prepared in dist/. Production distribution requires a valid manifest signature and verified hashes."
