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

private_pem = os.environ.get("AXYRON_CORE_LICENSE_PRIVATE_KEY")
if not private_pem:
    if os.environ.get("AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE") == "1":
        print("Explicit development-only unsigned release mode enabled")
    else:
        raise SystemExit("AXYRON_CORE_LICENSE_PRIVATE_KEY is required; refusing unsigned production release")
else:
    try:
        key = serialization.load_pem_private_key(private_pem.replace("\\n", "\n").encode("utf-8"), password=None)
    except Exception:
        raise SystemExit("Configured CORE signing key could not be loaded") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("Configured CORE signing key is not Ed25519")
PY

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

# The existing protected CORE Ed25519 private key is supplied only at build
# time. It is never written to the repository or release output.
private_pem = os.environ.get("AXYRON_CORE_LICENSE_PRIVATE_KEY")
if private_pem:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_pem = private_pem.replace("\\n", "\n").encode("utf-8")
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SystemExit("Configured CORE signing key is not Ed25519")
    signature_bytes = private_key.sign(manifest.signing_payload())
    private_key.public_key().verify(signature_bytes, manifest.signing_payload())
    signature = base64.b64encode(signature_bytes).decode("ascii")
    manifest = ReleaseManifest(
        version=manifest.version,
        artifacts=manifest.artifacts,
        signature=signature,
    )
    write_manifest(dist / "release-manifest.json", manifest)
    print(f"Signed and locally verified release manifest with existing CORE Ed25519 key ({len(entries)} artifact(s))")
else:
    write_manifest(dist / "release-manifest.json", manifest)
    print(f"WARNING: unsigned release manifest ({len(entries)} artifact(s)); not production-ready")
PY

echo "Release artifacts prepared in dist/. Production distribution requires a valid manifest signature and verified hashes."
