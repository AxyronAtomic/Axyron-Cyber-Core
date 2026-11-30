#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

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
import hashlib
import json

dist = Path("dist")
patterns = ("*.whl", "*.tar.gz", "*.deb", "*.rpm", "*.msi", "*.pkg")
artifacts = sorted({p for pattern in patterns for p in dist.rglob(pattern) if p.is_file()})
if not artifacts:
    raise SystemExit("No release artifacts were produced")
lines = []
manifest = []
for artifact in artifacts:
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    relative = artifact.relative_to(dist).as_posix()
    lines.append(f"{digest}  {relative}")
    manifest.append({"artifact": relative, "sha256": digest})
(dist / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
(dist / "release-manifest.json").write_text(
    json.dumps({"version": __import__("tomllib").loads(Path("pyproject.toml").read_text())["project"]["version"],
                "artifacts": manifest}, indent=2) + "\n",
    encoding="utf-8",
)
print(f"Manifest covers {len(artifacts)} artifact(s)")
PY

echo "Unsigned release artifacts prepared in dist/. Verify hashes and signatures before distribution."
