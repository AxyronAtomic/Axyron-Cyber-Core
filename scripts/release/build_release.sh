#!/usr/bin/env bash
set -euo pipefail
python3 -m pip install --upgrade build cyclonedx-bom pip-audit
rm -rf dist build *.egg-info
python3 -m build
mkdir -p dist/sbom
python3 -m cyclonedx_py environment --output-format JSON --output-file dist/sbom/sbom.cdx.json || bash scripts/release/sbom.sh dist/sbom
python3 -m pip_audit --progress-spinner off --format json --output dist/sbom/pip-audit.json || true
sha256sum dist/* > dist/SHA256SUMS || shasum -a 256 dist/* > dist/SHA256SUMS
echo "Release artifacts in dist/"
