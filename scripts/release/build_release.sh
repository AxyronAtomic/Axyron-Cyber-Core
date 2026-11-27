#!/usr/bin/env bash
set -euo pipefail
python3 -m pip install --upgrade build cyclonedx-bom pip-audit
rm -rf dist build *.egg-info
python3 -m build
mkdir -p dist/sbom
python3 -m cyclonedx_py environment --output-format JSON --output-file dist/sbom/sbom.cdx.json || bash scripts/release/sbom.sh dist/sbom
python3 -m pip_audit --progress-spinner off --format json --output dist/sbom/pip-audit.json || true
(cd dist && find . -maxdepth 2 -type f ( -name '*.whl' -o -name '*.tar.gz' -o -name '*.deb' -o -name '*.rpm' -o -name '*.msi' -o -name '*.pkg' ) -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
python3 - <<'PY2'
import json,glob,hashlib,os
arts=[]
for p in sorted(glob.glob('dist/**/*.whl')+glob.glob('dist/**/*.tar.gz')+glob.glob('dist/**/*.deb')+glob.glob('dist/**/*.rpm')+glob.glob('dist/**/*.msi')+glob.glob('dist/**/*.pkg')):
    h=hashlib.sha256(open(p,'rb').read()).hexdigest()
    arts.append({"artifact":os.path.relpath(p,'dist'),"sha256":h})
json.dump({"version":"0.1.0","artifacts":arts}, open('dist/release-manifest.json','w'), indent=2)
print('dist/release-manifest.json')
PY2
echo "Release artifacts in dist/"
