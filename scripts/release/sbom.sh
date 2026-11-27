#!/usr/bin/env bash
set -euo pipefail
OUT="${1:-dist/sbom}"
mkdir -p "$OUT"
python3 -m pip freeze > "$OUT/requirements.lock.txt"
python3 - <<'PY' > "$OUT/sbom-cyclonedx-min.json"
import json, pkgutil, sys
pkgs=[{"name":m.name} for m in pkgutil.iter_modules()]
json.dump({"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"metadata":{"tools":[{"name":"axyron-min-sbom"}],"component":{"name":"axyron-core","type":"application"}},"components":pkgs[:200],"note":"Minimal placeholder; use cyclonedx-py in release pipeline for full SBOM."}, sys.stdout)
PY
echo "wrote $OUT"
