#!/usr/bin/env bash
set -euo pipefail
python3 -m core.cli runtime-check
python3 -m core.cli diagnostics >/dev/null
python3 -m compileall -q core security integrations
echo "target validation baseline ok"
