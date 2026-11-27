# Phase 10 evidence snapshot (local)

## Verified on this host
- OS: Ubuntu 24.04 x86_64, Python 3.12.3.
- `python3 -m compileall -q core security integrations tests`: pass.
- `pytest tests/service tests/state -q`: 71 passed.
- `python3 -m core.cli runtime-check`: ok.
- `python3 -m build`: wheel+sdist built.
- `bash scripts/release/build_deb.sh 0.1.0 amd64`: deb built.
- `bash scripts/release/verify_installer.sh dist/pkg/axyron-core_0.1.0_amd64.deb dist/SHA256SUMS`: ok.
- `dist/release-manifest.json`: multi-artifact SHA256 manifest.

## Phase 10 item status
1. OS/hw supported: baseline documented; only Ubuntu 24.04 x86_64 validated here.
2. Installer/packaging: Python pkg + deb + install scripts + CI artifacts; missing signed MSI/pkg/rpm, signature verification in install/update.
3. Python 3.12/deps bundle: runtime check/build validated; missing embedded runtime for clean end-user machines.
4-14: remain open per `docs/PHASE10_CLOSURE.md`.
