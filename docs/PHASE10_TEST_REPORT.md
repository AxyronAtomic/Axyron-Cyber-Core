# Phase 10 test report (local)

Date: 2026-11-27  
Host: Ubuntu 24.04 x86_64, Python 3.12.3, root

## Automated tests
| Command | Result |
|---|---|
| `python3 -m compileall -q core security integrations tests` | PASS |
| `python3 -m pytest tests/service tests/state -q` | PASS (71 passed) |

## CLI smoke tests
| Command | Result |
|---|---|
| `python3 -m core.cli runtime-check` | PASS (`ok=true`, Python 3.12.3) |
| `python3 -m core.cli diagnostics` | PASS (valid JSON, no secrets) |
| `python3 -m core.cli init --port 8765 --force` | PASS (config written) |
| `python3 -m core.cli backup --out /tmp/axyron-p10/backup.tar.gz` | PASS (0600 archive created) |
| `python3 -m core.cli restore --archive ... --force` | PASS (isolated HOME/XDG restore) |
| `python3 -m core.cli verify-release --manifest dist/release-manifest.json --artifact dist/axyron_core-0.1.0-py3-none-any.whl` | PASS (`ok=true`) |

## Release/installer verification
| Command | Result |
|---|---|
| `python3 -m build` | PASS (wheel+sdist previously built) |
| `bash scripts/release/build_deb.sh 0.1.0 amd64` | PASS (deb previously built) |
| `bash scripts/release/verify_installer.sh dist/pkg/axyron-core_0.1.0_amd64.deb dist/SHA256SUMS` | PASS |

## Behavior smoke tests (Python API)
| Check | Result |
|---|---|
| Release manifest write/read + SHA256 verify | PASS |
| Lifecycle install + rollback symlink switch | PASS (`LIFECYCLE_OK`) |
| Uninstall preserve vs erase | PASS (`UNINSTALL_OK`) |
| JSON logging formatter | PASS (`LOG_OK`) |

## Limitations / not validated here
- No signed native installers (MSI/pkg/rpm/deb signing/provenance).
- No OS keychain/Credential Manager/Secret Service integration.
- No macOS launchd / Windows Service deployment on target OS.
- No embedded Python runtime bundle for clean end-user machines.
- No multi-OS/hardware acceptance, load/concurrency, or production signoff.
