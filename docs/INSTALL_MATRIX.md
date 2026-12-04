# Install matrix evidence

| Target | Python | Package build | Runtime check | Install script | Service | Notes |
|---|---|---:|---:|---|---|---|
| Ubuntu 24.04 x86_64 (this host) | 3.12.3 | pass | pass | linux.sh baseline | systemd user unit render/pass | deb built+verified locally |
| Debian 12 x86_64 | TBD | TBD | TBD | linux.sh | systemd | requires target validation |
| RHEL/Rocky 9 x86_64 | TBD | TBD | TBD | linux.sh/rpm TBD | systemd | requires target validation |
| macOS 14 arm64/x86_64 | TBD | TBD | TBD | macos.sh | launchd | requires target validation |
| Windows 11 x86_64 | TBD | MSI builder + WiX v4 definition added; not built | not run | windows.ps1 + build_windows_msi.ps1 | SCM + Guardian wiring + Authenticode gate + LocalService ACL declarations implemented statically; untested | payload assembly and MSI builders implemented statically; staged venv provisioning, script execution, WiX, ACLs, install/upgrade/rollback/uninstall and target acceptance pending |

Evidence commands:
- `bash scripts/install/validate_target.sh`
- `python3 -m build`
- `bash scripts/release/build_deb.sh 0.1.0 amd64`
- `bash scripts/release/verify_installer.sh dist/pkg/axyron-core_0.1.0_amd64.deb dist/SHA256SUMS`
