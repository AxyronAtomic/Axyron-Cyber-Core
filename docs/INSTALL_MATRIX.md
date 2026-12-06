# Native installer acceptance matrix

Evidence below is from GitHub Actions CI run 47663840105 for commit
`3113fc4ca2f1a9ecef1b1c17f4bedd3be3913523`. All six jobs completed
successfully. These results validate the exercised CI paths; they do not by
themselves establish support for every release OS version, hardware variant,
or production signing identity.

| Target exercised | Python/runtime | Native package | Install / upgrade / rollback | Service / uninstall | Remaining release gate |
|---|---|---|---|---|---|
| Ubuntu GitHub-hosted runner (Linux amd64) | Embedded CPython 3.12.16 acquired and verified | Signed Debian package | Install, injected dpkg failure rollback, interrupted-install recovery, upgrade and purge passed | Package-owned systemd user unit is present and passes `systemd-analyze verify`; user-manager activation is not exercised in this job | Validate on supported Debian/Ubuntu release images and exercise a real systemd user manager, login/logout and reboot |
| Windows GitHub-hosted runner (x86_64) | Managed CPython 3.12.16 and relocated MSI payload | Test-only MSI, Authenticode test signing | Install, forced failed-upgrade rollback, successful upgrade and uninstall passed | SCM service registration, LocalService identity/ACL checks and customer-data preservation passed | Production Authenticode certificate/signing pipeline and supported Windows-version matrix |
| macOS 15 Apple Silicon runner | Managed CPython 3.12.16 | Unsigned test-only PKG | Native PKG install, upgrade and uninstall acceptance passed; full crash/power-loss rollback injection remains unverified | LaunchAgent plist, Keychain storage and customer-data preservation checks passed | Developer ID Installer signing, notarization/stapling, full interrupted-transaction recovery injection and supported macOS-version matrix |
| macOS 15 Intel runner | Managed CPython 3.12.16 | Unsigned test-only PKG | Native PKG install, upgrade and uninstall acceptance passed; full crash/power-loss rollback injection remains unverified | LaunchAgent plist, Keychain storage and customer-data preservation checks passed | Developer ID Installer signing, notarization/stapling, full interrupted-transaction recovery injection and supported macOS-version matrix |
| Python 3.12 application job (Ubuntu runner) | Dependency graph, compile/lint, unit suite and package build passed | Wheel/package artifacts built | Not an OS-native installer acceptance target | Not applicable | Keep in sync with each native installer matrix |

## Interpretation

- The Debian, Windows and macOS CI jobs use ephemeral/test signing material
  where applicable. A passing test signature is not a production release
  signature and does not prove a customer-trusted signing identity.
- Linux CI validates package transaction and recovery behavior, but only
  statically verifies the packaged systemd unit. It does not prove that the
  service starts under a real per-user systemd manager or survives session and
  machine lifecycle events.
- Windows CI exercises an actual SCM service registration and MSI rollback.
  Production Authenticode signing and a declared supported Windows-version
  matrix remain release requirements.
- macOS CI exercises native PKG installation on both runner architectures,
  LaunchAgent and Keychain paths, and data-preserving uninstall. The PKG is
  deliberately unsigned for CI; production Developer ID signing and notarization
  are still release requirements. Full crash/power-loss injection through the
  PKG transaction has not yet been demonstrated.
- CI success is scoped to the exact runner images and operations listed above.
  It is not a blanket claim of compatibility with all Debian, Ubuntu, Windows,
  or macOS releases.

## Evidence commands

- `bash scripts/install/validate_target.sh`
- `python3 -m build`
- `bash scripts/release/build_deb.sh <version> amd64`
- `bash scripts/release/verify_installer.sh <package.deb> <SHA256SUMS>`
- GitHub Actions run: https://github.com/AxyronAtomic/AXYRON-Cyber-Core/actions/runs/47663840105
