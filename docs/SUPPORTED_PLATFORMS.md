# Supported platform targets — validation status

This file describes targets and minimum hardware only. A target is **not production-supported** until clean installation, upgrade, uninstall, permissions, storage, networking, isolation and security acceptance pass on the exact OS version and architecture.

## Wave 1 — committed validation targets

| Platform | Version target | Architecture | Minimum hardware | Current evidence |
|---|---|---|---|---|
| Ubuntu | 24.04 LTS | x86_64 | 4 CPU cores, 8 GB RAM, 20 GB free disk | Local development/smoke baseline; not independent production acceptance |
| Windows | Windows 11 23H2 or newer supported release | x86_64 | 4 CPU cores, 8 GB RAM, 20 GB free disk | Validation target only; native service, credential store and installer acceptance open |

## Wave 2 — planned validation targets

| Platform | Version target | Architecture | Minimum hardware | Current evidence |
|---|---|---|---|---|
| Debian | Current stable at validation time | x86_64 | 4 CPU cores, 8 GB RAM, 20 GB free disk | Planned |
| macOS | Current supported major release at validation time | Apple silicon / x86_64 where dependencies permit | 4 CPU cores, 8 GB RAM, 20 GB free disk | Keyring's approved `keyring.backends.macOS` Keychain backend is wired in the credential-store allowlist; launchd identity/accessibility and native acceptance remain open |

## Wave 3 — planned validation targets

| Platform | Version target | Architecture | Minimum hardware | Current evidence |
|---|---|---|---|---|
| Fedora | Current supported release at validation time | x86_64 | 4 CPU cores, 8 GB RAM, 20 GB free disk | Planned |
| Kali Linux | Current supported rolling release at validation time | x86_64 | 4 CPU cores, 8 GB RAM, 20 GB free disk | Planned |

## Separate packaging path

| Platform | Version target | Architecture | Current evidence |
|---|---|---|---|
| Arch Linux | Current supported release at validation time | x86_64 | Planned packaging path |

## Minimum runtime baseline

- Python 3.12.x.
- SQLite with WAL support.
- OS-provided TLS/OpenSSL stack.
- Outbound HTTPS to Axyron Platform for model and approved dataset operations.
- No inbound public port required by default.

## Explicitly not committed as supported

Windows 10, FreeBSD, OpenBSD, Android and ChromeOS require separate feasibility and security validation. RHEL/Rocky are not currently in the committed validation waves. Python code executing on an OS does not make that OS a supported target.

## Release rule

The target matrix is not a passed validation report. Production support requires recorded installation, upgrade, uninstall, credential storage, service lifecycle, isolation, local storage, networking and security-test evidence for the exact OS/version/architecture combination. See `docs/INSTALL_MATRIX.md` and `docs/RELEASE.md` for installer and release acceptance, and `docs/SERVER_DEPLOYMENT.md` for the server platform targets.
