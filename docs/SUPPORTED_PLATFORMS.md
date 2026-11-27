# Supported platforms (Phase 10 baseline)

## OS matrix
| OS | Arch | Status | Service manager | Notes |
|---|---:|---|---|---|
| Ubuntu 24.04 LTS | x86_64 | supported target | systemd user service | primary dev/CI target |
| Debian 12 | x86_64 | supported target | systemd user service | requires Python 3.12 |
| RHEL 9 / Rocky 9 | x86_64 | supported target | systemd user service | SELinux policies TBD |
| macOS 14+ | arm64/x86_64 | supported target | launchd user agent | keychain integration required for prod |
| Windows 11 | x86_64 | supported target | Windows Service / Scheduled Task | Credential Manager required for prod |

## Minimum hardware
- CPU: 2 cores
- RAM: 4 GB (8 GB recommended for local scanning workloads)
- Disk: 2 GB free + space for logs/evidence/state
- Network: outbound HTTPS to Axyron Platform; no inbound ports required

## Runtime
- Python 3.12.x
- SQLite 3 with WAL support
- OpenSSL/TLS stack provided by OS/Python

## Production blockers
Hardware/OS acceptance testing, signed installers, and OS-native credential stores remain required before claiming production support.
