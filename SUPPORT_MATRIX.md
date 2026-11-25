# Supported Platform Target Matrix

This document defines the initial compatibility target and the minimum hardware baseline for
Axyron-Core. A target is not considered release-supported until its clean install, upgrade,
uninstall, permissions, storage, networking and security validation suite pass on the stated
version and architecture.

## Wave 1 — committed validation targets

| Platform | Version target | Architecture | Minimum hardware baseline | Status |
|---|---|---|---|---|
| Windows | Windows 11 23H2 or newer supported release | x86_64 | 4 CPU cores, 8 GB RAM, 20 GB free storage | Validation target |
| Ubuntu | 24.04 LTS or newer supported LTS | x86_64 | 4 CPU cores, 8 GB RAM, 20 GB free storage | Validation target |

## Wave 2 — planned validation targets

| Platform | Version target | Architecture | Minimum hardware baseline | Status |
|---|---|---|---|---|
| Debian | Current stable release at validation time | x86_64 | 4 CPU cores, 8 GB RAM, 20 GB free storage | Planned |
| macOS | Current supported major release at validation time | Apple silicon / x86_64 where dependency set permits | 4 CPU cores, 8 GB RAM, 20 GB free storage | Planned |

## Wave 3 — planned validation targets

| Platform | Version target | Architecture | Minimum hardware baseline | Status |
|---|---|---|---|---|
| Fedora | Current supported release at validation time | x86_64 | 4 CPU cores, 8 GB RAM, 20 GB free storage | Planned |
| Kali Linux | Current supported rolling release at validation time | x86_64 | 4 CPU cores, 8 GB RAM, 20 GB free storage | Planned |

## Wave 4 — separate packaging path

| Platform | Version target | Architecture | Status |
|---|---|---|---|
| Arch Linux | Current supported release at validation time | x86_64 | Planned packaging path |

## Explicitly not committed yet

Windows 10, FreeBSD, OpenBSD, Android and ChromeOS require separate feasibility and security
validation. They must not be advertised as supported merely because Python code can execute.

## Release rule

The matrix is a target definition, not evidence that validation has passed. Release support
requires recorded installation, upgrade, uninstall, permissions, local-storage, networking and
security-test evidence for the exact OS/version/architecture combination.
