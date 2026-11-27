# Phase 10 closure status

## Baseline implemented in-repo
- Supported OS/hardware matrix documented: `docs/SUPPORTED_PLATFORMS.md`.
- Packaging baseline: `pyproject.toml`, console script, systemd user unit generator with hardening, launchd/Windows command renderers, install script.
- Runtime/deps: CI validates Python 3.12; package declares `>=3.12`.
- Local control: loopback-only bind enforced; no implicit privileged grants; explicit bootstrap.
- State dirs: POSIX 0700 creation (`core/state/paths.py`).
- Outbound Platform: HTTPS-only, no redirects, bounded request/response, no creds in URL.
- Diagnostics: `axyron-core diagnostics` payload-free; runbooks for backup/restore/key rotation.
- Update/uninstall baselines: manifest sha256 verification, uninstall preserve/erase planning.
- CI/SBOM: compile+tests workflow, minimal SBOM placeholder script.

## Must be executed/validated before marking ROADMAP items complete
- Signed installers/packages per OS (MSI/pkg/deb/rpm), signature verification on install/update.
- Real macOS launchd and Windows Service deployment tests on target OSes.
- OS-native credential storage integration and tests (Keychain/Credential Manager/Secret Service).
- Guided first-run GUI/installer flow.
- Atomic update/rollback with health gate; uninstall tested with preserve/secure-erase on real profiles.
- Backup/restore/key rotation executed end-to-end on supported OSes.
- Full SBOM (CycloneDX), dependency vuln scan, license gate, release signing/provenance in release pipeline.
- Operational acceptance: load/concurrency/exhaustion, installer/upgrade/uninstall E2E, OS/hardware matrix signoff.

## ROADMAP marking rule
Do not check Phase 10 items until implementation + tests/evidence exist for the specific item.
