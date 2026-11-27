# Production readiness checklist (Phase 10)

## Implemented baseline
- [x] Loopback-only local control service default.
- [x] Config rejects secret-like keys; no secrets in config.
- [x] Per-user state/identity/audit/capability paths with POSIX 0700 parent dirs.
- [x] Explicit bootstrap command; no implicit grants.
- [x] Packaging baseline (`pyproject.toml`, console script).
- [x] Linux systemd user unit generator + install script.
- [x] Minimal CI workflow and SBOM placeholder script.
- [x] Outbound Platform client is HTTPS-only, no redirects, bounded.

## Open blockers (must close before production)
- [ ] Signed installers/packages per supported OS; verify signatures on install/update.
- [ ] macOS launchd + Windows Service lifecycle management.
- [ ] OS-protected credential storage (Keychain/Credential Manager/Secret Service/libsecret) for bearer/API secrets.
- [ ] Update/rollback with atomic release switch and health gate.
- [ ] Uninstall flow with explicit data-preserve or secure-erase choice.
- [ ] Backup/restore and key rotation runbooks + tested commands.
- [ ] Full SBOM (cyclonedx-py/syft), dependency vulnerability scan, license policy gate in CI.
- [ ] Release signing (Sigstore/cosign or OS-native) and provenance/attestation.
- [ ] Production acceptance: load/concurrency/resource exhaustion, E2E workflows, installer/upgrade/uninstall tests.
- [ ] External alert sink deployment/config hardening and monitoring.
- [ ] Supported OS/hardware matrix and support policy.
