# Runbooks (baseline)

For deployment, backups, upgrades and verification of the multiuser server platform, use `docs/SERVER_DEPLOYMENT.md`. The commands below cover the local desktop runtime.

## Backup
- Stop service. Copy per-user state dir (`~/.local/state/axyron-core/` or platform equivalent) while preserving permissions.
- Include: `state/*.sqlite3`, audit logs, config (no secrets). Exclude credentials; they live in OS secret manager.
- Verify restore on a clean profile before trusting backup.

## Restore
- Stop service. Restore files with owner-only permissions (0700 dir, 0600 files).
- Run `axyron-core diagnostics` and `axyron-core status --port <port>`.
- Rotate credentials if backup origin is untrusted.

## Key rotation
- Issue new admin credential via explicit bootstrap/capability flow; revoke old capabilities/credentials in identity store.
- Rotate Platform API tokens in OS secret manager; never store in config.
- Record rotation in audit trail.

## Incident/diagnostics
- `axyron-core diagnostics` (payload-free).
- Collect service logs from OS service manager (journalctl/launchd/Event Viewer).
- Do not export secrets, raw prompts, or sensitive evidence without authorization.
