# Local installation (developer/packaging baseline)

This repository now includes a minimal packaging baseline, not a finished end-user installer.

## Requirements
- Python 3.12+
- Linux/macOS/Windows supported by Python runtime; production OS support matrix is still defined in ROADMAP Phase 10.
- Local loopback-only control service by default (`127.0.0.1`).

## Install from source
```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Bootstrap explicit local admin
```bash
axyron-core bootstrap-admin --principal-id operator --agent-id local-admin --supported-task-types identity.principal.create,identity.credential.issue
```
Store the returned credential in an OS-protected secret manager. It is displayed once.

## Run service
```bash
axyron-core serve --port 8765
axyron-core status --port 8765
```

## systemd user unit (Linux)
```bash
python -c "from core.service.systemd import write_systemd_user_unit; write_systemd_user_unit('~/.config/systemd/user/axyron-core.service', exec_start='axyron-core serve --port 8765')"
systemctl --user daemon-reload
systemctl --user enable --now axyron-core.service
```

## Security defaults
- Control service binds loopback only.
- No secrets in config files; config loader rejects secret-like keys.
- Identity/capability/audit/state DBs are per-user local SQLite files.
- Assessment outbox alert sink path can be configured; payload-free JSONL only.

## Still missing for production
Signed installers, SBOM/dependency scanning in CI release, OS-native service managers for macOS/Windows, update/rollback/uninstall, OS-protected credential/key stores, backup/restore/key rotation runbooks, and production acceptance review. See `ROADMAP.md`.
