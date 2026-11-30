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

## Connect this local installation to AXYRON ATOMIC

Obtain the matching Ed25519 public-key trust file from a separately trusted, signed AXYRON-CORE release package. Do not download a trust key from an arbitrary URL, accept one from an account response, or generate a replacement key locally.

After installing the developer package and provisioning that trusted key file:

```bash
axyron-core core-activate --license-public-keys /trusted/path/axyron-core-license-keys.json
```

The command opens the system browser. Sign in to AXYRON ATOMIC and approve the CORE authorization request. The local client uses OAuth authorization-code + PKCE, registers this computer against the signed-in account, obtains a lease, verifies the signature and device binding, then stores the verified lease in encrypted local state. The bearer session is not persisted by the activation client.

Start the local service with license enforcement enabled:

```bash
axyron-core serve --require-license --license-public-keys /trusted/path/axyron-core-license-keys.json
```

The local service refuses startup if the cached lease is missing, invalid, expired, or signed by an untrusted key. The current runtime does not yet auto-renew leases, poll online revocation, or enforce offline grace. The public-key trust file must remain pinned and must be distributed through the trusted release channel.

**Release limitation:** this is a developer/source activation path, not a finished customer installer. Signed OS installers, native credential-manager integration, trusted keyring packaging, GUI activation, automatic renewal and production acceptance are still pending. Do not sell or advertise production-ready activation until those release requirements are complete.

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
