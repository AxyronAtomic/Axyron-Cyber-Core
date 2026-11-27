# Evidence matrix (local vs external)

| Area | Local evidence | Status | External blocker |
|---|---|---|---|
| Runtime/state/audit/identity | `unittest discover` 580 OK; SQLite stores, approval outbox, local service authz | Baseline verified | Target OS/prod deployment |
| Sandbox/isolation | 173 isolation/sandbox tests previously PASS on this host; fail-closed Win/macOS enforcers | Baseline verified (Linux host) | Native Win/macOS prod backends, kernel allowlist audit |
| Platform API | HTTPS client, contract v1 encode/decode, mockable provider interface | Baseline verified | Live Axyron Platform contract/creds |
| Memory/workflow | Provenance projection, workflow smoke, prompt-injection indicators | Baseline verified | External source verification, adversarial eval |
| Data curation | Sanitization, approval gate, export manifest, CLI curate-export | Baseline verified | Live Platform dataset/training pipeline |
| MCP/tools | Registry/persistence, tool gateway allow/audit hook | Baseline verified | Remote MCP handshake/binding, prod tool provisioning |
| Integrations | 8 adapters with scope/credential-ref health validation | Baseline only | Real creds/infra/endpoints |
| Specialist agents | 9 baseline agents with deterministic rule outputs | Baseline only | Real tool/data/runtime integration |
| Install/ops | build/deb/SHA256/runtime-check/init/backup/restore/verify-release | Baseline verified | Signed installers, keychains, embedded runtime, multi-OS signoff |
| CI/gates | compile/test/build/SBOM/pip-audit workflow baseline | Baseline verified | Signing/provenance, prod E2E/load gates |
