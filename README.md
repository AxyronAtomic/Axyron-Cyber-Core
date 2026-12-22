# Axyron Cyber-Core

Axyron-Core is an independent cybersecurity engine, not the general-purpose core for other AXYRON ATOMIC projects. It provides specialist agents, security skills, controlled tools, policy enforcement, audit, evidence, operational memory and approved dataset preparation.

## Responsibility split

- **Axyron Platform** connects to and manages the AI model, exposes model inference through a secured API, and owns billing, subscriptions, dataset storage, model training and fine-tuning.
- **Axyron-Core** owns cybersecurity orchestration, specialist agents, operational memory, security tools, policies, controlled execution, evidence, audit and preparation of approved cybersecurity training datasets.
- **The model does not authorize actions.** Core validates model output and independently checks policy and permissions before every tool action.
- **Training data is not uploaded automatically.** Core classifies, sanitizes, checks provenance and usage rights, labels and obtains approval before submitting curated datasets to Axyron Platform.

## Runtime modes

### Multiuser server platform (primary delivery)

The server application lives in `core/server/` and is separate from the desktop loopback service. It provides:

- versioned HTTP API under `/api/v1` with `/api/v1/health/live` and `/api/v1/health/ready`;
- CSP-strict web panel backed only by the real API;
- remote `axyron` CLI over HTTPS with OS credential storage, device binding and token renewal;
- PostgreSQL persistence and forward migrations (SQLite remains a local development/test adapter);
- durable job queue with atomic plan/license entitlement checks and quota reservations;
- isolated worker process that runs jobs in a bubblewrap (`bwrap`) namespace sandbox, with resource limits, private workspace, dropped capabilities and no network namespace in staging/production;
- private tenant-scoped artifact storage, persistent audit, sessions and device revocation.

Request path:

```text
Browser / CLI / API -> auth -> tenant -> license & plan -> Policy Engine
  -> agent -> skill -> tool -> isolated worker -> audit -> result
```

Cyber Core requires an active paid subscription (Starter or higher). A free AXYRON ATOMIC account does not grant Cyber Core execution access. Executions are reserved atomically before queueing and settled exactly once. The worker refuses to start when the required sandbox cannot be attested; `restricted-process` is accepted only in explicit development/test configurations.

See [docs/SERVER_MIGRATION.md](docs/SERVER_MIGRATION.md) for the architecture and security gates, [docs/SERVER_DEPLOYMENT.md](docs/SERVER_DEPLOYMENT.md) for the single-VPS deployment runbook (nginx TLS edge, API/worker systemd units, PostgreSQL, backup/restore and verification), and [docs/DEPLOYMENT_STEP_BY_STEP.md](docs/DEPLOYMENT_STEP_BY_STEP.md) for the Spanish step-by-step guide (local/VPS + Railway, domains, DuckDNS, TLS, owner provisioning and verification).

### Local desktop runtime

The original local-first engine remains available for the desktop GUI, local CLI, development and compatibility:

- `axyron-core` CLI and Tkinter GUI controlling a loopback-only local service (`core/service/local_api.py`);
- local SQLite identity, capability, tool-permission, audit, evidence, memory and task-state stores;
- explicit bootstrap, deny-by-default authorization, checkpoints and cooperative cancellation;
- outbound-only Platform connectivity by default; the local control service is never published as a public API.

Local installation targets are documented in [docs/SUPPORTED_PLATFORMS.md](docs/SUPPORTED_PLATFORMS.md), [docs/INSTALL_MATRIX.md](docs/INSTALL_MATRIX.md) and [docs/INSTALL.md](docs/INSTALL.md). They are validation targets until native install, upgrade, uninstall and signing acceptance pass on each OS.

## Installation and development

Requires Python 3.12+.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,server]"
```

Optional extras: `dev` adds `pytest`; `server` adds the PostgreSQL driver (`psycopg`). Without `server`, SQLite development/tests still work.

Validation:

```bash
python -m compileall -q core security integrations tests
python -m unittest discover -s tests -t . -p 'test_*.py' -v
python -m unittest discover -s tests/server -p 'test_*.py' -v
python -m core.cli runtime-check
```

- PostgreSQL integration tests (`tests/server/test_postgres.py`) run when `AXYRON_TEST_POSTGRES_URL` points to a disposable database; otherwise they skip.
- Real bubblewrap tests (`tests/server/test_sandbox_bwrap.py`) run when `AXYRON_TEST_BWRAP=1` on a host with unprivileged user namespaces; when enabled, a broken sandbox fails the run.
- Optional-dependency tools such as `pytest` or the Tkinter GUI require those components to be installed in the active interpreter.

### Server development run

```bash
# Copy deploy/server.env.example and edit values for a local/dev environment.
# Production settings enforce platform auth, PostgreSQL TLS, bwrap and non-root worker.
python -m core.server              # API + web panel
python -m core.server.worker       # durable job worker
axyron login --server http://127.0.0.1:8080
```

Use `https://` in deployed environments. For staging/production, follow the TLS reverse-proxy, systemd, firewall and health-check steps in [docs/SERVER_DEPLOYMENT.md](docs/SERVER_DEPLOYMENT.md).

### Local runtime commands

```bash
python3 -m core.cli runtime-check
python3 -m core.cli init --port 8765
python3 -m core.cli bootstrap-admin --principal-id <id>
python3 -m core.cli serve --port 8765
python3 -m core.cli status --port 8765
python3 -m core.cli diagnostics
python3 -m core.cli backup --out backup.tar.gz
python3 -m core.cli restore --archive backup.tar.gz --force
python3 -m core.cli verify-release --manifest dist/release-manifest.json --artifact <artifact>
```

See [docs/RUNBOOKS.md](docs/RUNBOOKS.md), [docs/INSTALL.md](docs/INSTALL.md) and [docs/RELEASE.md](docs/RELEASE.md) for local operation, packaging and signing baselines.

## Remote CLI and API

Users do not need this repository: the `axyron` remote client is a
single-file zipapp built from `core/server/cli.py` (standard library only —
the OS keyring is used when available and silently falls back to a `0600`
credentials file). Download the latest release and run it directly:

```bash
curl -L https://github.com/AxyronAtomic/Axyron-Cyber-Core/releases/latest/download/axyron.pyz -o axyron
python3 axyron login --server https://api-sevyron.duckdns.org
python3 axyron agents list
```

Build it locally with `make cli` (output: `dist/axyron.pyz`).

The `axyron` CLI uses the same authenticated `/api/v1` API as the web panel. Tokens are stored in the OS keyring when available (otherwise a `0600` file in the user config directory) and access tokens are renewed in a controlled way. Supported command groups include:

```text
axyron login | logout | account | usage
axyron agents list | show
axyron tools list
axyron run <agent_id> --target <path> --mode <mode>
axyron jobs list | show | cancel
axyron approvals list | approve | reject
axyron devices list | revoke
axyron sessions list | revoke
axyron config | version
```

Uploads use `POST /api/v1/artifacts` (raw archive body, `X-File-Name`), then `POST /api/v1/jobs` with `input_artifact_id`, `target`, `agent_id`, `mode` and `idempotency_key`. Artifacts are private and tenant-scoped; there is no public artifact URL. The panel and API share the same authorization path and rate limits.

### MCP endpoint

The API also exposes the control plane as a remote MCP (Model Context
Protocol) server at `POST /mcp`: JSON-RPC 2.0 over streamable HTTP, no SDK
required, authenticated with the same bearer token as `/api/v1`. Tools
include `agents_list`, `agents_show`, `tools_catalog`, `artifacts_upload`,
`jobs_create`, `jobs_list`, `jobs_status`, `jobs_cancel`,
`artifacts_download` and `approvals_list`/`approvals_decide`; every call
runs through the same entitlement, quota, policy and audit path as the REST
API. The `initialize` handshake returns an opaque `Mcp-Session-Id` header
that the client echoes back.

## Data lifecycle and security limits

- Operational logs, incidents and evidence remain operational data by default. Only curated, sanitized and authorized examples can enter a training dataset; dataset submission and model training are separate operations.
- Every action is denied until identity, capability, target scope and policy are validated. High-impact or external-impacting actions require explicit approval; audit events are append-only per tenant.
- Local process isolation is a restricted execution primitive, not a complete hostile-workload sandbox. The multiuser worker requires the attested `bwrap` backend; unsupported isolation fails closed.
- Secrets (server HMAC key, Platform service token, entitlement verification keys, signing keys) are injected at runtime and never committed. Artifacts use private storage: filesystem (`AXYRON_SERVER_ARTIFACT_ROOT`, default) or PostgreSQL (`AXYRON_SERVER_ARTIFACT_BACKEND=database`); production must encrypt storage/backups and keep PostgreSQL internal.
- Deployment artifacts in `deploy/` (Dockerfile for API packaging, PostgreSQL-only compose service, nginx TLS config, systemd units, env template) are applied on a single-host production reference deployment in `self_hosted` mode, served at `sevyron.duckdns.org` (panel), `api-sevyron.duckdns.org` (REST + MCP) and `admin-sevyron.duckdns.org`; see [docs/SERVER_DEPLOYMENT.md](docs/SERVER_DEPLOYMENT.md) and [docs/DEPLOYMENT_STEP_BY_STEP.md](docs/DEPLOYMENT_STEP_BY_STEP.md). A single-service Railway variant builds the all-in-one image in GitHub Actions (`ghcr.io/axyronatomic/axyron-core-railway:latest`) and runs it on Railway's VM runtime without a persistent volume: internal nginx + API + bubblewrap worker, with artifacts stored in PostgreSQL (`AXYRON_SERVER_ARTIFACT_BACKEND=database`). Secrets, TLS issuance and router/DNS operations remain external and are never committed.

## Catalog and tool reality

The catalog declares 80 agents, 400 skills and 70 tool specifications (`core/catalog/catalog_data.py`). These are registered definitions, not proof of operational capability. Some tools are local deterministic handlers, some require provider injection from a composed runtime, and some are intentionally unavailable until a real external capability is reviewed. Any execution must pass `AuthorizedToolExecutor`, the Security Kernel, exact-scope grants and risk/approval policy; unavailable handlers fail rather than return fake success.

## Repository layout

- `core/`: orchestrator, agent runtime, policy engine, identity, permissions, secrets, audit, evidence, protection/ARPS, licensing, Platform client, local service/GUI and the server platform (`core/server/`).
- `security/`: SOC, vulnerability assessment, asset discovery, network exposure and specialist agents.
- `integrations/`: GitHub, Docker, Kubernetes, Linux, cloud, security tools, SIEM and threat-intel adapters.
- `deploy/`: Dockerfile, PostgreSQL compose service, nginx config, systemd units, environment template and certificate helper.
- `scripts/`: installer, service and release build/verification scripts.
- `tests/`: unit, integration, server and infrastructure-gated suites.
- `docs/`: architecture, security, deployment, licensing, Platform API and operational documentation.
- `.github/workflows/`: CI (`ci.yml`) and the on-demand infrastructure verification runner (`infra-verification.yml`).

## Verification and CI

- `ci.yml` runs the full Python suite on Linux, compile checks, dependency lock validation, catalog diagnostics, PostgreSQL migration tests and container/deployment artifact checks.
- `infra-verification.yml` runs on demand (`gh workflow run infra-verification.yml --ref main`) and verifies on real Linux runners what a development host cannot: full suite with the server extra, PostgreSQL 18 integration, real bubblewrap namespaces and attestation, job execution under bwrap, container/compose build, nginx syntax and systemd unit validation.
- Installer smoke jobs that fetch an external AXYRON release trust key depend on that external endpoint being reachable; failures there are infrastructure/configuration blockers, not automatically code failures.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security policy](docs/SECURITY.md) and [Threat model](docs/THREAT_MODEL.md)
- [Server migration architecture](docs/SERVER_MIGRATION.md), [Server deployment](docs/SERVER_DEPLOYMENT.md) and [step-by-step deployment (Spanish)](docs/DEPLOYMENT_STEP_BY_STEP.md)
- [Local installation](docs/INSTALL.md), [install matrix](docs/INSTALL_MATRIX.md) and [supported platforms](docs/SUPPORTED_PLATFORMS.md)
- [Licensing protocol](docs/LICENSING_PROTOCOL.md), [Platform API](docs/AXYRON_PLATFORM_API.md) and [Platform capabilities](docs/PLATFORM_CAPABILITIES.md)
- [Release and signing](docs/RELEASE.md), [local runbooks](docs/RUNBOOKS.md) and [release uv bootstrap](docs/UV_BOOTSTRAP.md)
- [SOC cases](docs/SOC_CASE_MANAGEMENT.md), [triage ingestion](docs/SOC_TRIAGE_INGESTION.md), [prioritization](docs/SOC_PRIORITIZATION.md), [correlation](docs/SOC_CROSS_TASK_CORRELATION.md) and [incident reporting](docs/SOC_INCIDENT_REPORTING.md)
- [Evidence](docs/EVIDENCE.md), [evidence storage](docs/EVIDENCE_STORAGE.md), [execution evidence](docs/EXECUTION_EVIDENCE.md) and [operational memory](docs/OPERATIONAL_MEMORY.md)
- [Vulnerability assessment](docs/VULNERABILITY_ASSESSMENT.md), [network exposure](docs/NETWORK_EXPOSURE.md), [MCP trust](docs/MCP_TRUST.md), [ARPS matrix](docs/ARPS_IMPLEMENTATION_MATRIX.md) and [Railway cloud manager](docs/integrations/railway-cloud-manager.md)
- [Contributing](CONTRIBUTING.md)
