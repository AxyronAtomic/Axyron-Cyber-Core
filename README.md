# Axyron-Core

Axyron-Core is an independent autonomous engine dedicated exclusively to cybersecurity. It is not the general-purpose core for other AXYRON ATOMIC projects.

## Responsibility split
- **Axyron Platform** connects to and manages the AI model, exposes model inference through a secured API, and owns dataset storage and model training/fine-tuning operations.
- **Axyron-Core** owns cybersecurity orchestration, specialist agents, operational memory, security tools, policies, controlled execution, evidence, audit and preparation of approved cybersecurity training datasets.
- **The model does not authorize actions.** Axyron-Core validates model output and independently checks policy and permissions before every tool action.
- **Training data is not uploaded automatically.** Core classifies, sanitizes, checks provenance and usage rights, labels and obtains approval before submitting curated datasets to Axyron Platform.

## Runtime and installation
- Primary implementation language: Python 3.12.
- **Installation target: the user's own computer.** Axyron-Core runs locally on the user's machine, not hosted inside Axyron Platform.
- Axyron-Core connects outbound to Axyron Platform over secured APIs for model inference and separately approved dataset submission.
- The local installation must not require publicly exposing an inbound service port by default.
- User experience: graphical control application + CLI, both controlling a local background service.
- The local control service binds to loopback only by default. The local API includes `GET /health` and authenticated `POST /v1/authorize`; authenticated `POST /v1/catalog/submit` is enabled only when the service is started with the explicit `catalog=True` option. It is not a public remote administration API.
- OS/hardware validation-target matrix, install baselines, and local validation evidence: `docs/SUPPORTED_PLATFORMS.md`, `docs/INSTALL_MATRIX.md`, `docs/PHASE10_TEST_REPORT.md`.
- Model inference and approved dataset exchange use separate, versioned Axyron Platform API contracts.

## Local install/ops baselines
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
See `docs/INSTALL.md`, `docs/RUNBOOKS.md`, `docs/RELEASE.md`, and `docs/PHASE10_CLOSURE.md` for limits/caveats.

## Local state and task lifecycle
The durable state adapter uses SQLite with WAL mode, full synchronous commits, transactional schema migration, atomic task-ID reservation and guarded task-state transitions. Running tasks can append immutable, sequenced checkpoints whose canonical JSON payloads are SHA-256 verified on demand and during database integrity checks. Checkpoint-aware agents receive a narrow execution context that expires when their run ends. Checkpoints are not automatically resumed: interrupted tasks still require human review and re-authorization. The local service initializes and integrity-checks its per-user database before accepting health requests. Interrupted pending/running tasks are marked failed and require human review; they are never replayed automatically because cybersecurity actions may have side effects. The default database path follows Windows LocalAppData, macOS Application Support, or Linux XDG state-directory conventions. The in-memory adapter remains for tests and development only. Request parameters and credentials are not persisted by this initial adapter.

Start the local service with `python -m core.cli serve`; override the database path with `--state-db`. Check it with `python -m core.cli status`.

## Data lifecycle
Operational logs, incidents and evidence remain operational data by default. Approved retrieval knowledge can be used as context without changing model weights. Only curated, sanitized and authorized examples can enter a training dataset. Axyron Platform manages dataset storage, training jobs, model evaluation and model promotion.

## Canonical layout
- `core/`: orchestrator, agent runtime, policy, identity, permissions, secrets, audit, evidence and event bus.
- `security/`: SOC, threat hunting, incident response, malware, red/blue team, DevSecOps, MCP and agent security.
- `integrations/`: Axyron Platform APIs, GitHub, Docker, Kubernetes, Linux, cloud and security tools.
- `tests/`: security, agents, permissions, MCP and resilience.
- `docs/`: architecture and security policy.
- `config/`: example deny-by-default policy.
- `Makefile`, `bootstrap_repo.sh`, `.github/workflows/ci.yml`: local checks, bootstrap and CI.

## Catalog capability status

The catalog declares 80 agents, 400 skills and 70 tools. This is inventory, not an operational-capability claim: 394 skills have explicit tool mappings and six are deliberately non-executable pending capability review. Tool handlers: 44 real local deterministic implementations (AST analysis, CVSS v3.1 calculation verified against NVD references, log/IOC analysis, HTML parsing, SQLite read-only queries, local metrics and more), 6 provider-injected (inference, evidence, memory, audit, orchestrator, approvals — real when the service composition supplies the runtime), and 20 deliberately external (active scanning, shell/sandbox execution, cloud/container clients, web fetching) that stay unavailable by design rather than faking work. Only an authenticated, exact-scope call through AuthorizedToolExecutor and the Security Kernel can exercise any tool. See MATRIZ_80x400x70_STATUS.md for the per-tool breakdown.

### Resolved dependency analysis

The `dependency_analyzer` uses Astral `uv` to display the real resolved dependency tree from `uv.lock`, including transitive dependencies and optional groups/extras. The Linux, macOS and Windows setup scripts install a pinned `uv` binary into the local application environment and generate/synchronize the lockfile during installation. Analysis is read-only (`uv tree --locked`): a missing or stale lockfile is reported as `PARTIAL` rather than being modified during an analysis request.

## Controlled execution path
`Authorized Local Request → Identity → Policy → Context → Axyron Platform Model API → Validated Plan → Permission Check → Local Tool Gateway → Execution → Evidence → Audit`

Deny by default, least privilege, scoped capabilities, and human approval for high-impact operations. Secrets must never be exposed in prompts, logs or training datasets.

## Getting started
Run `bash bootstrap_repo.sh` and then `make check` using Python 3.12. This is the developer bootstrap, not yet a finished end-user installer.

The opt-in Linux restricted process runner applies OS resource ceilings to explicitly allowlisted executables; it is not a complete filesystem/network sandbox and is not yet integrated with agent execution. See docs/PROCESS_ISOLATION.md.

The runtime baseline includes typed task contracts, an event bus, agent interface, bounded orchestrator, fail-closed authorization, atomic task admission, SQLite task state/checkpoints, identity and audit stores, a loopback API and a Tkinter/ttk GUI shell. These components are not all production-accepted: the regression suite is executed continuously (870 tests, deterministic; see PROJECT_PROGRESS.md), the GUI composes a real principal-scoped SQLiteGuiDataProvider on the desktop path (the empty provider remains a host-injection fallback only), the process runner is not a hostile-workload sandbox, and most external scanner/infrastructure/model integrations remain unavailable or partial. See [docs/ARCHITECTURE_AUDIT.md](docs/ARCHITECTURE_AUDIT.md) for the verified limits and [ROADMAP.md](ROADMAP.md) for the reconciled implementation checklist.

## Evidence and limits
- Local baseline evidence: `docs/EVIDENCE_MATRIX.md`, `docs/PHASE10_TEST_REPORT.md`.
- Roadmap checkboxes are baseline-tracked; items marked with caveats may still require external production validation (Platform, target OS, signing, keychains, live integrations, E2E/load signoff).

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Security](docs/SECURITY.md)
- [Development roadmap](ROADMAP.md)
- [Evidence matrix](docs/EVIDENCE_MATRIX.md)


## Agent retry safety

Automatic retries are disabled by default. Retry requires **two independent conditions**: the agent manifest declares `retry_safe=True`, and the agent ID is explicitly included in the orchestrator's locally configured `trusted_retry_agent_ids` allowlist. The manifest is only an idempotency claim; it cannot grant retry authority to itself. The allowlist must be maintained by the trusted application/operator configuration after code review and verification. Unknown outcomes and side-effecting cybersecurity actions must not be retried automatically.


## Cooperative task cancellation

The orchestrator exposes `cancel_task(task_id)`, which records a durable cancellation request and emits an event-bus notification. Context-aware agents can poll `context.cancellation_requested()` and must call `context.raise_if_cancelled()` at safe boundaries; checkpoint writes also check for cancellation first. The runtime marks a task cancelled only after an agent acknowledges the request. This is cooperative cancellation, not forced process termination: legacy agents and external subprocesses are not guaranteed to stop. An unresponsive operation remains running until it returns or times out, and uncertain external side effects require human review. Cancellation requests survive restart; interrupted tasks continue through fail-closed recovery and are never replayed automatically.
