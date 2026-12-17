# Axyron-Core Architecture

## Mission and ownership

Axyron-Core is an independent engine dedicated exclusively to cybersecurity: threat detection, security analysis, vulnerability assessment, malware analysis, authorized testing, defensive operations, incident response and auditable security automation.

It is not the general-purpose core or central controller for other AXYRON ATOMIC projects.

## Responsibility split

### Axyron Platform
- Connects to and manages the AI model.
- Exposes model inference to Axyron-Core through a secured, versioned API.
- Owns model-provider configuration, model lifecycle and training/fine-tuning operations.
- Receives, stores and governs approved cybersecurity datasets submitted by Axyron-Core.

### Axyron-Core
- Runs locally on the user's computer as an independently installed cybersecurity engine.
- Owns cybersecurity task planning and orchestration, specialist agents and their lifecycle.
- Owns operational memory, task state, case history and evidence on the local installation by default.
- Curates, sanitizes, labels and validates eligible cybersecurity examples.
- Submits only approved datasets to Axyron Platform through a separate secured data API.
- Enforces identity, authorization, policy, approvals and execution limits.
- Verifies results and records auditable evidence.

The model supplies inference, not authority. Model output, plans, tool suggestions and generated arguments are untrusted until validated by Axyron-Core. No model response can bypass the security kernel or directly execute a tool.

## Runtime and deployment boundaries

Axyron-Core has two separate runtime modes that share the same security, agent, policy, tool, evidence and audit components:

- **Local desktop runtime:** an independently installed cybersecurity engine for the user's computer. It runs a loopback-only local control service (`core/service/local_api.py`), a Tkinter GUI, the `axyron-core` CLI and local SQLite state stores. It is not a workload hosted inside Axyron Platform. Axyron Platform remains a remote model and dataset service accessed through secured outbound APIs.
- **Multiuser server platform:** a separate application (`core/server/`) for dedicated VPS deployment, exposed only through a TLS reverse proxy. It provides a versioned `/api/v1` HTTP API, a CSP-strict web panel, a remote `axyron` CLI, PostgreSQL persistence, durable job queue, atomic paid-plan quota reservations, private tenant-scoped artifact storage and isolated workers. The server never exposes the local loopback control service, database, queue or worker ports publicly. Architecture and release gates are defined in `docs/SERVER_MIGRATION.md`; deployment is documented in `docs/SERVER_DEPLOYMENT.md`.

- Primary implementation language: **Python 3.12**.
- A target OS/hardware matrix is documented in `docs/SUPPORTED_PLATFORMS.md`, but target entries are not production support claims. Ubuntu 24.04 x86_64 is the locally exercised baseline; every other target still needs native install, credential-store, service lifecycle, isolation and acceptance evidence.
- Local data, configuration, credentials and evidence must use OS-appropriate protected storage and filesystem permissions.
- In local mode the default network posture is outbound-only for platform API connections. Do not expose an inbound public listener or public port unless a specific local feature requires it and the user explicitly enables it.
- Loss of internet or Platform API connectivity must not disable local policy enforcement, audit integrity, local data access or safe shutdown. Model-dependent work and dataset transfer may pause until connectivity returns.

## Local control plane: service, GUI and CLI

The local service is the control boundary for the installed engine. It binds to loopback by default. The local HTTP surface includes `GET /health` and authenticated `POST /v1/authorize`; authenticated `POST /v1/catalog/submit` is enabled only when the service is started with the explicit `catalog=True` option. The POST routes validate bearer identity, request bounds and authorization, and require audit persistence before returning a decision/result. They are not a general remote administration API. The configured task-state database path is propagated into catalog submissions; a caller-supplied runtime with a conflicting state path is rejected. Production review must still validate origin/CSRF behavior, request parsing edge cases, rate-limit scope, client authentication lifecycle and full service composition.

The GUI baseline is native Tkinter/ttk. It uses an injected `GuiDataProvider`; the default `EmptyGuiDataProvider` intentionally shows no operational records. A principal-scoped SQLite provider exists, but a host must explicitly compose it with the correct stores and authenticated principal. Therefore a visible GUI tab does not prove that its data is connected. The CLI and GUI authorization clients use the loopback security boundary; complete end-user packaging and target-OS validation remain open.

## Server control plane: API, web panel, worker and remote CLI

The multiuser server application is a separate trust boundary from the local service. The public TLS reverse proxy forwards only to the loopback-bound API; the API authenticates browser cookies or bearer tokens, resolves an immutable tenant context, validates plan entitlements and quota admission, persists jobs and quota reservations transactionally, and queues work for a separate non-root worker process. The worker claims jobs under a lease and executes each job in an attested bubblewrap namespace with a private workspace, bounded memory/CPU/time/output and no network namespace. The browser panel and the remote `axyron` CLI use the same versioned `/api/v1` API and authorization checks. Artifacts are tenant-scoped private storage; audit events are append-only. SQLite remains a development/test adapter for the server; staging and production require PostgreSQL with TLS and fail-closed settings (platform auth, bwrap, non-root worker). Full architecture and gates: `docs/SERVER_MIGRATION.md` and `docs/SERVER_DEPLOYMENT.md`.

## Platform API boundaries
Implement a versioned inference API client and a separate data-submission API client. Contracts must specify authentication, authorization scopes, request/response schemas, context limits, timeouts, retries, rate limits, streaming/asynchronous behavior where supported, error semantics and correlation IDs.

Keep platform-specific adapters separate from agent and orchestration logic. Normalize model responses behind an internal provider interface so model changes behind Axyron Platform do not require rewriting agents or the core runtime.

Treat all model responses as untrusted input. Validate structured outputs against schemas, enforce context and resource budgets, redact secrets, and record safe metadata for observability. Never place credentials or unrestricted tool access in model prompts.

## Cybersecurity data and model-improvement boundary

Axyron-Core must distinguish three data classes:

1. **Operational data:** live alerts, logs, customer/tenant information, case records, raw tool output and incident evidence. Stored locally and governed for operations by default; not training material by default.
2. **Knowledge/retrieval data:** approved, source-attributed security knowledge used to retrieve context for inference (RAG/search). Updating this knowledge base does not change model weights.
3. **Training datasets:** curated, sanitized, labeled and explicitly approved examples submitted to Axyron Platform for dataset storage and possible training/fine-tuning.

The data pipeline is: collect → classify → minimize → sanitize/redact → verify source and usage rights → deduplicate → label → quality-check → obtain required approval → version and hash → submit to Axyron Platform → platform review/training → evaluate → approve model promotion.

Never automatically submit raw logs, credentials, secrets, personal/customer data, proprietary content without usage rights, unverified tool output or attacker-controlled text. Guard against data poisoning and prompt injection. Retain provenance, dataset version, source classification, approval record and deletion/correction lineage. Support retention limits and deletion/correction propagation where required.

Axyron-Core prepares and submits datasets; Axyron Platform owns dataset storage, training jobs, model versioning and model deployment. Dataset upload is not training. Training must be a separate, explicitly authorized platform operation, evaluated against held-out security benchmarks before a trained model is promoted.

## Autonomous cybersecurity execution loop
1. Receive a cybersecurity task from an authorized local user or authorized integration.
2. Authenticate the caller and resolve scope and permissions.
3. Assemble relevant local case context and approved security knowledge.
4. Request model inference through the Axyron Platform API when needed.
5. Convert the proposed plan into validated, policy-checked actions.
6. Require human approval when risk policy demands it.
7. Execute approved actions through isolated local tool/MCP gateways.
8. Collect results, evidence and provenance.
9. Evaluate outcomes and continue, revise or stop within bounded limits.
10. Return a report to the local user; append audit events.
11. Separately identify eligible learning examples; do not export them without the governed data pipeline above.

## Execution and trust path
`Local Authorized Request → Identity → Scope/Policy → Local Context → Platform Model API → Validated Plan → Permission Check → Local Tool Gateway → Execution → Local Evidence → Audit → Report`

Every action is denied by default until identity, capability, target scope and policy have been validated. Agents never receive unrestricted credentials or direct access to arbitrary tools.


## Catalog and capability reality

The catalog currently declares **80 agents, 400 skills and 70 tool specifications**. These are registry counts, not proof that 400 specialist skills or 70 operational tools are implemented.

- 394 skills have an explicit tool mapping. Six are deliberately non-executable until a real capability is reviewed: model training, hyperparameter optimization, data visualization, KPI engineering, dashboard generation and operational reporting.
- Tool handlers have different maturity levels: bounded local implementations, heuristic/partial helpers, provider-dependent integrations and explicitly unavailable operations. An unavailable handler must remain unavailable; it must not return a successful empty result.
- Deterministic catalog helper/template handlers are not an execution authority and must not be used as evidence that a specialist skill performed a real security operation.
- `core/catalog/runtime_matrix.py` is a static catalog/contract inventory. It does not execute handlers. Real execution evidence must go through `AuthorizedToolExecutor`, Security Kernel authorization, exact tool/resource grants, risk controls and approval gates.
- The runtime and orchestrator preserve `ok`, `partial`, `unavailable`, `planned`, `blocked` and `error` outcomes. A non-success agent result must not be persisted as a succeeded task.
- The catalog includes tools that are intentionally not connected to live providers. A registered tool ID or handler object is not a production capability.

## Module ownership
- `core/orchestrator`: task coordination, scheduling, delegation and lifecycle.
- `core/agent_runtime`: isolated agent execution and lifecycle contracts.
- `core/policy_engine`: policy evaluation; deny by default.
- `core/identity`, `permissions`: identities, roles, capabilities and authorization.
- `core/secrets`: secret references, controlled retrieval and redaction.
- `core/event_bus`: typed internal events.
- `core/audit`, `evidence`: append-oriented audit trail and verifiable artifacts.
- `core/server`: multiuser server platform (versioned API, CSP web panel, auth/tenancy, entitlements/plans, durable store, isolated worker, artifact storage and remote CLI). It does not import or publish the desktop loopback service as a public API.
- `security/`: SOC, hunting, response, malware analysis, authorized red/blue team, DevSecOps and agent/MCP security.
- `core/platform`: authenticated HTTPS transport, typed inference request/result contracts, provider adapters and connection/licensing/capability boundaries. The concrete Platform wire schema and live route contract still require Platform approval and integration tests.
- `core/data_curation`: local classification, sanitization, approval and dataset manifest baseline. Live Platform dataset submission, storage, review and training-job lifecycle are not complete.
- `integrations/`: adapters for GitHub, Docker, Kubernetes, Linux, cloud and security tools.
- `deploy/`: API packaging image, PostgreSQL compose service, nginx TLS edge config, systemd units and environment template.

## Memory and context
Axyron-Core has SQLite-backed task state, identity, capabilities, tool permissions, audit, operational memory and evidence stores, in addition to in-memory test adapters. Durable stores are not automatically a complete production deployment: database ownership, lifecycle, backups, key protection, retention, migrations and recovery must be provisioned and accepted together. The catalog memory tool is injected as an `AuthorizedMemoryManagerTool`; it derives principal/task identity from the authenticated invocation, records an audit event before reading and rejects caller-supplied principal IDs or database paths. Operational-memory retrieval is currently bounded and primarily lexical; semantic/vector retrieval, source attestation, external tamper anchoring and tokenizer-aware budgets remain open. Retrieved memory is untrusted data and never an authority source.

## Reliability and safety
Long-running jobs must persist state through checkpoints, use bounded retries with backoff, enforce timeouts and support cancellation. Events and audit records must carry correlation IDs. State transitions must be explicit and idempotent where possible. API or model failures must fail safely; they must never relax authorization.

## Trust boundaries
Treat prompts, model output, tool output, repository content, external alerts, API payloads, datasets and MCP responses as untrusted input. Validate schemas, provenance and scope at every boundary. Red-team operations are restricted to explicitly authorized targets.
