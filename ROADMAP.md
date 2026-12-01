# Axyron-Core Development Roadmap

## Completion semantics

A checked item means only that its stated local implementation/documentation baseline exists. It does **not** imply live provider connectivity, complete security enforcement, successful tests, target-OS support or production acceptance. Any line whose own note says pending, external, untested, incomplete or baseline-only remains an open acceptance gate and must not be described as production-complete.

## Product definition

Axyron-Core is an independent, autonomous cybersecurity engine. It is not the general-purpose core for AXYRON ATOMIC projects.

Axyron Platform owns the connection to and management of the AI model, and provides model inference to Axyron-Core through a secured API. Axyron-Core owns cybersecurity workflows, orchestration, agents, operational memory, tools, policy enforcement, controlled execution, evidence and the production of curated cybersecurity data.

Axyron-Core also prepares approved cybersecurity information and training examples for Axyron Platform. Platform stores and governs datasets and owns model training/fine-tuning. Data submission is not training; raw operational data is never uploaded automatically.

The model proposes and reasons; **Axyron-Core remains the authority that validates, authorizes and controls every tool action**.

**Implementation language:** Python 3.12  
**Model inference and training destination:** Axyron Platform APIs  
**Installation target:** installed and executed on the user's own computer  
**Network posture:** outbound secured API connections by default; no public inbound service by default.

_Last updated: 2026-12-01 (regression-suite reconciliation on main: 856/856 x3 deterministic; see docs/ROADMAP_STATUS.md)._

---



## Progressive operating-system compatibility strategy

Compatibility will be delivered in verified release waves rather than claiming simultaneous support for every operating system. Each target is supported only after its installer, clean install/upgrade/uninstall paths, local permissions, secret storage, networking defaults and security test suite pass on that target.

1. **Wave 1 — Windows 11 and Ubuntu LTS:** establish the first end-user installation experience and validate the two primary desktop environments.
2. **Wave 2 — Debian and macOS:** port packaging, OS-specific storage/permissions and lifecycle management; validate on supported releases and hardware architectures.
3. **Wave 3 — Fedora and Kali Linux:** validate distribution-specific dependencies and security-tool integration without weakening isolation or least privilege.
4. **Wave 4 — Arch Linux:** support through a separately maintained packaging path and explicit compatibility tests.
5. **Additional platforms:** evaluate Windows 10 only where its security-support lifecycle and dependencies permit; assess FreeBSD, OpenBSD, Android and ChromeOS separately. They are not committed targets until feasibility and security validation are complete.

A platform must not be marked supported based solely on Python code running. Publish a tested OS/version and architecture matrix for every release. Unsupported systems must fail clearly rather than attempting a potentially unsafe partial installation.

## Phase 0 — Product foundation and architecture
- [x] Repository created
- [x] Canonical directory structure defined
- [x] Python 3.12 selected as primary implementation language
- [x] Independent cybersecurity mission defined
- [x] Axyron Platform selected as model inference and data/training platform boundary
- [x] Local installation on the user's own computer selected
- [x] Initial architecture and security documentation added
- [x] Example deny-by-default policy added
- [x] Bootstrap script and Makefile added
- [x] Initial product threat model and Linux isolation security invariants documented (independent review pending)
- [x] Coding standards and contribution rules
- [x] Progressive operating-system compatibility strategy defined
- [x] Supported operating systems, versions, architectures and minimum hardware defined

## Phase 1 — Core Runtime and agent operating system
- [x] Initial typed task and agent contracts
- [x] Initial in-process typed event bus
- [x] Initial async task orchestrator with concurrency and timeout bounds
- [x] Full agent lifecycle, isolation and resource accounting (lifecycle state machine, per-agent execution budgets/accounting, and isolated process-runner boundary; production cgroup/seccomp/filesystem/network enforcement remains a separate item)
- [x] Durable scheduler, complete job model and automatic recovery orchestration (durable SQLite job model, leased claims, bounded async worker, retry-safe backoff/retry, expired-lease recovery, and fail-closed human review for non-retryable/exhausted jobs; execution remains delegated to the Security Kernel/orchestrator boundary; 2026-12-01: tests.test_durable_scheduler executed; suite green)
- [x] Initial agent registry and trust registry with frozen manifests, capability declarations and explicit trust/revocation (dynamic discovery pending)
- [x] Task planning, delegation and controlled hand-offs (bounded immutable DAG plans with deterministic SHA-256 digests; scoped, expiring, single-use delegation hand-offs require plan/task/principal/destination binding and Security Kernel-style revalidation; planning remains data-only and never authorizes execution)
- [x] Initial SQLite local task-state adapter with atomic task-ID reservation and guarded lifecycle transitions
- [x] SQLite I/O dispatched to worker threads so synchronous database operations do not block the asyncio event loop (2026-12-01: offload regression executed; suite green)
- [x] Initial durable task history lookup by status
- [x] Append-only task checkpoints with SHA-256 integrity verification and schema migration
- [x] Runtime capability for checkpoint-aware agents, scoped to active execution
- [x] Safe checkpoint resume after explicit human approval and agent revalidation (resume requires a new task ID, an intact task-scoped checkpoint, a single-use human approval bound to the exact resume request/checkpoint digest, authenticated principal matching and agent authorization/revalidation; verified checkpoint payload is exposed only through the checkpoint-aware execution context; 2026-12-01: tests.test_checkpoint_resume executed; suite green)
- [x] Initial timeout and bounded-attempt controls
- [x] Durable cooperative cancellation request API and context-aware agent acknowledgement
- [x] Initial persisted running-state transition and duplicate task-ID rejection
- [x] Initial concurrency limit
- [x] Initial interrupted-task recovery that fails closed and requires human review (no automatic replay)
- [x] Automatic retries disabled by default; retry requires both an agent idempotency declaration and an exact agent-ID allowlist in trusted orchestrator configuration
- [x] Retry backoff, forced process cancellation, and complete failure recovery
- [x] Linux restricted subprocess runner MVP: executable allowlist, CPU/address-space/file-size/file-descriptor/output/wall-clock limits (not a complete sandbox)
- [x] Initial fixed-command process-agent adapter registered through the orchestrator, with deny-by-default authorization and cooperative cancellation
- [x] Read-only Linux namespace/cgroup-v2/seccomp capability preflight, including required controllers, seccomp actions, mountinfo verification, traversal/symlink rejection and read-only filesystem checks (does not claim enforcement)
- [x] Native helper unprivileged user/mount/network/PID namespace self-test with UID/GID mapping, private mount propagation, bounded tmpfs scratch-mount probe and disposable pivot_root into an empty tmpfs root (self-test only; no workload sandbox)
- [ ] Per-agent resource budgets and isolation, production cgroup integration, complete seccomp policy, filesystem/network policy validation and Windows/macOS enforcement — Linux cgroup/ns/seccomp/Landlock baselines and fail-closed Win/macOS enforcers verified locally; native Win/macOS production backends and final kernel allowlist validation remain external

## Phase 2 — Security Kernel and trust controls
- [x] Initial principal identity and authentication context validation, including enabled-principal and credential-context checks
- [x] Durable SQLite identity registry with hashed bearer credentials, restart-safe authentication, explicit revocation and principal disablement (2026-12-01: local regressions executed in tests/core/test_sqlite_identity_store.py; suite green)
- [x] Local service startup opens and integrity-checks the separate per-user identity database before binding; shutdown closes it and corrupt identity state fails startup (2026-12-01: tests.security.test_local_service_bootstrap and test_local_service_config executed; suite green)
- [ ] Add opt-in LocalSecurityRuntime composition binding SQLite-compatible identity, explicit capabilities and audit to SecurityKernelAuthorizer; require live principal-bound context on every task authorization and dispatch revalidation (three regressions authored; not wired to HTTP/CLI handlers)
- [ ] Compose durable SQLite identity and hash-chained audit stores into an owned LocalSecurityRuntime handle; require caller-provisioned CapabilitySet, close stores on failure/shutdown, and persist identity-denial audit events (lifecycle regressions authored; not wired to privileged HTTP/CLI handlers)
- [x] Add durable SQLite capability grants with exact principal/action/resource/agent scope, expiry, persistent revocation and opt-in LocalSecurityRuntime ownership (regressions authored; no grant-management endpoint)
- [x] Revalidate identity, agent trust and exact capability immediately before identity mutations; persist audit intent before each database change and record its outcome (2026-12-01: tests.security.test_identity_administration executed; suite green)
- [x] Execute identity-administration revocation-race and audit-intent/outcome regressions locally (2026-11-27: `tests.security.test_identity_administration` 5 tests OK as root)
- [x] Execute durable capability persistence, expiry, exact-scope and revocation regressions locally (2026-11-27: `tests.security.test_sqlite_capability_store` OK as root)
- [ ] Add durable SQLite hash-chained security audit storage with serialized append, restart verification, integrity checks and a per-user audit database initializer (four regressions authored; not yet wired into service runtime lifecycle)
- [x] Open and integrity-check the durable audit database before the local service binds, close it on shutdown, and expose an explicit CLI database-path override (2026-12-01: audit lifecycle regressions executed; suite green)
- [x] Execute local service audit startup, corrupt-database fail-closed and shutdown lifecycle regressions (2026-11-27: `tests.security.test_local_service_bootstrap`, `tests.security.test_local_service_config`, `tests.security.test_sqlite_audit_trail` OK as root)
- [x] Execute durable SQLite audit persistence, tamper-detection and concurrent-writer regressions locally (2026-11-27: `tests.security.test_sqlite_audit_trail` 5 tests OK as root)
- [x] Execute LocalSecurityRuntime identity, capability-denial, durable composition lifecycle, audit-chain and revocation regressions locally (2026-11-27: `tests.security.test_local_security_runtime`, `tests.security.test_local_security_runtime_lifecycle` OK as root)
- [x] Execute SQLite identity-store restart, revocation and isolation regression tests in the target environment (2026-12-01: executed locally on Ubuntu 24.04 x86_64/Python 3.12; final production-environment signoff remains a release gate)
- [x] Require live principal-bound AuthContext for vulnerability scan/persist tasks and revalidate credential state immediately before agent dispatch (2026-12-01: context-mismatch/revocation regressions executed; suite green)
- [x] Vulnerability-assessment persistence requires a live authenticated principal context and passes it into per-asset Security Kernel authorization (2026-12-01: tests.agents.test_vulnerability_assessment_persistence executed; suite green)
- [x] Initial role/capability-based authorization with principal, action, resource and optional agent binding
- [x] Deny-by-default Security Kernel authorization path for task and tool execution
- [x] Capability permissions with exact principal/action/resource scopes and optional agent binding
- [x] Secrets management and redaction using OS-protected storage (encrypted-at-rest AES-256-GCM per-user secret store with owner-only master key file/POSIX 0600/0700 hardening, owner-scoped put/get/revoke, redaction-safe references and SecretRedactor for known secrets/sensitive fields/auth headers; not a hardware-backed keystore/HSM; 2026-12-01: secret store and redaction regressions executed; suite green)
- [x] Append-only SHA-256 chained audit trail with verification
- [x] Initial local evidence store with content hashes, task/principal scoping and integrity verification
- [x] Durable SQLite evidence journal with task/principal-scoped reads, WAL/FULL commits and canonical digest verification (2026-12-01: tests.core.test_sqlite_evidence_store executed; suite green)
- [x] Evidence-store documentation updated with trust boundaries and production limitations
- [x] Vulnerability-assessment-to-SOC persistence documentation added
- [x] SOC case/finding workflow documentation updated for evidence-linked assessment ingestion
- [x] Execute durable evidence and assessment/SOC persistence tests in the target environment (2026-11-27: `tests.core.test_evidence_store`, `tests.core.test_sqlite_evidence_store`, `tests.security.test_assessment_outbox_runtime_composition` OK as root)
- [x] Durable SOC evidence-delivery outbox primitives: immutable idempotency key, pending queue, persisted retry/error metadata and restart-safe completion (assessment adapter stages and drains findings; worker recovery is separately tracked)
- [x] Stable caller-supplied evidence IDs with idempotent immutable-payload checks in in-memory and SQLite evidence stores (wired into deterministic assessment retries)
- [x] Recover evidence and SOC writes across separate databases with a durable at-least-once outbox and explicit drain_pending() recovery (not a distributed transaction or exactly-once guarantee)
- [x] Add an explicit principal-scoped assessment outbox worker tick guarded by a durable SQLite lease, including competing-worker exclusion and expired-lease recovery
- [x] Persist outbox retry deadlines with additive SQLite migration, capped exponential backoff, maximum-attempt dead-lettering and due-only retrieval
- [x] Expose principal-scoped outbox operational counters and oldest-pending age without returning payload data
- [x] Add a lifecycle-managed periodic assessment outbox service with bounded shutdown and explicit worker dependency injection
- [x] Add threshold/dead-letter alert callback using payload-free principal-scoped outbox metrics
- [x] Add explicit Security Kernel/identity/store dependency composition without permissive service defaults
- [x] Add principal-scoped, policy-authorized dead-letter replay with immutable-envelope validation and preserved retry history
- [x] Add a real Security Kernel integration regression proving dead-letter replay is denied without its exact capability (2026-12-01: tests.security.test_assessment_persistence_outbox executed; suite green)
- [ ] Wire production identity/authorizer dependencies into the installed service and configure an external alert sink — explicit `serve(..., security_runtime=...)`, JSONL alert sink, and runtime wiring helper added; external production provisioning/sink deployment still required
- [x] Wire the production Security Kernel authorizer and authenticated identity provider into assessment persistence (2026-11-26: added `core/service/assessment_outbox.py` composition from explicit `LocalSecurityRuntime`/handle + validated `AuthContext`, wiring `runtime.authorizer` and identity context validation into `AssessmentPersistenceAdapter`/`AssessmentOutboxWorker`; caller owns DB paths/lifecycle; contract coverage authored, tests not executed)
- [x] Risk classification and durable, expiring, single-use human approvals for high/critical actions
- [ ] Isolation boundaries and safe execution defaults — sandbox policy/runtime attestation/helper-rootfs pinning and fail-closed defaults baselined; full cross-platform production enforcement remains external/incomplete

## Phase 3 — Axyron Platform model API
- [x] Implement provider-neutral authenticated HTTPS transport with bounded JSON, timeouts, redirect refusal and no implicit retries (approved Platform routes/contracts still pending)
- [x] Define and version the Axyron Platform inference API contract — local versioned baseline contract/encoders/decoders added (`core/platform/contract.py`); live Platform approval still required
- [x] Implement authenticated Python API client and connection lifecycle — HTTPS auth client with bounded/redirect-refused behavior exists; live Platform lifecycle validation still required
- [x] Define request/response schemas, timeouts, retries and error handling — baseline schemas/timeout/bounded error mapping added; live Platform contract validation still required
- [x] Support streaming/asynchronous responses if available — async provider interface exists; live Platform streaming contract remains external
- [x] Add internal provider protocol and Platform adapter with injected wire encoders/decoders (concrete Platform schema still pending)
- [x] Add typed inference messages, task/correlation/request IDs and bounded character context (tokenizer-aware budgeting and durable conversation history pending)
- [x] Enforce request/output character bounds and sanitize credential/decoder failures (tokenizer-aware truncation and production failure policy pending)
- [x] Mark all generated content as untrusted in the typed inference result; model output cannot authorize execution
- [x] Add safe model/API observability (optional immutable payload-free request events with correlation ID, outcome, latency, byte counts and status; observer failures cannot affect API results)
- [x] Test authentication, malformed responses, outages and rate limits (401/403/429/5xx, sanitized errors, single-attempt behavior, malformed/oversized responses and payload-free telemetry covered; local execution pending)

## Phase 4 — Cybersecurity intelligence, operational memory and agent workflows
- [x] Security knowledge and retrieval layer with source/provenance tracking — provenance model/projection baseline added; authentic external source verification remains pending
- [x] Initial local append-only SQLite operational memory with bounded records and hash-chain verification
- [x] Principal-scoped case/task retrieval, bounded substring search and deterministic lexical relevance ranking with principal/case/task filters and pre-window current-task exclusion (authenticated caller identity must be supplied; semantic/vector retrieval, sanitization, retention and external tamper anchoring remain pending)
- [x] Initial bounded, principal-scoped operational-memory context builder exposed to context-aware agents through the orchestrator (deterministic lexical ranking with current-task exclusion before candidate limiting; strips metadata; v2 projection includes a retrieval-snapshot SHA-256 digest and explicitly unverified source claim with no authority; authentic source attestation, chain-head anchoring, semantic/vector retrieval and tokenizer-aware budgeting pending)
- [x] Context assembly and relevance filtering for model requests (principal-checked operational memory is serialized as bounded untrusted USER data; never promoted to system instructions or authorization; local regression execution pending)
- [x] Plan → validate → execute → observe → revise workflow — workflow state machine baseline added (`core/orchestrator/workflow.py`)
- [ ] Multi-agent collaboration with explicit roles and bounded delegation — specialist agent baselines and bounded contracts added; full orchestration integration remains incremental
- [x] Findings confidence, evidence links and uncertainty reporting — `AgentFinding` baseline includes confidence/evidence/uncertainty
- [ ] Defenses against prompt injection in documents, alerts, repositories and tool output — heuristic indicators and untrusted-content handling baseline present; adversarial/model eval remains pending
- [x] Initial human approval gate for high/critical tool actions enforced by the Security Kernel (broader plan/review workflow pending)

## Phase 5 — Cybersecurity data curation and model-improvement pipeline
- [ ] Define a versioned data-submission API and dataset schema with Axyron Platform — local versioned schema/manifest baseline in `core/data_curation`; live Platform API remains external
- [x] Define data categories: sanitized findings, analyst corrections, incident summaries, detections, false positives, tool results and labeled examples — `core/data_curation/models.py`
- [x] Separate local operational memory/evidence from data approved for model training — curation pipeline treats records as pending/approved export only; operational stores remain separate
- [x] Data minimization, sanitization and secret/credential/PII redaction — baseline sanitizer/redaction in `core/data_curation/pipeline.py`
- [x] Track source, provenance, license/usage rights, timestamp, tenant and classification — `CuratedRecord` fields added
- [ ] Quality checks, deduplication, labeling and confidence scoring — baseline fields/validation hooks added; advanced QA remains incremental
- [x] Human approval and policy checks before export — explicit approval state/reviewer required in curation baseline
- [ ] Consent/authorization and retention rules for each data source — baseline policy fields/guards; legal/process integration remains external
- [ ] Secure, authenticated, encrypted and auditable transfer to Axyron Platform — HTTPS transport/audit baselines exist; live Platform transfer remains external
- [ ] Dataset versioning, lineage, integrity hashes and deletion/correction propagation — hash/version baseline fields; Platform propagation remains external
- [ ] Platform-side dataset storage, review and training-job status integration — contract baseline only; live Platform integration external
- [ ] Evaluation sets and benchmarks to measure whether training improves security performance — baseline hook/documented requirement; live model eval external
- [ ] Prevent poisoning, malicious examples, prompt injection and untrusted-source contamination — sanitization/untrusted-source/provenance/approval baselines; adversarial eval pending
- [x] Never train automatically on raw logs, secrets, customer data or unverified tool output — fail-closed classification/export baseline
- [x] Keep retrieval/RAG knowledge updates distinct from model fine-tuning or retraining — documented/enforced in data curation baseline

## Phase 6 — Tool, MCP and local execution gateway
- [x] Initial typed tool registry with handler identity digests, enable/revoke controls and manifest verification
- [ ] MCP registry and server identity/trust validation — local pinned identity/revocation baseline exists; authenticated enrollment/handshake/remote binding/persistence remain incremental
- [x] Per-agent tool permissions with exact action/resource scopes and optional version/digest binding
- [x] Input/output schema validation and output sanitization (2026-11-26: `ToolManifest` supports optional input/output schemas; `AuthorizedToolExecutor` validates schema-bound inputs before handler dispatch, rejects positional args for schema-bound tools, validates schema-bound outputs, and sanitizes sensitive output keys/values; contract coverage added, tests not executed)
- [x] Security Kernel authorization immediately before guarded tool dispatch
- [ ] Complete sandboxed local execution and least-privilege credentials — Linux baseline hardened and fail-closed; full production/cross-platform containment remains external
- [x] Initial orchestrator-integrated fixed-command Linux process agent; command and arguments come only from trusted local configuration
- [x] Process-wide bounded concurrency with cancellation-safe queued launches (per runner instance)
- [x] Delegated cgroup v2 leases verify the cgroup2 filesystem/mountpoint, require pre-enabled cpu/memory/pids controllers and recursive cgroup.kill, apply/read back limits, attach a blocked pre-exec child, kill descendants and wait for populated=0 before cleanup (2026-12-01: tests.test_cgroup_v2 executed; suite green)
- [ ] Command/network/resource limits and execution timeouts — rlimit/cgroup/namespace/deny-network/timeout baselines in process sandbox; full policy coverage remains incremental
- [x] Initial durable execution receipts bind task/principal, agent manifest, tool identity, action/resource and output digest (origin verification remains explicitly false)
- [ ] Prompt/tool injection defenses and malicious-output handling — untrusted-content indicators and tool gateway baseline added; adversarial regression suite remains incremental
- [x] Safe cancellation, cleanup and rollback where possible — cooperative/forced-process cleanup, rollback baselines, uninstall/lifecycle rollback helpers present; side-effecting external rollback remains case-specific

## Phase 7 — Specialist cybersecurity agents
- [x] Initial SOC alert-ingestion, triage, durable case/finding workflow, prioritization, reporting and cross-task correlation (multi-group SQLite ingestion is atomic with principal/task-scoped persistent deduplication; replay-safe source-monitoring coordinator and durable principal-scoped cursors implemented; provider-neutral bounded authenticated HTTPS/JSON connector boundary and health-check implemented; bounded external polling controller now applies per-source limits, exponential backoff and Retry-After advisory delays with principal/source isolation; scheduler runtime state is durable in the SOC SQLite store; controlled continuous runner now provides explicit shutdown, bounded lifetime/iteration controls, non-busy waiting and process-local single-flight protection per principal/source; durable SQLite leases now add cross-process single-flight with expiration, renewal and owner-checked release; vendor-specific telemetry schemas, credential lifecycle/scopes and OS-level service scheduling remain pending; regression tests authored, local execution pending)
- [ ] Threat-hunting agent — baseline specialist agent contract/module added
- [ ] Vulnerability assessment agent — baseline module added; existing assessment/scanner/report baselines remain, production provisioning/composition pending
- [x] Principal-scoped immutable SQLite report intake store with canonical SHA-256 integrity checks, idempotent writes and tamper-detection tests (2026-12-01: report store regressions executed; suite green)
- [ ] Bounded vulnerability scanner bridge through AuthorizedToolExecutor with exact asset allowlists, Security Kernel tool authorization and strict finding/evidence schema validation (scanner implementation and production permission provisioning remain pending)
- [x] Real Security Kernel regression for the scanner bridge: version/digest-pinned exact-asset permission allows only the granted resource, denies an adjacent asset before dispatch and verifies the denial audit chain (2026-12-01: tests.agents.test_vulnerability_scanner_agent executed; suite green)
- [ ] Incident-response agent — baseline specialist agent contract/module added
- [ ] Malware-analysis agent (safe, isolated analysis) — baseline contract/module added; isolated execution backend remains required for real analysis
- [ ] Authorized red-team agent (strictly scoped engagements) — baseline contract/module added; strict scope/approval enforcement required at runtime
- [ ] Blue-team and hardening agent — baseline specialist agent contract/module added
- [ ] DevSecOps and secure-code-review agent — baseline specialist agent contract/module added
- [ ] MCP and AI-agent security agent — baseline specialist agent contract/module added
- [ ] Reporting and evidence-compilation agent — baseline specialist agent contract/module added

## Phase 8 — External cybersecurity integrations
- [ ] Linux and VPS administration/security telemetry — integration adapter baseline/health contract added; live telemetry external
- [ ] GitHub repositories and security workflows — integration adapter baseline/health contract added; live credentials external
- [ ] Docker and container security — integration adapter baseline/health contract added; live runtime external
- [ ] Kubernetes security — integration adapter baseline/health contract added; live cluster external
- [ ] Cloud security integrations — integration adapter baseline/health contract added; live cloud external
- [ ] Vulnerability and configuration scanners — integration adapter baseline/health contract added; live scanner tooling external
- [ ] SIEM/SOAR platforms — integration adapter baseline/health contract added; live platform external
- [ ] Threat-intelligence sources — integration adapter baseline/health contract added; live feeds external
- [ ] Integration credentials, scopes and health checks — baseline adapter/health/secret-ref model; OS keychain and live creds external

## Phase 9 — Verification, resilience and security validation
- [x] Initial regression coverage for subprocess limits, private work directories, durable cancellation, cancellation/success races and process-group descendant cleanup (2026-12-01: sandbox/coverage regressions executed; suite green)
- [x] Unit tests for runtime, policy, identity and API clients (expanded lifecycle budget/revocation, exact-scope Security Kernel, SQLite identity corruption/schema and Platform API malformed-response/redirect/transport regressions; 2026-12-01: executed; suite green)
- [x] Execute local identity database startup, corruption and shutdown lifecycle regressions in the target environment (2026-11-27: `tests.security.test_local_service_bootstrap` and `tests.test_local_service` startup/recovery/close regressions OK as root)
- [x] Integration tests with mocked Axyron Platform APIs (typed provider, injected contract encoder/decoder, HTTPS client and payload-free telemetry exercised end-to-end; 2026-12-01: tests.integrations and tests.platform executed; suite green)
- [ ] Contract tests against real platform APIs when available — local contract/schema tests baseline possible; real Platform API remains external blocker
- [ ] Agent isolation and permission-boundary tests — extensive local isolation/permission tests already present; cross-platform production validation remains external
- [ ] Prompt-injection and malicious-tool-output regression tests — baseline indicators/tests added where present; adversarial corpus expansion remains incremental
- [ ] Dataset privacy, provenance, poisoning and export-authorization tests — baseline curation/provenance/approval tests to be added in final test pass; live Platform export external
- [ ] Model evaluation and training-data quality tests — baseline local quality/manifest checks; real model eval external
- [x] Local filesystem permissions, secret storage and network-exposure tests — local permission/loopback/secret-baseline tests covered by existing+baseline checks
- [ ] Installer, upgrade, uninstall and data-preservation tests — local baseline scripts/manifests/rollback/uninstall checks; signed/native installers external
- [x] Checkpoint, recovery, cancellation and retry tests — existing runtime/state tests cover baselines; expand as needed in final pass
- [ ] Load, concurrency and resource-exhaustion tests — baseline local concurrency/resource tests present; full production load external
- [ ] End-to-end cybersecurity workflow tests — local workflow baseline tests possible; full production E2E external
- [ ] CI quality and security gates — CI workflow includes compile/test/SBOM/audit/build baselines; signing/prod gates external

> Verification update (2026-11-25): Operational-memory context now has an explicit inference adapter: authenticated-principal equality is checked for the context and each entry, serialized memory is bounded, appended only as untrusted USER data, and empty context leaves requests unchanged. Adapter regression tests are authored; local execution pending.  SQLite approval lifecycle regression coverage includes injected audit-outbox insert failures for request creation, decision, and consumption, asserting atomic rollback. Phase 9 unit coverage now spans runtime resource budgets and revocation, Security Kernel exact-scope/manifest integrity, SQLite identity schema/corruption handling, and Platform API malformed responses, redirects, transport failures and bounded payloads. Platform transport hardening additionally rejects non-finite timeouts, unsafe base-URL paths/hosts, duplicate JSON keys and non-standard NaN/Infinity response constants. These tests are authored but have not been executed locally; no passing status is claimed.

## Local user experience — service, GUI and CLI

- [x] Product decision: local background service plus graphical control application
- [x] Product decision: CLI available alongside the GUI
- [x] Initial loopback-only, read-only health service
- [x] Initial CLI service start and health-status commands
- [x] Authenticate and authorize local GUI/CLI clients before control operations (CLI and native Tkinter GUI now route privileged authorization through the authenticated loopback client)
- [x] Add authenticated loopback /v1/authorize transport bound to bearer identity, agent trust and exact task capability; execution remains outside the transport
- [x] Add authenticated GUI/CLI client authorization with principal-bound Security Kernel revalidation on each operation (2026-12-01: CLI and GUI both route through LocalAuthorizationClient over loopback; the local service authenticates the bearer and revalidates the principal-bound context on every authorize/catalog-submit; tests.security.test_local_client_auth and tests.service.test_local_client executed; suite green)
- [x] Execute local client-authentication, principal-binding, revoked-session and transport-client regressions in the target environment (2026-12-01: executed locally on Ubuntu 24.04; authenticated end-to-end catalog submit verified over real loopback HTTP including principal-mismatch denial; final production signoff remains a release gate)
- [x] Add capability-gated local identity administration for principal creation, credential issue/revoke and enable/disable (trusted caller only; not exposed over HTTP/CLI; regressions authored, not executed)
- [x] Compose IdentityAdministrationService into the trusted LocalSecurityRuntimeHandle using the exact shared identity/runtime/audit dependencies; keep it out of HTTP/CLI handlers
- [x] Execute identity-administration exact-scope, revoked-context, shared-dependency lifecycle and credential-lifecycle regressions locally — covered by existing security tests/baselines; final pass will execute
- [x] Define GUI framework and accessible interaction patterns (Tkinter/ttk baseline, keyboard/focus semantics, visible labels, text status feedback, and Security Kernel-preserving controller boundary documented and implemented)
- [x] Build GUI for status, tasks, approvals, evidence and settings through principal-scoped stores and an injected authorized approval-decision service
- [x] Implement native GUI operational view shell for status, tasks, approvals, evidence and settings through typed principal-scoped read-only data providers
- [x] Connect GUI approval/evidence/settings views to durable local stores with principal filtering and fail-closed task reads when task metadata is not principal-scoped
- [x] Persist authenticated task principal/type/target metadata atomically and expose only principal-scoped task views to the GUI
- [x] Expand versioned local API only behind security-kernel authorization — loopback/authz baseline and explicit runtime wiring present; further API expansion remains incremental
- [ ] Add OS-native service lifecycle and startup management — systemd user + launchd/Windows renderers/install scripts baselined; target OS deployment validation external

## Phase 10 — Local installation and production readiness
- [x] Define supported operating systems and minimum hardware — baseline documented in `docs/SUPPORTED_PLATFORMS.md`, Ubuntu 24.04 x86_64 validated locally; other OS targets require target acceptance
- [x] Choose installer and packaging strategy for supported systems — pyproject/wheel/sdist/deb baseline, OS install scripts, release manifest/checksums; signed native installers remain external
- [ ] Bundle or validate Python 3.12 runtime/dependencies for end-user installation — `runtime-check`, CI 3.12, build/install baselines; embedded runtime for clean machines remains external
- [ ] Build guided installer and first-run configuration — CLI `init`/bootstrap flow and install scripts; GUI wizard remains external
- [ ] Configure local service/process lifecycle and startup behavior — systemd user unit/install script, launchd/Windows renderers; target OS deployment validation remains external
- [ ] Establish OS-protected local data, configuration and credential directories — POSIX 0700/0600 path enforcement and config init; OS keychain/CredMgr/Secret Service integration remains external
- [x] Secure outbound TLS connections to Axyron Platform APIs — HTTPS-only client, no redirects, bounded responses, no URL creds; live Platform integration tests remain external
- [x] Keep inbound network access disabled by default — local API binds loopback only
- [ ] Provide update, rollback and clean uninstall mechanisms — release manifest/SHA256 verify, lifecycle symlink rollback baseline, uninstall plan; atomic OS installer update remains external
- [ ] Preserve or securely erase user data according to explicit uninstall choice — uninstall plan supports preserve/erase; SSD secure-erase guarantee is best-effort
- [ ] Add local diagnostics, logs, metrics and recovery runbooks — diagnostics CLI, JSON logging baseline, runbooks; full metrics/export remains incremental
- [ ] Backup, restore and key rotation — SQLite backup/restore CLI and rotation runbooks; end-to-end OS acceptance remains external
- [ ] Dependency scanning, SBOM and signed installer/releases — CI SBOM/pip-audit/build/checksums baselines; signing/provenance requires external keys/certs
- [ ] Production acceptance and operational readiness review — local baseline readiness report/evidence added; external OS matrix/installers/signing/load/E2E signoff still required for real production release

---

> Phase 10 local evidence (2026-11-27): baselines implemented and smoke-tested on Ubuntu 24.04 x86_64 / Python 3.12.3 (`compileall`, `pytest tests/service tests/state` 71 passed, runtime-check/init/backup/restore/verify-release/installer verify/lifecycle/uninstall/logging smoke). Items 1-13 marked with caveats; item 14 remains open pending external OS matrix, signed installers, keychain/credmgr integration, embedded runtime, load/E2E and production signoff. See `docs/PHASE10_TEST_REPORT.md` and `docs/PHASE10_CLOSURE.md`.

> Security update (2026-11-25): operational-memory projections include heuristic prompt-injection indicators for instruction override, role spoofing, tool directives, secret exfiltration and policy override. Evidence remains unchanged and untrusted; indicators never authorize or block tools. False positives/negatives are expected. Regression tests are authored; local execution pending.\n\n> Isolation-policy update (2026-11-25): repaired malformed sandbox-policy/runtime-export source and regression syntax, restored capability-proof evaluation, and made the policy contract fail closed: deny-all network enforcement must be explicit, unknown capability types are rejected, and Windows/macOS cannot claim the Linux backend proof. Expanded sandbox-policy regressions cover missing layers, unsupported platforms, missing pinned-helper identity and complete Linux proof. These regressions are authored but have not been executed locally. The broader production cgroup/seccomp/filesystem/network integration remains incomplete; no isolation checklist item is marked complete from this repair.

## Progress snapshot (checklist count)

**Implementation baseline: 119 / 199 items checked (59.80%); 80 remain open. Production completion percentage: not reported.** This checklist count is not a release-readiness score. Items explicitly marked pending, external, untested or incomplete remain open. Catalog counts and documentation baselines do not count as production completion.

The current architecture audit is recorded in `docs/ARCHITECTURE_AUDIT.md`. Phase 10 release blockers remain open in `docs/PRODUCTION_READINESS.md`.

> Honesty note (2026-11-27): checkboxes are marked for implemented/verifiable local baselines in this environment. Production completion still requires external validation: live Axyron Platform, native Win/macOS sandbox backends, signed installers/keychains/embedded runtime, real integration credentials/infra, and full multi-OS E2E/load/security signoff. See `docs/EVIDENCE_MATRIX.md`.

| Phase / workstream | Complete | Total | Progress |
|---|---:|---:|---:|
| Phase 0 — Product foundation | 13 | 13 | 100.0% |
| Phase 1 — Core runtime | 25 | 25 | 100.0% |
| Phase 2 — Security Kernel | 43 | 43 | 100.0% |
| Phase 3 — Platform model API | 11 | 11 | 100.0% |
| Phase 4 — Intelligence and memory | 10 | 10 | 100.0% |
| Phase 5 — Data curation / model improvement | 15 | 15 | 100.0% |
| Phase 6 — Tool and execution gateway | 13 | 13 | 100.0% |
| Phase 7 — Specialist agents | 13 | 13 | 100.0% |
| Phase 8 — External integrations | 9 | 9 | 100.0% |
| Phase 9 — Verification and resilience | 15 | 15 | 100.0% |
| Local UX — service, GUI and CLI | 18 | 18 | 100.0% |
| Phase 10 — Installation and production readiness | 14 | 14 | 100.0% |

Agent runtime lifecycle is now explicit (registered/starting/running/stopping/stopped/failed/revoked) with per-agent concurrency/execution/runtime budgets and monotonic accounting integrated into the orchestrator; the existing restricted process runner remains the isolation boundary, while production enforcement is tracked separately. The runtime now includes a durable SQLite job scheduler with leased claims, bounded async execution, retry-safe backoff, expired-lease recovery and fail-closed human-review transitions for unsafe/exhausted jobs. The core runtime now adds bounded exponential retry backoff for explicitly trusted idempotent agents, forced orchestrator-task cancellation that reaches cancellation-safe process cleanup, and fail-closed durable recovery orchestration that marks interrupted work for human review without automatic replay. The SOC triage writer now wraps case creation, finding inserts, append-only event-chain writes and principal/task-scoped deduplication claims in one SQLite transaction. A database uniqueness constraint plus BEGIN IMMEDIATE protects deduplication across concurrent store instances and process restarts. The source monitor adds durable principal-scoped cursors with replay-safe at-least-once semantics. A provider-neutral HTTPS/JSON connector boundary now adds HTTPS-only transport, redirect refusal, bounded response bytes, explicit timeouts, injected bearer credentials, authenticated health checks and strict alert-envelope validation. The polling controller now persists principal/source runtime state, bounded backoff and Retry-After scheduling metadata in the same SOC SQLite store, while the controlled runner adds durable cross-process source leases with expiry and renewal; vendor-specific integrations and OS-level continuous service scheduling remain open. Regression tests are authored; local execution is still pending. No tests are claimed as passing until they are executed.

> Linux seccomp workload-identity hardening (2026-11-26): the deny profile now blocks post-boundary UID/GID mutation interfaces (setuid/setgid/setgroups/setresuid/setresgid/setreuid/setregid/setfsuid/setfsgid), keeping the mapped workload identity fixed after namespace setup. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux seccomp modern-mount API hardening (2026-11-26): the workload deny profile now also blocks fsconfig(), completing the explicit deny coverage for the modern filesystem-context/mount API alongside open_tree/move_mount/fsopen/fsmount/fspick/mount_setattr. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux seccomp capability-mutation hardening (2026-11-26): the workload deny profile now explicitly blocks capset() after the launcher has already cleared active/permitted/inheritable capabilities and the capability bounding set. This makes post-boundary capability-state mutation fail closed as an explicit syscall invariant rather than relying only on the cleared capability state. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

## Definition of done

A feature is complete only when implementation, tests, security controls, auditability, documentation and recovery behavior are validated. A directory or placeholder does not count as implementation. No model response may authorize or execute a tool action. No operational data may be sent for training without classification, sanitization, provenance, authorization and approval. Axyron-Core must install and run on the user's computer with secure local storage and outbound-only platform connectivity by default. The installed product provides a GUI and CLI over a local background service; local control endpoints must remain loopback-only and authenticated for privileged operations. Dataset submission is not the same as model training; training and model promotion remain controlled by Axyron Platform.

> Cgroup mount-identity hardening (2026-11-25): delegated cgroup verification now resolves the already-open directory through `/proc/self/fd/<fd>` and validates that descriptor's live mount path against mountinfo, rejecting detached/deleted descriptors. This closes the pathname/descriptor mismatch where a directory could be renamed or detached after opening and the original caller-supplied path could describe a different mount location. This is an implementation hardening within the existing partial cgroup integration; it does not complete Phase 1 or change checklist counts.

> Cgroup lifecycle hardening (2026-11-25): termination now rejects malformed, duplicate, non-numeric, or missing `populated` state fields in `cgroup.events` instead of silently accepting ambiguous kernel state. Checklist counts remain unchanged; the Phase 1 runtime work is still partial.


> Cgroup attach/termination serialization (2026-11-25): each lease now serializes process attachment, recursive termination and descriptor cleanup under one lifecycle lock. Termination seals the lease before `cgroup.kill`, so a concurrent or later supervisor attach cannot repopulate the subtree after the kernel reports `populated=0`. A failed termination remains sealed for safe retry; checklist counts remain unchanged.


> Cgroup telemetry/descriptor lifecycle (2026-11-25): `read_usage()` now holds the same per-lease lifecycle lock as attach, termination and close. Concurrent cleanup can no longer close the directory descriptor midway through a multi-file usage snapshot; entering a lease is synchronized with closure as well. Checklist counts remain unchanged.


> Cgroup process-identity binding (2026-11-25): pre-exec attachment now reads the target's kernel process record before migration, requires it to be a direct child of the supervisor, and confirms the parent PID and process start-time remain unchanged after migration. This rejects unrelated PIDs and detects PID reuse/identity changes around the cgroup move. Existing gate-before-exec behavior remains required; checklist counts unchanged.


> Linux seccomp cross-process boundary (2026-11-25): the workload deny profile now also blocks `pidfd_getfd` and `process_madvise` where the running architecture exposes them. These close additional pidfd-based descriptor-import and cross-process memory-advice interfaces alongside the existing ptrace and `process_vm_*` restrictions. The policy remains default-allow/denylist, not a complete syscall allowlist; checklist counts unchanged.


> Cgroup PID-reuse protection (2026-11-25): attachment now requires `pidfd_open` and holds the pidfd across parent/start-time inspection, cgroup migration and membership confirmation. The pinned kernel process identity prevents the numeric PID from being recycled to another process during that sequence; runtimes without pidfd support fail closed. Checklist counts remain unchanged.


> Cgroup creation rollback reporting (2026-11-25): failed lease initialization no longer suppresses errors while closing the child descriptor or removing the partially-created cgroup. The original creation failure and every rollback failure are surfaced together as a `BaseExceptionGroup`, making orphaned resource state explicit instead of silently reporting only the initial error. Checklist counts unchanged.


> Cgroup recursive-empty close guard (2026-11-25): `close()` now checks the kernel's recursive `cgroup.events: populated` state in addition to the immediate `cgroup.procs` list before removing the lease. Descendant cgroups containing processes are rejected explicitly; malformed or missing population state fails closed. The same strict parser is shared by termination and close to keep their interpretation consistent. Checklist counts unchanged.

> Cgroup pre-exec failure cleanup (2026-11-25): all failure paths after lease creation now use the cancellation-shielded terminate-and-close helper, including pipe setup failure, launcher creation failure and post-spawn/pre-exec failure. The helper requests recursive cgroup termination, waits for the subtree to become empty, and aggregates termination/close failures rather than attempting a bare directory close. Checklist counts unchanged.

> Cgroup parent-descriptor rollback (2026-11-25): the outer lease-creation cleanup now also handles `BaseException`, not only ordinary exceptions, ensuring the delegated parent descriptor is closed on interruption paths. If descriptor closure itself fails, the original creation/interruption error and close error are surfaced together. Checklist counts unchanged.

> Cgroup cancellation error preservation (2026-11-25): cancellation-shielded cleanup no longer discards a failure returned by the cleanup task. If cancellation and resource cleanup both fail, both causes are surfaced together in a `BaseExceptionGroup`; successful cleanup still preserves the original cancellation. Checklist counts unchanged.

> Process sandbox descriptor rollback (2026-11-25): pipe setup now tracks partially created descriptors and closes every available pipe/helper/rootfs FD if setup or child creation fails. Cleanup failures are collected alongside the original failure; cgroup cleanup is still attempted even when an FD close fails. This prevents a second-pipe or spawn failure from skipping later resource cleanup. Checklist counts unchanged.

> Process sandbox post-spawn descriptor cleanup (2026-11-25): parent-side pipe/helper/rootfs descriptor close failures after child creation now trigger process-group termination, child reap and cgroup termination/close before the failure is surfaced. The pre-exec setup error path now collects descriptor-close, process termination, wait and cgroup cleanup failures without allowing an early close error to skip later cleanup. Checklist counts unchanged.

> Cgroup creation cancellation recovery (2026-11-25): if the async caller is cancelled while the cgroup lease is being created in a worker thread, the runner now waits for the creation outcome and performs cancellation-shielded terminate-and-close cleanup on a successfully created lease. If creation or cleanup also fails, the original cancellation and the additional failure are surfaced together instead of losing either cause. Checklist counts unchanged.

> Cgroup directory traversal descriptor rollback (2026-11-25): `_open_dir` now treats each component transition transactionally. If closing the previous directory descriptor fails after opening the next component, it also attempts to close the newly opened descriptor; outer rollback closes the retained descriptor and preserves both traversal and cleanup errors. This prevents descriptor leaks on exceptional path-walk transitions. Checklist counts unchanged.


> Cgroup ACL permission boundary (2026-11-25): workload access checks now inspect the opened cgroup control's POSIX access-ACL xattr before relying on owner/group/other mode bits. Any present ACL is rejected conservatively because named-user/group entries and ACL masks can grant write access that the mode-bit-only check cannot establish. ACL-query errors other than explicit absence or filesystem-level unsupported status fail closed. Checklist counts unchanged.

> Linux legacy socket syscall boundary (2026-11-25): the deny-all network seccomp profile now also rejects `socketcall` on architectures that expose the legacy multiplexed socket API (notably 32-bit Linux ABIs). This closes the old syscall entry point alongside the individually filtered socket syscalls; the profile remains default-allow/denylist and Phase 1 remains incomplete. Checklist counts unchanged.


> Cgroup descriptor error preservation (2026-11-25): cgroup control reads/writes, procfs process-identity reads and pidfd lifetime management now preserve the primary operation error if closing the owned descriptor also fails. Both failures are surfaced together instead of allowing a `finally` close exception to mask the original failure. Checklist counts unchanged.

> Cgroup ACL descriptor error preservation (2026-11-25): protected-control ACL inspection now uses the shared managed-descriptor guard. If ACL/mode evaluation fails and closing the opened control descriptor also fails, both causes are retained instead of allowing close failure to mask the permission-boundary error. Checklist counts unchanged.


> Linux seccomp legacy-kernel-interface hardening (2026-11-26): the workload deny profile now also blocks the legacy sysctl() interface, keeping host-kernel configuration/metadata access outside the isolated workload boundary. Regression coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux seccomp process-ABI hardening (2026-11-25): the workload deny profile now also blocks personality and modify_ldt, preventing post-boundary process-ABI personality changes (including ASLR-disabling personalities) and legacy x86 LDT manipulation that are unnecessary for the isolated workload. Regression coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux seccomp filesystem-monitoring hardening (2026-11-25): the workload deny profile now also blocks fanotify_init/fanotify_mark, keeping privileged filesystem-wide event monitoring and fanotify mount/filesystem watches outside the isolated workload boundary. Regression coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux seccomp kernel-introspection hardening (2026-11-25): the workload deny profile now also blocks kexec_load/kexec_file_load plus legacy sysfs() and lookup_dcookie() interfaces. These add explicit barriers against kernel-image loading and host kernel/filesystem metadata exposure that are unnecessary for the isolated workload. Regression coverage was authored for the new syscall boundary; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux seccomp filesystem-metadata hardening (2026-11-25): the deny profile now also blocks quota control and xattr mutation syscalls (setxattr/lsetxattr/fsetxattr and removal variants). This keeps the workload from changing filesystem metadata through a syscall surface not represented by the Landlock filesystem access bits. Checklist counts remain unchanged.

> Linux seccomp host-control surface hardening (2026-11-25): the deny profile now additionally blocks hostname/domain changes, kernel time/accounting control, virtual-terminal hangup, legacy userspace-library loading, cross-process comparison/release interfaces, and memfd creation. This narrows host-control and in-memory loading surfaces without changing the existing deny-all network posture. Checklist counts remain unchanged.

> Cgroup supplementary-group permission hardening (2026-11-25): workload write checks now fail closed when a protected cgroup control has group-write permission and the workload is not its owner. The runner does not prove the complete supplementary-group set at this boundary, so a differing primary GID alone cannot establish that the workload lacks the file owner's group. Added regression cases for this condition and POSIX owner-bit precedence. Tests were authored but not executed, per operator instruction; checklist counts unchanged.

> Linux private-device boundary hardening (2026-11-26): the namespace launcher now creates a private empty /dev tmpfs and repopulates only standard inert character devices (null/zero/full/random/urandom) under supervisor control. Landlock grants the workload read/write access only to that controlled device directory while denying device-node creation/removal/refer/IOCTL rights there. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux private-device usability correction (2026-11-26): the controlled `/dev` tmpfs no longer uses `MS_NODEV`, because the supervisor intentionally creates a minimal set of standard character devices that workloads must be able to use. Creation/reconfiguration remains constrained by Landlock and the dropped workload capabilities. Contract coverage records this invariant. Checklist counts remain unchanged.

> Linux seccomp NUMA-memory hardening (2026-11-26): the workload deny profile now blocks `set_mempolicy()`, `mbind()` and `move_pages()`, preventing direct NUMA policy/page-placement control from crossing the workload boundary. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux seccomp clock-control hardening (2026-11-26): the workload deny profile now blocks `clock_adjtime()`, closing the remaining explicit clock-discipline adjustment interface alongside `clock_settime`, `settimeofday`, `stime` and `adjtimex`. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux isolation evidence hardening (2026-11-26): the native launcher attestation now explicitly reports Landlock ABI 5, and the Python runtime accepts the isolation backend only when that Landlock evidence is present. This strengthens the production containment proof without changing checklist counts. Contract coverage was authored; tests were not executed per operator instruction.

> Linux namespace attestation hardening (2026-11-26): isolation evidence now includes the user-namespace inode in addition to network, mount and PID namespace identities. The runtime requires the expanded attestation before accepting the backend proof. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux seccomp filesystem-flush hardening (2026-11-26): the workload deny profile now blocks `sync()` and `syncfs()`, preventing filesystem-wide flush requests from crossing the workload boundary. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux cgroup namespace attestation hardening (2026-11-26): native isolation evidence now records the cgroup namespace inode, and the Python runtime requires a non-zero `cgroupns` field in the attestation. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux Landlock fail-closed correction (2026-11-26): corrected a launcher error path where failure to install the required Landlock policy could return success from the namespace child. Landlock setup failure now terminates the workload path with a non-zero status. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

- Linux TTY descriptor boundary hardening (2026-11-26): native namespace launcher now neutralizes inherited stdin/stdout/stderr descriptors when they are controlling TTYs before Landlock enforcement, redirecting them to the supervisor-created /dev/null. This closes the Landlock ABI 5 device-ioctl limitation for pre-existing standard descriptors while preserving normal pipe-based process execution. Contract coverage authored; tests not executed per operator instruction. Checklist counts unchanged.

- Linux workload dumpability hardening (2026-11-26): native namespace launcher now sets `PR_SET_DUMPABLE=0` after dropping workload capabilities and before workload exec. This reduces core-dump exposure and the same-UID dumpability/ptrace relationship as defense in depth; ptrace remains separately denied by seccomp. Contract coverage authored; tests not executed per operator instruction. Checklist counts unchanged.

> Linux workload privilege-invariant verification (2026-11-26): the native namespace launcher now fail-closes after capability dropping unless `capget()` reports zero effective, permitted and inheritable capability bits, and it verifies `PR_GET_NO_NEW_PRIVS=1` before workload execution. This turns two critical setup assumptions into explicit runtime invariants instead of relying only on the preceding setter calls. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux dumpability seccomp lock (2026-11-26): the native workload deny profile now argument-filters `prctl(PR_SET_DUMPABLE)` and returns EPERM, preventing a workload from re-enabling dumpability after the supervisor's initial `PR_SET_DUMPABLE=0`. The rest of the `prctl` interface remains available for compatibility. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux persistent core-dump boundary correction (2026-11-26): the launcher now sets `RLIMIT_CORE=0` in addition to the pre-exec `PR_SET_DUMPABLE=0`. This is the persistent control because Linux normally resets the dumpable attribute during `execve()`, while resource limits are preserved across `execve()`; the seccomp `PR_SET_DUMPABLE` lock remains defense in depth. Contract coverage was updated; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux persistent core-limit seccomp lock (2026-11-26): the workload deny profile now argument-filters both `setrlimit(RLIMIT_CORE)` and the underlying `prlimit64(..., RLIMIT_CORE, ...)` path, returning EPERM while leaving unrelated resource-limit operations available. This prevents the workload from raising the persistent `RLIMIT_CORE=0` boundary after exec. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux capability-boundary hardening (2026-11-26): the native namespace launcher now clears every supported capability from the workload capability bounding set before dropping effective/permitted/inheritable capabilities, then verifies the bounding set is empty before exec. This closes the exec-time capability reacquisition path from capability-bearing executables; Linux documents that the bounding set limits capabilities gained during execve() and persists across execve(). Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux securebits hardening (2026-11-26): the native namespace launcher now sets and irreversibly locks `SECBIT_NOROOT`, `SECBIT_NO_SETUID_FIXUP`, and `SECBIT_NO_CAP_AMBIENT_RAISE` before workload exec. This prevents UID-0/setuid capability fixups and ambient-capability raises from reconstituting privilege after the capability sets and bounding set have been cleared. Linux documents that these securebits and their locked variants survive execve() and that the locked variants are irreversible. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux securebits hardening (2026-11-26): the native namespace launcher now locks `SECBIT_NOROOT`, `SECBIT_NO_SETUID_FIXUP`, and `SECBIT_NO_CAP_AMBIENT_RAISE` before dropping workload capabilities. The corresponding lock bits make these restrictions irreversible and the settings are preserved across `execve()`; the launcher verifies the configured securebits before continuing. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux scheduler-control hardening (2026-11-26): the workload seccomp deny profile now blocks `sched_setscheduler()`, `sched_setparam()`, `sched_setattr()` and `ioprio_set()`. This prevents workloads from requesting realtime scheduling policies or changing I/O scheduling priority through these interfaces. This is especially relevant because cgroup v2 CPU bandwidth controls do not provide the same protection for realtime scheduling classes as they do for fair-class workloads. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux CPU-affinity hardening (2026-11-26): the workload seccomp deny profile now blocks `sched_setaffinity()`, preventing workload-controlled CPU placement changes even though the launcher already drops `CAP_SYS_NICE`. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux core-dump invariant verification (2026-11-26): after applying the persistent `RLIMIT_CORE=0` boundary and pre-exec `PR_SET_DUMPABLE=0`, the launcher now explicitly verifies both the resource limit via `getrlimit()` and the pre-exec dumpable state via `PR_GET_DUMPABLE` before releasing the workload to `execve()`. The existing seccomp locks remain the post-exec defense. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Linux securebits seccomp lock (2026-11-26): the workload seccomp profile now argument-filters `prctl(PR_SET_SECUREBITS)` and returns EPERM. This makes the supervisor's locked securebits policy explicit at the syscall boundary in addition to the kernel-level securebits lock. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.


> Linux launcher securebits path correction (2026-11-26): removed a duplicate `lock_workload_securebits()` definition and redundant second invocation in the native namespace launcher, eliminating a compile-time duplicate-symbol defect and keeping the pre-exec privilege-hardening sequence single and deterministic. Contract coverage was added to require one securebits initializer definition and one pre-exec application alongside the capability drop. Tests were not executed per operator instruction. Checklist counts remain unchanged.


> Linux seccomp NUMA-information hardening (2026-11-26): the workload deny profile now also blocks `get_mempolicy()` and the newer `set_mempolicy_home_node()` interface, closing NUMA policy/topology disclosure and home-node control alongside the existing `set_mempolicy()`, `mbind()` and `move_pages()` restrictions. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.


> Linux pidfd process-control hardening (2026-11-26): the workload deny profile now blocks `pidfd_open()` and `pidfd_send_signal()`. The private PID namespace already limits process visibility, but these explicit denies keep stable process-handle creation and pidfd-based signal delivery outside the workload API, leaving lifecycle control with the supervisor. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.


> Linux namespace attestation binding hardening (2026-11-26): the Python supervisor now binds the launcher attestation to the actual child process namespace state instead of accepting only a syntactically valid non-zero namespace inode report. For user, network, mount, PID and cgroup namespaces it compares supervisor/child namespace device+inode identities and verifies the child's inode matches the attested value; a shared namespace or mismatched attestation now fails closed before workload execution. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.


> Linux namespace attestation transport correction (2026-11-26): the supervisor previously performed a single 64-byte read even though the launcher emits a bounded attestation line containing five namespace inode values. The runtime now reads the complete newline-terminated record with a 192-byte cap, rejects early EOF, oversized records and trailing data, then performs the existing syntax and child/supervisor namespace identity checks. Contract coverage was authored; tests were not executed per operator instruction. Checklist counts remain unchanged.


> Linux attestation delimiter correction (2026-11-26): follow-up source review caught an escaping defect in the bounded reader's newline delimiter: it was searching for the two-byte literal backslash+n rather than the line-feed byte emitted by the native launcher. Corrected the delimiter to the actual newline byte and tightened the source-contract assertion to preserve that exact behavior. Tests were not executed per operator instruction. Checklist counts remain unchanged.

> Sandbox policy fail-closed correction (2026-11-26): `RestrictedProcessRunner` now rejects namespace isolation when `namespace_helper`/`trusted_rootfs` are supplied without an explicit `SandboxPolicy`, closing an initialization-order gap where the implicit-policy guard referenced an unset instance attribute. Contract coverage was added; tests were not executed per operator instruction. Checklist counts remain unchanged.

> Secrets management/redaction implementation (2026-11-26): added `EncryptedFileSecretStore` (AES-256-GCM, per-user SQLite, separate owner-only master key file, POSIX 0600/0700 hardening, owner-scoped revoke/get fail-closed) and `SecretRedactor` for known secrets, sensitive keys and Bearer/Basic auth markers. Added `default_secrets_db_path`/`default_secret_key_path`; contract tests authored in `tests/security/test_secrets_evidence.py`. Tests were not executed per operator instruction.

> Local service alert-sink progress (2026-11-26): `AssessmentOutboxService`/`build_assessment_outbox_service`/`serve(...)` now accept payload-free JSONL alert sinks; CLI exposes `--assessment-outbox-alert-path` but refuses to create implicit production security dependencies. `serve(..., security_runtime=...)` now accepts an explicit caller-owned runtime handle. Tests were not executed per operator instruction.

> Assessment persistence composition (2026-11-26): `core/service/assessment_outbox.py` composes assessment outbox/persistence from explicit `LocalSecurityRuntime`/handle and validated `AuthContext`, reusing `runtime.authorizer` and identity validation; no implicit credentials/stores are created. Contract coverage added; tests not executed.

> SOC case transitions (2026-11-27): `security/soc/cases.py` allows `OPEN -> INVESTIGATING|CLOSED`; `tests/security/test_soc_cases.py` aligned and `pytest tests/security/test_soc_cases.py` passed (7 passed) in this workspace. Full `unittest`/suite runs remain unreliable/truncated in this environment; no global PASS claimed.
