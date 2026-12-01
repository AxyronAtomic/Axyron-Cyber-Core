# Axyron-Cyber-Core — architecture audit and correction record

**Date:** 2026-12-01  
**Branch:** main  
**Result:** architecture baseline is substantial, but the product is **not production-ready**.  
**Tests:** no tests were executed during this audit. Added/updated tests are authored only.

## 1. Scope and evidence

Reviewed the repository tree, catalog definitions and handlers, tool risk policy, agent execution path, Security Kernel/AuthorizedToolExecutor boundary, orchestrator task acceptance, local HTTP service, GUI data provider, Platform API boundary, MCP trust registry, process-isolation documentation, roadmap and production-readiness checklist.

The repository currently declares:

| Inventory | Count | What the count proves |
|---|---:|---|
| Agents | 80 | 80 agent manifests are declared |
| Skills | 400 | 400 skill manifests are declared |
| Tool specifications | 70 | 70 tool definitions are registered in the catalog |
| Skills with approved tool mappings | 394 | Each has an explicit mapping in the skill/tool manifest |
| Skills held for capability review | 6 | These are deliberately non-executable; they are not counted as working skills |

These numbers are catalog inventory, not functional completion. A registered agent, skill, handler or tool ID does not prove that the advertised operation is implemented.

## 2. Critical architecture defects found and corrected

### 2.1 False-success propagation

**Defect:** `CatalogTaskAgent` converted every result status except `blocked` and `planned` into outer `ok`. An inner tool result of `unavailable` or `partial` could therefore be represented as successful agent output.

**Correction:** the agent now preserves `ok`, `partial`, `unavailable`, `planned`, `blocked` and `error`. Missing/unknown status is treated as an error, not success. The summary no longer says a tool was executed when its result was unavailable.

**Defect:** the orchestrator persisted any dictionary returned by an agent as `TaskStatus.SUCCEEDED`, even when the dictionary explicitly said `unavailable`, `partial`, `planned`, `blocked` or `error`.

**Correction:** those structured non-success statuses now produce a failed task while preserving the diagnostic output. This prevents the local API from returning a successful task state for work that did not complete.

### 2.2 Misleading tool-handler results

**Defect:** multiple handlers returned `status=ok` with empty results or `executed=false` when no provider, scanner, runtime, index or integration existed.

**Correction:** default-unavailable operations now return `status=unavailable`; limited heuristic operations return `status=partial`; planning-only scheduling returns `status=planned`. The deterministic fake embedding vector was removed. The CVSS stub no longer returns an apparently successful calculation with a null score.

Examples now reported honestly as unavailable include web search/browser/HTTP, DNS/WHOIS/TLS, asset discovery, port/service scanning, vulnerability scanning, CVE lookup, CVSS calculation, Nmap, HTTP/SSL testing, YARA, static analysis, test execution/generation, debugging/profiling, shell/process/package/Git adapters, Docker/Kubernetes/cloud/deployment/CI adapters, monitoring/log collection, SQL/database/vector/knowledge-graph adapters, model registry/evaluation, agent orchestration, policy/permission/audit/approval adapters, sandbox execution and incident management.

### 2.3 Catalog matrix bypass

**Defect:** the previous `core/catalog/runtime_matrix.py` directly called `handle_skill()` and `ToolSpec.handler` without the authorization boundary, then reported PASS when a demonstration handler returned a summary or an empty `ok` result. This did not prove real agent execution, Security Kernel authorization or operational tool behavior.

**Correction:** the matrix is now a static catalog/contract inventory. It verifies that skill mappings point to registered tools and stay within the owning agent's allowlist. It does not invoke handlers and explicitly marks execution as `NOT_RUN_AUTHORIZATION_REQUIRED`.

The legacy `core/catalog/skill_handlers.py` is documented as deterministic demonstration/template code. It fabricates summaries from caller-supplied fields; it is not an operational execution path and must never be used as evidence of real security work.

### 2.4 Six misleading skill mappings

**Defect:** six skills were marked for fallback review but still mapped to tools that did not perform their advertised work.

**Correction:** those mappings were removed. The skills now have no executable tool mapping and fail closed with `unavailable` until reviewed and given a real implementation:

1. `skill.machine_learning.model_training`
2. `skill.machine_learning.hyperparameter_optimization`
3. `skill.data_science.data_visualization`
4. `skill.business_intelligence.kpi_engineering`
5. `skill.business_intelligence.dashboard_generation`
6. `skill.business_intelligence.operational_reporting`

The other 394 skills retain explicit mappings. Explicit mapping is necessary but does not prove the mapped tool can perform the task.

### 2.5 Tool-risk classification gaps

**Defect:** `training_config_validator` and `analytics_engine` had no risk classification. The executor treats unknown tool risk as denied, so these otherwise local read-only tools could not be authorized.

**Correction:** both are now classified as read-only. A regression test checks that all 70 registered tools have a known risk class.

### 2.6 Catalog count and stale tests

**Defect:** several tests and the old matrix claimed 68 tools even though `build_tool_specs()` and `ToolCatalogRegistry` define 70.

**Correction:** the catalog tests and inventory were aligned to 70. Tests that attempted to execute `CatalogRuntime.execute_skill()` directly were replaced with checks that direct catalog execution remains disabled and that all 400 skill manifests have explicit registered tool scopes or an explicit fallback-review state.

### 2.7 Caller-controlled operational-memory identity

**Defect:** the default `memory_manager` handler accepted `db_path` and `principal_id` from tool arguments. If a memory database were configured, a caller could select another principal ID and attempt to read that principal's records. The path was confined to the workspace but was still caller-selected.

**Correction:** the default handler now always reports unavailable. The local service injects `AuthorizedMemoryManagerTool`, which derives principal and task identity from the authenticated `ToolInvocation`, selects only the trusted per-user operational-memory database, scopes searches to the principal and current task/case, writes an audit event before reading, verifies the local hash chain, redacts returned content and rejects caller-supplied identity/path fields. Missing/failing audit storage aborts the read.

### 2.8 Configured task-state database was not propagated

**Defect:** `serve(state_db=...)` opened the configured database for startup validation, but `LocalSecurityRuntime.submit_catalog_task()` always opened the default state database. A service configured with a custom state path could therefore split task persistence between two files.

**Correction:** the configured state path is now passed into `LocalSecurityRuntime` and used for catalog submissions. When an externally supplied security runtime is used, a conflicting `state_db` argument is rejected rather than silently writing to a different database.

### 2.9 Ambiguous local HTTP request framing

**Defect:** the local HTTP API accepted duplicate JSON object keys and did not reject duplicate `Content-Length` or `Transfer-Encoding` framing headers.

**Correction:** request JSON parsing now rejects duplicate keys, and POST requests reject ambiguous body framing before reading the body. The rate limit is applied before auditing a disabled catalog route to avoid unbounded audit writes.

### 2.10 Invalid tool input could consume Platform quota

**Defect:** `AuthorizedToolExecutor` consumed a Platform capability call before validating the tool input schema. Repeated malformed payloads could exhaust a user's call quota without reaching the authorization or handler path.

**Correction:** schema validation now runs before Platform quota consumption. The quota is still consumed before Security Kernel authorization so an exhausted Platform grant cannot consume a single-use human approval. A denial after schema validation can therefore still consume quota; this ordering is explicit and tested.

## 3. Current tool maturity inventory

The 70 default handler definitions fall into three broad source-level categories. These are code-review classifications, not results of executed tests.

### 3.1 Bounded local success paths — 10 handlers

- `url_analyzer`
- `code_reader`
- `code_writer`
- `code_search`
- `file_manager`
- `data_transformer`
- `training_config_validator` — validates configuration only; it does not train a model
- `analytics_engine` — bounded local numeric calculations
- `planner_engine` — produces a bounded plan; it does not authorize or execute it
- `secret_vault` — status-only surface; it does not expose secret values

`memory_manager` is available only through the service-injected `AuthorizedMemoryManagerTool`; the default catalog handler remains unavailable. It derives identity from the authenticated invocation and never accepts a caller-selected database path or principal ID.

### 3.2 Partial/heuristic helpers — 10 handlers

- `web_scraper` — extracts a supplied HTML title only
- `html_parser` — regex tag extraction, not a complete HTML parser
- `dom_inspector` — substring matching, not DOM selector evaluation
- `ioc_analyzer` — normalizes supplied indicators; no enrichment or threat-intelligence matching
- `log_analyzer` — keyword heuristics; no full parser or event correlation
- `code_analyzer` — basic size/TODO counting only
- `dependency_analyzer` — regex extraction from pyproject text, not a resolved dependency graph
- `document_parser` — plain-text prefix only, not format-aware parsing
- `data_validator` — required-key check only, not full schema/semantic validation
- `reasoning_engine` — static checklist template, not independent reasoning

These tools must return partial results and must not be marketed as complete security analysis.

### 3.3 Unavailable by default or conditional — 50 handlers

- **Web/network:** `web_search`, `web_browser`, `http_client`, `dns_lookup`, `whois_lookup`, `tls_inspector`.
- **Security scanning:** `asset_discovery`, `port_scanner`, `service_detector`, `vulnerability_scanner`, `cve_lookup`, `cvss_calculator`, `nmap_adapter`, `http_security_tester`, `ssl_security_checker`, `yara_scanner`.
- **Development and process tooling:** `static_analyzer`, `test_runner`, `test_generator`, `debugger`, `profiler`, `package_manager`, `git_manager`, `shell_executor`.
- **Infrastructure/operations:** `process_manager`, `docker_manager`, `kubernetes_manager`, `cloud_manager`, `deployment_manager`, `ci_cd_manager`, `monitoring_client`, `log_collector`.
- **Data services:** `sql_executor`, `database_manager`, `vector_search`, `embedding_generator`, `knowledge_graph`.
- **AI/control plane:** `model_registry`, `model_evaluator`, `agent_orchestrator`, `policy_engine`, `permission_manager`, `audit_logger`, `approval_manager`, `sandbox_executor`, `incident_manager`.
- **Provider/configuration-dependent:** `llm_inference` requires the authenticated Platform provider; `evidence_store` requires the authorized evidence adapter; `memory_manager` requires the service-injected principal-scoped adapter and trusted local store; `task_scheduler` can produce a plan but does not create/dispatch a durable scheduled job.

The count includes handlers with unavailable branches. A provider-injected handler can have a working path, but the default handler is not proof that the provider is connected.

## 4. Actual architecture and remaining boundaries

### Local service and API

The local service exposes `GET /health` and authenticated `POST /v1/authorize`. Authenticated `POST /v1/catalog/submit` is enabled only when the service is started with the explicit `catalog=True` option. The POST paths bind the task principal to the authenticated bearer session, apply request-size/rate bounds and require audit writes. The local service remains loopback-oriented. Identity administration is deliberately not exposed as a general HTTP/CLI operation.

The catalog submission path composes local SQLite state, evidence and operational-memory stores, wires catalog agents/tools, and submits through the orchestrator. It creates and closes these store objects per submission. Long-running service-owned orchestration, concurrent submission/recovery behavior and full production lifecycle need explicit acceptance evidence.

### Authorization and execution

The intended path is:

`Authenticated principal → task authorization → trusted agent/skill → exact tool mapping → AuthorizedToolExecutor → Platform/local grants → Security Kernel risk/approval → handler → receipt/audit`

For mutating and active-external tools, the local tool-permission namespace is `approved:<exact task target>`; the Security Kernel binds the resulting tool resource to that target and requires the configured approval. Evidence uses a distinct local resource `approved:case:<case_id>` and Platform capability resource `case:<case_id>`. Read-only tools use the task target with their read-only grant. This distinction is required because the provisioner stores active permissions under the `approved:` namespace.

Direct `CatalogRuntime.execute_skill()` execution remains disabled. The static matrix no longer bypasses this boundary.

### GUI

The GUI is a Tkinter/ttk baseline. It defaults to `EmptyGuiDataProvider`. A principal-scoped SQLite provider exists, but the host must inject it with the correct principal and stores. Therefore a GUI screen can exist without being connected to live operational data.

### Isolation

`docs/PROCESS_ISOLATION.md` explicitly says the current restricted subprocess runner is not a security sandbox and must not be used for malware detonation or hostile workloads. Linux capability preflight and helper-artifact integrity checks do not prove workload confinement. Production namespace/mount/cgroup/seccomp/network/filesystem enforcement and Windows/macOS production backends remain open.

### Axyron Platform

`core/platform` provides bounded HTTPS transport and typed provider interfaces with injected encoders/decoders. The authoritative Platform route and wire schema still require approval and live contract tests. Character limits are not tokenizer-aware token budgets. Dataset transfer/storage/training-job status are not proven live integrations.

### MCP

The MCP registry is a local identity-pin/revocation primitive. It does not yet negotiate MCP, authenticate remote HTTP peers, bind identities to TLS certificates, supervise stdio servers, authorize remote tools/resources/prompts or persist trust pins/revocations across restarts.

### Evidence and audit

Local SQLite evidence and hash-chained audit primitives exist. They do not yet provide independent signatures, trusted external anchors, WORM guarantees or proof against a privileged local administrator who can rewrite both the database and its local hash chain. Source provenance remains unverified unless an independent attestation is supplied.

## 5. Production blockers still open

1. A reviewed, actually enforced sandbox before running hostile code or malware.
2. Real scanner and security-analysis providers: asset discovery, ports/services, vulnerability/CVE/CVSS, HTTP/TLS, Nmap and YARA.
3. Real specialist-agent workflows; baseline manifests and canned templates are not specialists.
4. Approved Axyron Platform API contracts, live inference and dataset integration.
5. Real external connectors with credentials, least privilege, health checks and failure handling.
6. MCP remote protocol/authentication/authorization/persistence.
7. Principal-scoped GUI data composition and production service lifecycle.
8. Evidence signing, provenance, retention and external tamper anchoring.
9. Native OS credential stores, signed installers, update/rollback/uninstall and OS-specific service management.
10. Executed regression, integration, E2E, load, resilience and cross-platform security evidence.
11. Independent security review, SBOM/license/dependency gates, release provenance and production signoff.

The 11 Phase 10 release blockers are also listed in `docs/PRODUCTION_READINESS.md`.

## 6. Roadmap reconciliation

The roadmap was corrected from 199/199 checked to **119/199 checked and 80 open**. The checked items represent completed implementation/documentation baselines only. Production completion is not reported as a percentage. The open items now include unexecuted tests, incomplete sandboxing, missing live integrations, baseline-only agents and incomplete installer/OS acceptance.

The previous 80x400x68 matrix is deprecated. The replacement is `MATRIZ_80x400x70_STATUS.md`.

## 7. Acceptance criteria to close this architecture-audit phase

- [x] Inventory counts corrected to 80/400/70.
- [x] Six unimplemented skills have no misleading executable mapping.
- [x] Unknown risk classification removed from the 70-tool catalog.
- [x] Agent and orchestrator no longer turn explicit non-success statuses into successful tasks.
- [x] Memory retrieval no longer accepts caller-selected database paths or principal IDs; the service injects an authenticated principal-scoped adapter.
- [x] Catalog HTTP submission is gated by the explicit `catalog=True` service option; the discarded duplicate orchestrator was removed.
- [x] Runtime matrix no longer executes handlers or legacy skill templates directly.
- [x] Stale 68-tool tests and direct-execution success assumptions corrected.
- [x] Roadmap and architecture documentation reconciled; production progress is not overstated.
- [ ] Run the revised focused tests and the full suite in the target environment.
- [ ] Verify the full service/GUI/Platform composition with real authenticated credentials and production-like stores.
- [ ] Obtain independent review of the corrected architecture and remaining high-risk boundaries.

This phase is not ready to be declared fully closed until the remaining verification items above are satisfied.
