# Axyron-Core catalog inventory: 80 agents / 400 skills / 70 tools

> Counts describe registered catalog definitions, not operational capability.

- Catalog definitions: 80 agents / 400 skills / 70 tool specifications.
- Skill mappings: 394 skills have an explicit tool mapping; 6 remain intentionally non-executable pending capability review.
- Skill/agent allowlist consistency: every declared skill tool is inside its agent manifest allowlist (0 FAIL rows in the runtime matrix).
- Tool risk classification: all 70 registered tools have a known risk class (read_only / mutating / active_external), including the first-party inspection tools asset.inspect, network.exposure.inspect and vulnerability.scan.
- Handler execution: not exercised by this static inventory.
- Authorization: real execution must pass through AuthorizedToolExecutor and the Security Kernel with exact grants and required approval.

## Handler maturity (2026-12-01, after local-handler implementation pass)

### Real local implementations (44 handlers)

Deterministic, dependency-free logic verified by the regression suite:

| Category | Tools |
|---|---|
| Code/AST | code_analyzer, code_reader, code_search, code_writer, static_analyzer, test_generator, profiler, dependency_analyzer |
| Cyber analysis | cve_lookup (built-in high-impact set), cvss_calculator (full CVSS v3.1 spec, NVD-verified), url_analyzer, yara_scanner (string-rule subset), ioc_analyzer (type classification), debugger (symptom triage) |
| Log/HTML | log_analyzer (levels/IPs/correlation), web_scraper, html_parser, dom_inspector (bounded selectors), document_parser (JSON/CSV/sections) |
| Network/local | dns_lookup, tls_inspector (certificate inspection), ssl_security_checker (authorized-only TLS posture), git_manager (read-only subprocess), process_manager (/proc), log_collector (files/journal) |
| Data | data_validator (JSON-schema subset), data_transformer (flatten/dedupe/sort/project/mask/normalize), analytics_engine, knowledge_graph (request-scoped BFS), vector_search (TF-cosine), embedding_generator (hash-projected TF, honestly lexical) |
| Ops | file_manager, package_manager (importlib.metadata), monitoring_client (local runtime metrics), sql_executor (read-only SQLite over explicit path), database_manager (read-only schema/stats) |
| Control plane | policy_engine (risk-classifier preview; kernel remains authoritative), secret_vault (status), training_config_validator, task_scheduler (deterministic plan), planner_engine, reasoning_engine (static checklist template, honestly partial), model_registry (runtime config surface), model_evaluator (metrics over caller predictions) |

### Provider-injected (6 handlers, real via composition)

Real execution happens when the service composition injects the backing runtime;
the default catalog reports them honestly as unavailable without injection:

- llm_inference → Platform inference provider (build_platform_llm_inference_handler)
- memory_manager → principal-scoped AuthorizedMemoryManagerTool (audit-before-read)
- evidence_store → tamper-evident SQLite evidence store
- audit_logger → durable hash-chained audit trail
- agent_orchestrator → kernel-authorized orchestrator submission
- approval_manager / incident_manager → work with an injected ApprovalGate / SOC case store (read-only listing)

### Deliberately external (20 handlers)

These need credentials, network reachability, an OS sandbox or an explicitly
authorized scan runtime. They stay `unavailable` by design and never fake work:

- Network-dependent: web_search, web_browser, http_client, whois_lookup
- Active scanning (require authorized runtime + in-scope targets): asset_discovery, port_scanner, service_detector, vulnerability_scanner, nmap_adapter, http_security_tester
- Execution (require the authorized process/sandbox runtime): shell_executor, sandbox_executor, test_runner
- External system clients: docker_manager, kubernetes_manager, cloud_manager, deployment_manager, ci_cd_manager

## Verification evidence (2026-12-01)

- Regression suite: 873/873 passing, six consecutive deterministic runs at HEAD.
- CVSS calculator verified against 7 official NVD reference vectors.
- Catalog runtime matrix: skills 394 DECLARED / 6 FALLBACK_REVIEW / 0 FAIL; tools 70 REGISTERED / 0 FAIL.
- End-to-end acceptance: tests/resilience/test_acceptance_e2e.py drives a real authenticated catalog submission over loopback HTTP to a successful authorized tool execution with durable audit evidence.

## Evidence boundaries

The static catalog matrix does not prove that a handler performs its advertised operation in a deployed environment. Unavailable, partial and planned results must remain visible to callers. No tool handler may be invoked directly by the matrix generator. Provider-injected handlers are only as real as the composition that supplies them.

Production status: NOT PRODUCTION VERIFIED (external release gates in docs/PRODUCTION_READINESS.md remain open).
