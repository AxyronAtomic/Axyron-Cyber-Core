# Axyron-Core catalog inventory: 80 agents / 400 skills / 70 tools

> Counts describe registered catalog definitions, not operational capability.

- Catalog definitions: 80 agents / 400 skills / 70 tool specifications.
- Skill mappings: 394 skills have an explicit tool mapping; 6 remain intentionally non-executable pending capability review.
- Skill/agent allowlist consistency: every declared skill tool is inside its agent manifest allowlist (0 FAIL rows in the runtime matrix).
- Tool risk classification: all 70 registered tools have a known risk class (read_only / mutating / active_external), including the first-party inspection tools asset.inspect, network.exposure.inspect and vulnerability.scan.
- Default handler maturity: 10 bounded local/utility handlers, 10 partial/heuristic handlers, and 50 handlers with unavailable/default-unavailable behavior. Unavailable handlers keep explicit provider injection paths (Platform inference and evidence storage); memory access requires the service-injected principal-scoped adapter and trusted per-user store.
- Handler execution: not exercised by this static inventory.
- Authorization: real execution must pass through AuthorizedToolExecutor and the Security Kernel with exact grants and required approval.

## Verification evidence (2026-12-01)

- Regression suite: 870/870 passing, executed at the current HEAD.
- Catalog runtime matrix: build_runtime_matrix() reports skills 394 DECLARED / 6 FALLBACK_REVIEW / 0 FAIL and tools 70 REGISTERED / 0 FAIL.
- End-to-end acceptance: tests/resilience/test_acceptance_e2e.py drives a real authenticated catalog submission over loopback HTTP to a successful authorized tool execution with durable audit evidence.

## Evidence boundaries

The static catalog matrix does not prove that a handler performs its advertised operation. Unavailable, partial and planned results must remain visible to callers. No tool handler may be invoked directly by the matrix generator.

Production status: NOT PRODUCTION VERIFIED (external release gates in docs/PRODUCTION_READINESS.md remain open).
