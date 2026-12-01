# Axyron-Core catalog inventory: 80 agents / 400 skills / 70 tools

> Counts describe registered catalog definitions, not operational capability.

- Catalog definitions: 80 agents / 400 skills / 70 tool specifications.
- Skill mappings: 394 skills have an explicit tool mapping; 6 remain intentionally non-executable pending capability review.
- Tool risk classification: all 70 registered tools have a known risk class.
- Default handler maturity: 10 bounded local/utility handlers, 10 partial/heuristic handlers, and 50 handlers with unavailable/default-unavailable behavior. Some unavailable handlers have explicit provider injection paths (Platform inference and evidence storage); memory access requires the service-injected principal-scoped adapter and trusted per-user store.
- Handler execution: not exercised by this static inventory.
- Authorization: real execution must pass through AuthorizedToolExecutor and the Security Kernel with exact grants and required approval.
- Production status: NOT PRODUCTION VERIFIED.

## Evidence boundaries

The static catalog matrix does not prove that a handler performs its advertised operation. Unavailable, partial and planned results must remain visible to callers. No tool handler may be invoked directly by the matrix generator.

The previous 80x400x68 snapshot and its test/main metadata were historical and are superseded. No tests were run for this audit.
