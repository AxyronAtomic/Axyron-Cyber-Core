# Axyron-Core catalog inventory: 80 agents / 400 skills / 70 tools

> This replaces the obsolete 80x400x68 snapshot. Counts describe registered catalog definitions, not operational capability.

- Catalog definitions: 80 agents / 400 skills / 70 tools.
- Skill mappings: 394 skills have an explicit tool mapping; 6 remain intentionally non-executable pending capability review.
- Tool risk classification: every registered tool must have a known risk class.
- Handler execution: not exercised by this static inventory.
- Authorization: real execution must pass through AuthorizedToolExecutor and the Security Kernel with exact grants and required approval.
- Production status: NOT PRODUCTION VERIFIED.

## Evidence boundaries

The static catalog matrix does not prove that a handler performs its advertised operation. Unavailable, partial and planned results must remain visible to callers. No tool handler may be invoked directly by the matrix generator.

The previous tests-OK and main-SHA values were historical snapshot metadata and are not evidence for the current commit. No tests were run for this audit.
