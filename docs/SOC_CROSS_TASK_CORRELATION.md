# SOC cross-task alert correlation

Axyron SOC can derive correlation clusters from its durable case and finding
records. The first implementation is deliberately read-only.

## Behavior

- Scans only cases belonging to the requested principal.
- Correlates matching observations across distinct task IDs without merging
  their cases or changing their lifecycle.
- Uses normalized category, asset, title and description as the identity key.
  Severity, confidence and evidence/receipt IDs are excluded because they can
  legitimately vary between observations; the cluster reports the highest
  observed severity.
- Returns occurrence count, distinct task/case IDs, finding IDs, time range,
  and the highest observed severity.
- Produces a deterministic ordering: severity, occurrence count, fingerprint.

## Safety and limits

A correlation is a review hint, not proof of a shared root cause. Similar
observations may be coincidental, and one underlying issue may produce
different descriptions. Analysts must inspect the original findings and
evidence. Correlation is scoped to one principal; it never joins data across
principals and never authorizes containment or other response actions.

The scan refuses to return a potentially incomplete result when it reaches
500 cases for a principal or 1,000 findings in a case. Increase the paging
design before raising these safety caps. The result is derived from the
existing SQLite store, so it survives process restarts without maintaining a
second, potentially divergent index.

The SOC triage writer now persists each complete agent-output batch in one
SQLite write transaction. Its principal/task-scoped fingerprint table uses a
unique constraint and BEGIN IMMEDIATE to serialize concurrent store
instances; a failed write rolls back cases, findings, event-chain appends and
deduplication claims together. This guarantee applies to the SOC database only,
not to external side effects that occurred during agent execution.
