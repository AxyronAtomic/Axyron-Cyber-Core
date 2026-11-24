# SOC case and finding workflow

`security.soc.cases.SQLiteSOCCaseStore` provides a local, durable workflow
primitive for creating cases, attaching structured findings, transitioning case
status, and reading a per-case event timeline.

## Data model

- Cases are bound to one task and one principal.
- Findings carry severity, numeric confidence (0.0–1.0), and references to
  evidence and execution receipts.
- Evidence/receipt references are accepted only when the configured backing
  stores can verify integrity and return each referenced ID inside the same
  task/principal scope.
- Case transitions are explicit: open → investigating/closed;
  investigating → contained/resolved/closed; contained → investigating/resolved;
  resolved → investigating/closed. Closed is terminal.
- Every case creation, finding addition and status transition appends a
  per-case SHA-256-linked event in the same SQLite transaction as its state
  change. SQLite triggers reject updates/deletions of findings and case events.

## Boundaries and limitations

This is a workflow store, not an authorization engine or an automated SOC
analyst. The caller must supply an authenticated principal ID from the
security boundary; a string argument alone is not authentication. Finding
content is untrusted analyst/agent input and must be validated and sanitized by
the upstream ingestion layer. Confidence is recorded, not independently
calibrated. Evidence and receipt IDs are references, not proof that the
underlying observations are true.

SQLite uses WAL and FULL synchronous mode. The database file is restricted to
mode 0600 where supported. Hashes detect accidental or unsophisticated
tampering but do not prevent a privileged local actor from rewriting records
and recomputing hashes. Production requires OS-protected keys, external
append-only anchoring, retention controls, authenticated API access, and
operational backup/restore validation.
