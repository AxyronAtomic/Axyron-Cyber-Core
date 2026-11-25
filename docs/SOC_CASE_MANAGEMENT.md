# SOC case and finding workflow

`security.soc.cases.SQLiteSOCCaseStore` provides local durable case, finding, status-transition and event-timeline storage.

## Data model and integrity

- Cases are bound to one task and one principal.
- Findings carry severity, confidence (0.0–1.0), evidence IDs and execution receipt IDs.
- Evidence/receipt references are verified against their backing stores and must belong to the same task/principal scope.
- Case transitions are explicit and closed cases are terminal.
- Case creation, finding additions and status transitions append SHA-256-linked events in the same SQLite transaction as the state change. Database triggers reject updates/deletions of findings and case events.
- Fingerprint claims are transactionally deduplicated within their principal/task scope.

## Vulnerability assessment integration

`AssessmentPersistenceAdapter` accepts a validated `AssessmentReport` and coordinates an injected asynchronous authorizer, an evidence store and the SOC case store. It requests authorization for every asset in the report scope before writing, verifies the evidence store, maps finding severity/confidence, stores evidence records and links their IDs to SOC findings. Repeated fingerprints are skipped.

The authorizer must be the application's real Security Kernel policy boundary. Current adapter tests use a deterministic test authorizer; they do not prove production identity or policy wiring. The report's authorized-assets set is a scope claim, not an authorization grant.

## Trust and transaction boundaries

The SOC store is not an authorization engine or automated analyst. Principal IDs must originate from an authenticated application boundary. Findings and evidence supplied by agents/scanners remain untrusted input; confidence is recorded, not independently calibrated.

The evidence database and SOC database are separate SQLite stores. A write across both is not a distributed atomic transaction; an evidence append may remain if a later SOC write fails. An outbox/reconciliation process is required before claiming crash-safe cross-store consistency.

SQLite WAL and FULL synchronous mode are used. Hash chains detect changes relative to stored state but do not prevent a privileged actor from rewriting data and recomputing hashes. Production still requires encrypted storage, OS-protected keys, external append-only anchoring, retention controls, authenticated API access and tested backup/restore.
