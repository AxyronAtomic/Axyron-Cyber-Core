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

The evidence database and SOC database are separate SQLite stores. The SOC database exposes a durable evidence-delivery outbox with immutable idempotency keys, pending-item retrieval, persisted attempt/error metadata and explicit completion. AssessmentPersistenceAdapter now stages one immutable outbox intent per finding before writing evidence. Its drain_pending() recovery method revalidates the authenticated principal and per-asset authorization, appends evidence with deterministic stable IDs, commits the fingerprint/case/finding/event changes in one SOC transaction, and only then acknowledges the outbox item. If evidence append or the SOC transaction fails, the intent remains pending; if the SOC commit succeeds but acknowledgement fails, a retry sees the existing fingerprint and does not duplicate the finding. This is durable at-least-once delivery with idempotent sinks, not a distributed transaction or an exactly-once guarantee. `AssessmentOutboxWorker.run_once()` now provides an explicit principal-scoped recovery tick guarded by the SOC store's durable SQLite source-lease mechanism. Competing worker instances for the same principal cannot both acquire the live lease; expired leases can be reclaimed, and the lease is released in a `finally` path. `core.service.local_api.AssessmentOutboxService` can now run an explicitly injected worker periodically on a managed daemon thread, with bounded shutdown and guaranteed local HTTP/state-store cleanup. It is optional dependency injection: the default CLI/service startup does not construct a production authorizer, identity provider or assessment adapter, so it does not silently enable recovery without those dependencies. The assessment adapter's direct `persist()`/`drain_pending()` APIs remain available and idempotent; the worker lease coordinates worker ticks, not every possible direct adapter invocation. The outbox now persists `next_attempt_at` and a dead-letter flag with an additive SQLite migration for existing databases. Failed deliveries receive capped exponential retry delays (2–256 seconds, capped at 300 seconds) and are moved to dead letter after eight attempts; due-item retrieval excludes deferred/dead-letter rows. Principal-scoped metrics expose pending, due, delivered, dead-letter and oldest-pending-age values without exposing payload contents. The service accepts an optional alert callback and sends only principal-scoped counters when dead letters exist or the oldest pending item crosses a configured age threshold; external alert delivery, deduplicated alert state, production dependency construction/wiring and operator-controlled dead-letter replay remain pending. Failure-injection and worker-lease tests are authored but not executed locally.

SQLite WAL and FULL synchronous mode are used. Hash chains detect changes relative to stored state but do not prevent a privileged actor from rewriting data and recomputing hashes. Production still requires encrypted storage, OS-protected keys, external append-only anchoring, retention controls, authenticated API access and tested backup/restore.
