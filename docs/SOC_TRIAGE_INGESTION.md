# Orchestrator-to-SOC ingestion boundary

When an `Orchestrator` is constructed with `soc_triage=SOCTriageEngine(...)`,
a successful agent output containing a `findings` key is passed to the SOC
triage engine before the task is finalized as successful.

The integration has a strict identity gate:

1. The caller supplies an `AuthContext` to `submit`.
2. Before dispatch, the Security Kernel validates the credential-backed
   context against its identity store and verifies that its principal matches
   `TaskRequest.requested_by`. This gate applies to all tasks when SOC triage
   integration is enabled, so a mismatched or absent context cannot cause the
   agent to execute.
3. The same context is validated again before findings are persisted, catching
   credential revocation during agent execution.
4. The authenticated principal ID, registered manifest's agent ID and
   orchestrator-owned task ID are passed to triage. Agent output cannot set
   or override any of these identities.
5. Triage validates the complete findings batch and its evidence/receipt
   references before persisting cases and findings.
6. An event records the aggregate ingestion counts. Finding content is not
   copied into the event payload.

The complete findings batch is validated before a single SQLite write
transaction begins. Case creation, finding inserts, append-only event-chain
appends and deduplication claims commit together; any write failure rolls all
of them back. A unique principal/task/fingerprint constraint and BEGIN IMMEDIATE
serialize competing store instances/processes. The persistent deduplication
index survives store reopen, and bounded legacy scans fail closed instead of
silently accepting incomplete deduplication.

If the identity context is absent, invalid, or belongs to another principal,
the task is not marked successful and no SOC ingestion occurs. If ingestion
raises an error after an agent has executed, the task is marked failed; this
does not roll back any external side effect already performed by the agent.
Such tasks require review and must not be blindly replayed.

The integration is opt-in. An orchestrator without `soc_triage` behaves as
before. Agent outputs without a `findings` key are not ingested. The current
integration is synchronous and runs on the orchestrator event loop; use a
bounded worker adapter before connecting a high-volume or blocking SOC store.

This is an authenticated ingestion boundary, not a complete SIEM pipeline.
It does not independently prove finding truth, execute response actions or
close incidents. The database transaction cannot roll back external side
effects that an agent performed before ingestion.


## Source monitoring boundary

`SOCSourceMonitor` is the durable polling boundary for future telemetry
connectors. A connector implements `SOCAlertSource` and returns a bounded
`SOCSourceBatch` containing stable source/event IDs, an opaque cursor and
validated finding payloads.

The monitor reads the principal-scoped cursor before polling and persists the
next cursor only after `SOCTriageEngine.ingest()` succeeds. If the process
crashes between those operations, the source batch is replayed. Persistent SOC
fingerprint deduplication suppresses the replay without depending on process
memory.

The monitor does not perform network access, authentication to a vendor, or
automatic response. Those responsibilities remain in separately reviewed
connectors. Empty batches, source-identity mismatches, oversized batches and
invalid source results fail closed.


## Authenticated HTTPS connector boundary

`security.soc.http_source` provides a provider-neutral HTTPS transport
and JSON alert adapter for future telemetry integrations.

The transport enforces HTTPS-only URLs, rejects URL-embedded credentials and
fragments, refuses redirects, applies an explicit timeout, bounds response
bytes, requires JSON content when a content type is supplied, and performs no
implicit retries. Authentication is injected through a credential provider;
the built-in bearer implementation only constructs the outbound
`Authorization` header and does not persist credentials.

`JSONSOCAlertConnector` expects a bounded provider response with `alerts` and
`next_cursor` fields. Each alert must contain a stable source event ID,
an opaque cursor, and a finding object. The connector maps this response into
`SOCSourceBatch` so the existing monitor preserves principal-scoped
cursor persistence and at-least-once replay-safe ingestion.

This is deliberately **not** a vendor integration. Vendor endpoint paths,
authentication lifecycle, pagination semantics, rate-limit policy and response
schemas must be implemented and reviewed in a provider-specific adapter.

## Authenticated HTTPS connector boundary

The provider-neutral `JSONSOCAlertConnector` now provides a concrete authenticated HTTPS transport boundary for telemetry sources. It enforces HTTPS-only endpoints, rejects embedded URL credentials and redirects, applies an explicit request timeout and bounded response size, injects an authorization value from an external credential provider, rejects non-JSON/malformed envelopes, and bounds alert counts and opaque cursors.

The connector maps a stable `id`, per-alert cursor and finding object into `SOCSourceAlert` and `SOCSourceBatch`, so `SOCSourceMonitor` remains responsible for durable principal-scoped cursor advancement and replay-safe ingestion. Health checks perform a bounded authenticated request but do not advance the durable SOC cursor. No vendor-specific API, credential storage, scheduling, retry policy or automatic response action is claimed by this boundary.
