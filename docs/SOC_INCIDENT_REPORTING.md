# SOC incident reporting

`security.soc.reporting.build_incident_report` creates an immutable,
principal-scoped snapshot from the durable SOC case store.

## Included output

- Case identity, task, status, severity and timestamps.
- Findings with confidence, digest and evidence/receipt identifiers.
- The complete ordered per-case event timeline, including event digests.
- Canonical JSON with schema version 1 and a SHA-256 digest over the complete
  snapshot, plus a Markdown analyst handoff view.

## Safety and integrity

The builder verifies the complete SOC store before reading the case, then
retrieves it only under the requested principal. A missing or out-of-scope case
is indistinguishable and raises `KeyError`. It refuses potentially truncated
finding or event histories instead of silently generating an incomplete report.
The report includes evidence and execution receipt IDs only; it does not copy
artifact bytes or claim that a referenced observation is true.

The snapshot digest detects changes to the serialized report content. It is
not a digital signature and does not authenticate the report author. The
underlying store's hash checks do not protect against a privileged actor who
can rewrite the database and recompute hashes. Export, signing, external
anchoring, retention, redaction and delivery authorization remain separate
production controls.

The Markdown renderer is intended for analyst review, not as executable
instructions. Treat all finding descriptions and event payloads as untrusted
content when rendering or forwarding reports.
