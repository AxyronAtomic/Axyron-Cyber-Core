# SOC agent-output ingestion and triage

`security.soc.triage.SOCTriageEngine` is the first ingestion stage between an
agent result and the durable SOC case store. It accepts a deliberately narrow
version-1 output contract:

```python
{
    "findings": [{
        "title": "Unexpected TLS listener",
        "description": "Review service ownership",
        "severity": "high",
        "confidence": 0.91,
        "asset": "edge-01",
        "category": "network",
        "evidence_ids": [],
        "receipt_ids": [],
    }]
}
```

Only the `findings` top-level field is accepted. Every finding is normalized
and validated before the first write. Unknown fields (including agent-supplied
principal/task identity), invalid severity, non-finite confidence, oversized
batches, duplicate references and malformed reference collections are rejected.
The authenticated caller must supply `principal_id`; the engine never derives
authority from model output or `TaskRequest.requested_by`.

## Triage behavior

- Findings are grouped by exact task, principal, category and asset.
- An active case with the same task/principal and deterministic category/asset
  title is reused; resolved and closed cases are not silently reopened.
- Exact duplicate findings are suppressed within the batch and on replay by
  comparing normalized finding content already stored in that case.
- A new case receives the highest severity among its initial findings.
- Evidence and receipt references are integrity-checked and must resolve inside
  the same task/principal scope before case creation.
- The engine records findings and cases only. It does not contain hosts, block
  traffic, execute tools, change permissions, close cases or claim an alert is
  true.

## Limits and trust boundaries

This is a synchronous ingestion primitive, not yet wired into the orchestrator's
`TaskResult` lifecycle or a SIEM connector. Call it from a trusted application
boundary after the task result has been authenticated and classified. Agent
output remains untrusted evidence. The supplied principal ID must be obtained
from the Security Kernel's authenticated context.

Each case/finding write is transactional inside the case store, but a whole
multi-finding batch is not one database transaction. A process crash can leave
a partially ingested batch; replay is idempotent for identical findings and
completes the remaining writes. Concurrent independent triage-engine instances
can race while creating the same case because case correlation is not yet
backed by a database uniqueness constraint. Production hardening still needs
database-level idempotency keys, bounded pagination for large case histories,
sanitization/redaction policy integration, and end-to-end orchestrator tests.
