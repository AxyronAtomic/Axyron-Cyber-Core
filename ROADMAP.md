- [x] Initial durable execution receipts bind task/principal, agent manifest, tool identity, action/resource and output digest (origin verification remains explicitly false)
- [ ] Prompt/tool injection defenses and malicious-output handling
- [ ] Safe cancellation, cleanup and rollback where possible

## Phase 7 — Specialist cybersecurity agents
- [x] Initial SOC alert-ingestion, triage, durable case/finding workflow, prioritization, reporting and cross-task correlation (multi-group SQLite ingestion is atomic with principal/task-scoped persistent deduplication; replay-safe source-monitoring coordinator and durable principal-scoped cursors implemented; provider-neutral bounded authenticated HTTPS/JSON connector boundary and health-check implemented; bounded external polling controller now applies per-source limits, exponential backoff and Retry-After advisory delays with principal/source isolation; scheduler runtime state is durable in the SOC SQLite store; controlled continuous runner now provides explicit shutdown, bounded lifetime/iteration controls, non-busy waiting and process-local single-flight protection per principal/source; cross-process durable leasing, vendor-specific telemetry schemas, credential lifecycle/scopes and OS-level service scheduling remain pending; regression tests authored, local execution pending)
- [ ] Threat-hunting agent
- [ ] Vulnerability assessment agent
- [ ] Incident-response agent
- [ ] Malware-analysis agent (safe, isolated analysis)
- [ ] Authorized red-team agent (strictly scoped engagements)