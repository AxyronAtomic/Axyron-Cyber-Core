# Local operational memory

SQLiteOperationalMemoryStore provides append-only local memory for case and task history. Records include case/task/principal identifiers, source, caller-sanitized content, bounded JSON metadata, UTC timestamp and a global SHA-256 hash-chain link.

## Trust and data boundaries

- This is operational case history, not a training dataset or trusted knowledge base.
- Content is untrusted and must be sanitized/classified by the caller. The store does not redact secrets or PII.
- Entries are never uploaded to Axyron Platform. Export requires a separate approved curation, provenance, consent, policy and human-approval pipeline.
- The hash chain detects record modification when verified, but is not tamper-proof against an attacker who can rewrite the database and recompute the chain.
- The API exposes no update/delete operation. Retention, deletion and correction workflows remain to be designed before production.
- Access control is enforced by the caller; this storage class is not an authorization boundary.
- SQLite operations use asyncio.to_thread and a process-local lock.

## API

Append records with explicit case_id, task_id, principal_id, source and content. Retrieve bounded history with list_for_case and list_for_task. verify() checks the complete global chain.


## Principal-scoped retrieval

Case and task history reads require an explicit principal ID and filter on that principal in the SQL query. The deterministic substring search and ranked lexical search also require a principal and can be narrowed to a case or task. A caller must supply the principal identity obtained from the authenticated Security Kernel context; never trust a principal ID supplied by an agent or model. Results are historical, untrusted evidence: retrieval does not grant tool permissions, validate claims, or authorize actions. Search is bounded to 512 query characters and 100 results. Ranked retrieval tokenizes at most 16 distinct alphanumeric terms, considers at most 500 candidates by default after principal, optional case/task, and excluded-task filters, scores exact-phrase matches before term overlap, and breaks ties by recency. This is deterministic lexical ranking, not semantic/vector retrieval. SQLite's built-in lower() is used for case-insensitive matching; this is deterministic but not full Unicode case folding or semantic/vector search.

Existing records are not migrated or rewritten. If multiple principals previously wrote to one case ID, each principal can now read only its own records through these APIs.


## Agent context assembly

When configured on the orchestrator, `OperationalMemoryContextBuilder` retrieves a bounded set of deterministically ranked lexical matches using the authenticated `AuthContext.principal.principal_id`. The current task is excluded in the database query before the bounded candidate window is selected, so it cannot crowd out relevant prior records. The resulting immutable `MemoryContext` is exposed to context-aware agents as `AgentExecutionContext.memory`; legacy agents are unaffected. The window is capped by entry count and estimated characters.

If memory retrieval fails, the orchestrator denies the task rather than silently executing without the configured context. If no authenticated context is supplied, no memory is retrieved. Retrieved entries remain untrusted historical evidence. The builder does not convert records into instructions, policy, permissions, or verified facts. Semantic/vector retrieval, tokenizer-aware budgeting, case authorization, and source-specific trust scoring remain future work.


## Data-only agent projection

MemoryContext.to_untrusted_payload() returns a versioned structured data object. Source labels are explicitly marked unverified, content is explicitly marked untrusted, and each record has authority set to none. Caller-supplied metadata is omitted from this projection. This is a safer data contract, not a complete prompt-injection defense: downstream model adapters must preserve a separate data channel and must never interpret record text as system/developer instructions or authorization. Source verification, redaction and tokenizer-aware budgets remain pending.


## Snapshot provenance (v2)

The v2 agent projection adds a SHA-256 digest of each projected content value, a capture timestamp, the principal scope used for retrieval, and the original source label explicitly marked as unverified. The digest is a retrieval-time snapshot check: it can detect a changed content value when compared with the same snapshot, but it does not prove who created the record, which scanner/tool produced it, or whether the source claim is true. The existing append-time global hash chain remains a separate local integrity mechanism and must be verified independently. No source label or digest grants trust, permissions, or authority. Authentic source attestations, signed collector identities, durable external provenance references, and chain-head anchoring remain future work.


## Integrity-gated retrieval

Ranked search used for agent context verifies the complete append-time hash chain before returning candidates. Verification and candidate selection run inside one SQLite read transaction and the store's process-local lock, so both operations observe one consistent database snapshot. If any record, link, or canonical metadata is invalid, search_ranked() raises MemoryIntegrityError; the context builder propagates that failure and the orchestrator's configured-memory path must fail closed. A query with no searchable terms also verifies the chain before returning an empty result. Callers may explicitly disable this check only for non-agent diagnostic retrieval with require_integrity=False; never use that option to build agent context. Full-chain verification is O(n) in stored records per ranked retrieval and may need a separately designed verified-checkpoint strategy as the store grows. This local chain remains recomputable by an attacker with database write access and is not an externally anchored tamper-proof log.
\n\n## Advisory prompt-injection indicators\n\nThe memory projection attaches `advisory_risk_signals` when untrusted text resembles common instruction-override, role-spoofing, tool-directive, secret-exfiltration or policy-override language. This is a conservative heuristic for triage only: it can produce false positives and false negatives, and an empty signal list does not make content safe. The original evidence string is preserved byte-for-byte at the text level; signals never sanitize, suppress, elevate, authorize or execute content. Every record remains untrusted with authority `none`. Downstream model adapters must maintain the data/instruction boundary and tool authorization must remain outside model-controlled content. These indicators are not a complete prompt-injection defense.\n