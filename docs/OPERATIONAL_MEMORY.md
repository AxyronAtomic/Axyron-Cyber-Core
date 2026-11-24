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

Case and task history reads require an explicit principal ID and filter on that principal in the SQL query. The deterministic substring search also requires a principal and can be narrowed to a case or task. A caller must supply the principal identity obtained from the authenticated Security Kernel context; never trust a principal ID supplied by an agent or model. Results are historical, untrusted evidence: retrieval does not grant tool permissions, validate claims, or authorize actions. Search is bounded to 512 query characters and 100 results. SQLite's built-in lower() is used for case-insensitive matching; this is deterministic but not full Unicode case folding or semantic/vector search.

Existing records are not migrated or rewritten. If multiple principals previously wrote to one case ID, each principal can now read only its own records through these APIs.
