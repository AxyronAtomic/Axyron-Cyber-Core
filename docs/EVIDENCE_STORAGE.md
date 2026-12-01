# Evidence Storage

## Production wiring

The catalog uses the canonical `core.evidence.SQLiteEvidenceStore` implementation. The authenticated adapter is `core.evidence.tool.AuthorizedEvidenceTool`.

- `LocalSecurityRuntime.submit_catalog_task` opens the per-user `evidence.sqlite3` database under the OS-native Axyron Core state directory.
- The same runtime's audit trail is injected into the adapter.
- `wire_catalog` passes the adapter to `ToolCatalogRegistry`, which injects it into the `evidence_store` ToolSpec.
- `AuthorizedToolExecutor` invokes `execute_authorized(invocation, arguments)` only after Platform grant checks and Security Kernel authorization.
- The store binds each record to the executor-provided task ID and authenticated principal ID. Case IDs are namespaced in the record kind; they are not accepted as owner or task identity.
- The local API's explicit catalog composition uses the same persistent evidence store and closes it during shutdown.

## Supported operations

`store`, `get`, and `list` are supported. Evidence content is accepted as strict base64 with a 1 MiB limit. Listing is database-filtered by principal, task, and case before a 50-record response cap; the response reports whether more records exist. Individual retrieval uses an indexed evidence ID lookup. Records carry a classification label and an explicitly unverified source label. `origin_verified` remains false; a source label or local digest is not proof of origin.

The adapter requires the principal in `auth_context` to match `ToolInvocation.principal_id`, requires an enabled principal and a task ID, and rejects direct calls without executor context. It appends an audit request before touching evidence storage. Audit failure therefore prevents a write or read.

`evidence_store` is classified as `mutating`, because it can persist data. Consequently, Platform grants must use `controlled_write`, and the Security Kernel requires human approval for this tool. This is intentionally conservative: even read/list actions currently share the same tool-level risk classification.

## Integrity limits

SQLite records include a canonical SHA-256 digest over content and task/principal/provenance metadata. Reads verify the digest. This detects corruption relative to the stored envelope but does not provide a cryptographic signature, external timestamp, WORM guarantee, or independent chain of custody.

An administrator who controls the host and database can rewrite both content and metadata. Production forensic assurance still requires independently controlled signed checkpoints or immutable remote storage, retention policy, backup/restore validation, and an explicit legal-hold/deletion lifecycle.

Tests cover principal/task/case isolation, authentication mismatch, audit failure, adapter registration, schema wiring, and conservative risk classification. They have not been executed as part of this change.