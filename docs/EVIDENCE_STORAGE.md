# Evidence Storage

## Components

- `core.audit.evidence.SQLiteEvidenceStore` stores content-addressed blobs and owner-scoped metadata in a local SQLite database.
- `core.audit.evidence.AuthorizedEvidenceStoreTool` exposes case-scoped `store`, `get`, and `list` operations.
- `AuthorizedToolExecutor` recognizes handlers implementing `execute_authorized(invocation, arguments)` and passes the trusted invocation only after normal authorization succeeds.
- `build_tool_specs(evidence_handler=adapter)` injects the adapter into the evidence tool definition. Without an injected adapter, `h_evidence_store` remains unavailable.

## Required wiring

Construct one `SQLiteEvidenceStore` using an application-controlled state directory. Construct an `AuthorizedEvidenceStoreTool` with that store and the application's audit trail. Pass the adapter to `build_tool_specs(evidence_handler=adapter)` and ensure the resulting handler is registered in the same `ToolRegistry` used by `AuthorizedToolExecutor`.

Never accept `owner` or `principal_id` from tool arguments. The adapter derives the owner from `invocation.auth_context.principal.principal_id`, and requires a trusted task ID and case ID. Evidence IDs are namespaced under the case. The tool accepts base64 content and the store enforces its configured maximum blob size.

An audit request event is appended before evidence access. If audit append fails, the operation is stopped before the evidence store is touched. The audit event contains identifiers and operation metadata, not evidence bytes.

## Security limits

SHA-256 verification detects content corruption when blobs are read. It does not make local storage immutable against an administrator who can rewrite both blobs and SQLite metadata. The SQLite audit hash chain is also not externally anchored. Do not describe this as WORM, independently witnessed, or forensic-grade immutable storage.

Production deployment still needs independently controlled signed checkpoints or immutable remote storage, retention policy, backup/restore validation, and an explicit lifecycle for evidence deletion and legal holds.

Tests added for owner derivation, case scoping, missing identity/task rejection, audit failure behavior, immutability, and blob corruption. They have not been executed as part of this change.