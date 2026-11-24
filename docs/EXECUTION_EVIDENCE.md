# Execution evidence receipts

A successful authorized tool dispatch can produce a `ToolExecutionReceipt`.
The receipt binds the task and principal scope, agent manifest digest, registered
tool version and handler digest, action/resource, execution timestamps, and a
SHA-256 digest and byte count of the returned output.

## Storage

- `InMemoryExecutionReceiptStore` is process-local and is intended for tests or
  short-lived workflows.
- `SQLiteExecutionReceiptStore` stores receipts durably in a local SQLite
  database, uses WAL and FULL synchronous mode, rejects duplicate receipt IDs,
  indexes task/principal scope, and verifies both SQLite integrity and each
  canonical receipt digest. The database file is restricted to mode 0600 where
  the operating system permits it.
- Both stores expose principal-scoped `list_for_task` and `verify` methods.
  The SQLite store is synchronous; callers on an asyncio event loop should
  dispatch its operations through a worker thread.

## Trust boundary and operational cautions

A receipt proves only what this process recorded. It is not a signed attestation,
does not independently authenticate the supplied task/principal identity, and
does not prove the tool's source or the truth of its output. `origin_verified`
therefore remains false. A local actor able to rewrite the database and recompute
hashes can forge the journal; production tamper evidence needs an independently
protected signing key, external append-only anchoring, and authenticated
invocation context.

Receipt persistence occurs after the handler returns. If the handler performed
a side effect and receipt serialization or database persistence then fails, the
caller can receive an error even though the action happened. Do not blindly retry
such an operation. A production executor needs durable intent records, idempotency
keys, and explicit indeterminate-outcome recovery before automatic retry.

Tool output is bounded to 1 MiB before receipt construction. This limit is a
digest-capture bound, not a complete output-sanitization or secret-redaction
pipeline. Treat tool output as untrusted and potentially sensitive.
