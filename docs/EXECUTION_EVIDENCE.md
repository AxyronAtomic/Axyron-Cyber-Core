# Authorized tool execution evidence

## What is recorded

When an AuthorizedToolExecutor is configured with an ExecutionReceiptStore, each successful handler dispatch produces a receipt containing the task and principal supplied by the trusted local caller; agent ID and canonical manifest digest; registered tool ID, version and handler digest; authorized action and exact resource; start/completion timestamps; and SHA-256 plus byte length of the bounded result representation.

The receipt is created inside the registry's guarded dispatch operation, after the Security Kernel allows the invocation and after the handler returns successfully. A denied invocation never produces a success receipt. Reads require both task ID and principal ID.

Outputs are represented only by a digest and byte length. Bytes and UTF-8 strings are hashed directly; other outputs must be finite JSON-serializable values. The representation is capped at 1 MiB.

## Trust limits

- Task ID and principal ID are supplied by the local caller; this does not independently authenticate them.
- The receipt is a local process record, not a signed attestation. origin_verified is always false.
- A digest detects changes only while a trusted copy of the expected digest is retained; an attacker able to rewrite both receipt and digest can recompute it.
- The initial store is in-memory and non-durable.
- A handler may have side effects before receipt serialization/storage fails. Treat post-dispatch receipt failure as an indeterminate evidence outcome; do not blindly retry the tool.
- This does not replace the Security Kernel audit trail or prove that an external system performed the reported action.

Production work still required: authenticated invocation context, durable encrypted journal, signed build/collector provenance, audit-event correlation IDs, recovery semantics for post-dispatch failures, and independent tamper anchoring.
