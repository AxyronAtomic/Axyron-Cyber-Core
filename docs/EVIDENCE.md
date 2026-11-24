# Evidence staging and trust boundaries

## Current implementation

The initial `InMemoryEvidenceStore` stages immutable byte evidence in process memory. Every record is bound by a SHA-256 envelope digest to its evidence ID, task ID, principal ID, evidence kind, content digest and size, capture timestamp, claimed source label, classification and media type. Changing any bound field invalidates the digest.

Reads require both the task ID and principal ID. The classification vocabulary is `unclassified`, `public`, `internal`, `confidential` and `restricted`; newly submitted evidence defaults to `unclassified`. A caller must not infer that evidence is safe to disclose or export merely because a classification was supplied.

## Explicit non-guarantees

- `source_label_unverified` is caller-provided descriptive text, not a collector identity.
- `origin_verified` is always false. No signature, trusted key registry or collector attestation exists yet.
- A SHA-256 envelope detects accidental or unauthorized field changes when the expected digest is retained; it does not prove who collected the evidence or prevent an attacker who can rewrite both record and digest.
- The store is process-local and non-durable. It is not a production evidence archive.
- Classification is a label, not an access-control decision, redaction, consent, license or export approval.
- Evidence bytes are not automatically sanitized, uploaded, used for retrieval or submitted for model training.

## Required next controls

Before production use, add durable encrypted storage, OS-protected key management, authenticated collector identities, signed attestations, per-record authorization, retention/deletion controls, secret and PII scanning/redaction, immutable external audit anchoring, and a human-approved export pipeline. Any collector signature must bind the exact task, principal, target/scope, tool identity/version/digest, capture time and content digest.
