# Evidence staging, durable storage and trust boundaries

## Implementations

- `InMemoryEvidenceStore`: process-local staging for tests and development. Data is lost when the process exits.
- `SQLiteEvidenceStore`: local durable storage in `core/evidence/sqlite_store.py`. It uses SQLite WAL, FULL synchronous commits, task/principal-scoped reads, a 1 MiB per-record limit and best-effort database-file mode 0600. `verify()` checks SQLite integrity and each record's canonical SHA-256 envelope digest.

## Integrity and trust

Each record binds its evidence ID, task ID, principal ID, kind, content digest and size, timestamp, claimed source label, classification, media type and trust flag. Changing a bound field invalidates the canonical digest. Both evidence-store implementations accept an optional caller-stable `evidence_id`: repeating the same ID and immutable payload returns the original record, while reusing the ID with a different task, principal, kind, bytes or metadata is rejected. This provides an idempotent sink primitive; it does not itself coordinate the SOC outbox.

The source label is caller-provided and explicitly unverified. `origin_verified` remains false; no collector signature or attestation is implemented. SHA-256 detects changes relative to the stored envelope but does not authenticate the collector or prevent a privileged attacker from rewriting the database and recomputing hashes.

Classification values are `unclassified`, `public`, `internal`, `confidential` and `restricted`. Classification is metadata, not authorization, redaction, consent, license or export approval.

## Operational example

```python
from core.evidence.sqlite_store import SQLiteEvidenceStore

store = SQLiteEvidenceStore("state/evidence.sqlite3")
try:
    record = store.append(
        task_id="assessment-123",
        principal_id="operator-456",
        kind="vulnerability.assessment.evidence",
        content=b'{"cve_id":"CVE-2026-1234"}',
        source_label="vulnerability-assessment",
        media_type="application/json",
    )
    assert store.verify()
finally:
    store.close()
```

## Explicit limitations

- SQLite persistence is not encryption. Mode 0600 is best-effort and does not replace OS-protected key management.
- Evidence bytes are not automatically sanitized, uploaded, retrieved or submitted for model training.
- The evidence and SOC case stores are separate SQLite databases and do not share a distributed transaction. Assessment findings are now staged in the SOC outbox before evidence append; deterministic evidence IDs and the SOC fingerprint claim allow drain_pending() to recover interrupted deliveries without duplicating evidence or findings. A failed SOC write can leave evidence present while its outbox intent remains pending until recovery is invoked. This is durable at-least-once recovery, not cross-database atomicity or exactly-once delivery.
- Orphan reconciliation, coordinated backup/restore, retention/deletion controls and external tamper anchoring are not implemented.
- Tests have been authored but not executed in the target environment.

## Production work remaining

Add encrypted-at-rest storage and OS-protected keys, authenticated collector identities and signed attestations, per-record authorization, secret/PII scanning and redaction, retention/deletion controls, immutable external audit anchoring, coordinated backup/restore and human-approved export.
