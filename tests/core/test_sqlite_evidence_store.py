from __future__ import annotations

import pytest

from core.evidence.store import EvidenceClassification
from core.evidence.sqlite_store import SQLiteEvidenceStore


def test_sqlite_evidence_survives_reopen_and_preserves_scope(tmp_path):
    path = tmp_path / "evidence.db"
    store = SQLiteEvidenceStore(path)
    record = store.append(
        "task-1", "principal-1", "assessment.evidence", b"proof",
        source_label="scanner", classification=EvidenceClassification.INTERNAL,
        media_type="application/octet-stream",
    )
    assert store.verify()
    store.close()

    reopened = SQLiteEvidenceStore(path)
    records = reopened.list_for_task("task-1", principal_id="principal-1")
    assert len(records) == 1
    assert records[0] == record
    assert reopened.list_for_task("task-1", principal_id="principal-2") == ()
    assert reopened.verify()
    reopened.close()


def test_sqlite_evidence_rejects_invalid_and_oversized_payloads(tmp_path):
    store = SQLiteEvidenceStore(tmp_path / "evidence.db")
    with pytest.raises(TypeError):
        store.append("task", "principal", "kind", "not-bytes")
    with pytest.raises(ValueError):
        store.append("task", "principal", "kind", b"x" * (1024 * 1024 + 1))
    store.close()


def test_sqlite_evidence_fails_closed_after_close(tmp_path):
    store = SQLiteEvidenceStore(tmp_path / "evidence.db")
    store.close()
    with pytest.raises(RuntimeError):
        store.verify()


def test_sqlite_evidence_append_is_idempotent_for_stable_id(tmp_path):
    path = tmp_path / "evidence.db"
    store = SQLiteEvidenceStore(path)
    first = store.append(
        "task-1", "principal-1", "assessment.evidence", b"proof",
        source_label="scanner", classification=EvidenceClassification.INTERNAL,
        media_type="application/json", evidence_id="delivery-001",
    )
    retry = store.append(
        "task-1", "principal-1", "assessment.evidence", b"proof",
        source_label="scanner", classification=EvidenceClassification.INTERNAL,
        media_type="application/json", evidence_id="delivery-001",
    )
    assert retry == first
    assert len(store.list_for_task("task-1", principal_id="principal-1")) == 1
    with pytest.raises(ValueError):
        store.append(
            "task-1", "principal-1", "assessment.evidence", b"changed",
            source_label="scanner", classification=EvidenceClassification.INTERNAL,
            media_type="application/json", evidence_id="delivery-001",
        )
    store.close()
