from __future__ import annotations

import pytest

from core.evidence.store import (
    EvidenceClassification, InMemoryEvidenceStore,
)


def test_in_memory_evidence_append_is_idempotent_for_stable_id():
    store = InMemoryEvidenceStore()
    first = store.append(
        "task-1", "principal-1", "assessment.evidence", b"proof",
        source_label="scanner", classification=EvidenceClassification.INTERNAL,
        media_type="application/json", evidence_id="stable-evidence-1",
    )
    retry = store.append(
        "task-1", "principal-1", "assessment.evidence", b"proof",
        source_label="scanner", classification=EvidenceClassification.INTERNAL,
        media_type="application/json", evidence_id="stable-evidence-1",
    )
    assert retry == first
    assert len(store.list_for_task("task-1", principal_id="principal-1")) == 1
    with pytest.raises(ValueError):
        store.append(
            "task-1", "principal-1", "assessment.evidence", b"changed",
            source_label="scanner", classification=EvidenceClassification.INTERNAL,
            media_type="application/json", evidence_id="stable-evidence-1",
        )
    assert store.verify()
