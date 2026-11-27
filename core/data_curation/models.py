from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timezone


class DataCategory(str, Enum):
    SANITIZED_FINDING = "sanitized_finding"
    ANALYST_CORRECTION = "analyst_correction"
    INCIDENT_SUMMARY = "incident_summary"
    DETECTION = "detection"
    FALSE_POSITIVE = "false_positive"
    TOOL_RESULT = "tool_result"
    LABELED_EXAMPLE = "labeled_example"


class ApprovalState(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


@dataclass(frozen=True)
class CuratedRecord:
    record_id: str
    category: DataCategory
    content: str
    source: str
    provenance: str
    license: str
    classification: str
    tenant: str | None
    created_at: datetime
    content_sha256: str
    approval: ApprovalState = ApprovalState.PENDING
    labels: tuple[str, ...] = ()
    confidence: float = 0.0
