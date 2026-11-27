from __future__ import annotations
import hashlib, re
from datetime import datetime, timezone
from core.data_curation.models import CuratedRecord, DataCategory, ApprovalState

_SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|password|secret|token|credential)\s*[:=]\s*\S+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----"),
]
_PII_PATTERNS = [
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
]


def sanitize_content(content: str) -> str:
    out = content
    for p in _SECRET_PATTERNS + _PII_PATTERNS:
        out = p.sub("[REDACTED]", out)
    return out


def build_curated_record(*, record_id: str, category: DataCategory, content: str, source: str,
                         provenance: str, license: str, classification: str, tenant: str | None,
                         labels: tuple[str, ...] = (), confidence: float = 0.0) -> CuratedRecord:
    if classification.lower() in {"secret", "raw", "untrusted"}:
        raise ValueError("classification not eligible for training export")
    sanitized = sanitize_content(content)
    digest = hashlib.sha256(sanitized.encode("utf-8")).hexdigest()
    return CuratedRecord(
        record_id=record_id, category=category, content=sanitized, source=source,
        provenance=provenance, license=license, classification=classification,
        tenant=tenant, created_at=datetime.now(timezone.utc), content_sha256=digest,
        approval=ApprovalState.PENDING, labels=labels, confidence=confidence,
    )


def approve_for_export(record: CuratedRecord, *, approved: bool, reviewer: str) -> CuratedRecord:
    if not reviewer or not reviewer.strip():
        raise ValueError("reviewer required")
    state = ApprovalState.APPROVED if approved else ApprovalState.REJECTED
    return CuratedRecord(**{**record.__dict__, "approval": state})
