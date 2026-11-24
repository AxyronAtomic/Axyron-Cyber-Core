"""Deterministic, explainable SOC case prioritization for analyst queues.

Scores are workflow aids, not probabilities that a finding is true and not
authorization to execute a response action.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from .cases import CaseStatus, Severity, SQLiteSOCCaseStore


_SEVERITY_RANK = {
    Severity.INFORMATIONAL: 0, Severity.LOW: 1, Severity.MEDIUM: 2,
    Severity.HIGH: 3, Severity.CRITICAL: 4,
}
_FRESHNESS_WINDOW_HOURS = 72.0
_CORROBORATION_SATURATION = 5


@dataclass(frozen=True, slots=True)
class PrioritizedCase:
    case_id: str
    task_id: str
    title: str
    status: CaseStatus
    severity: Severity
    score: int
    priority: str
    finding_count: int
    max_confidence: float
    age_hours: float
    factors: tuple[tuple[str, float], ...]
    updated_at: datetime


def _priority(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def build_priority_queue(*, store: SQLiteSOCCaseStore, principal_id: str,
                         statuses=None, limit: int = 100,
                         now: datetime | None = None) -> tuple[PrioritizedCase, ...]:
    """Rank cases in one principal scope; all inputs and scoring are bounded."""
    if not isinstance(store, SQLiteSOCCaseStore):
        raise TypeError("store must be a SQLiteSOCCaseStore")
    if not isinstance(principal_id, str) or not principal_id.strip() or len(principal_id) > 256:
        raise ValueError("principal_id must be non-empty text of at most 256 characters")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
        raise ValueError("limit must be an integer between 1 and 500")
    if now is None:
        now = datetime.now(timezone.utc)
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    cases = store.list_cases(principal_id=principal_id, statuses=statuses, limit=limit)
    ranked = []
    for case in cases:
        findings = store.list_findings(case_id=case.case_id, principal_id=principal_id, limit=1000)
        if len(findings) == 1000:
            raise RuntimeError("finding limit reached; refusing an incomplete priority score")
        effective = max((case.severity, *(f.severity for f in findings)),
                        key=lambda value: _SEVERITY_RANK[value])
        severity_factor = _SEVERITY_RANK[effective] / 4.0
        confidence_factor = max((f.confidence for f in findings), default=0.0)
        age_hours = max(0.0, (now - case.updated_at).total_seconds() / 3600.0)
        freshness_factor = max(0.0, 1.0 - age_hours / _FRESHNESS_WINDOW_HOURS)
        corroboration_factor = min(len(findings) / _CORROBORATION_SATURATION, 1.0)
        score = round(100.0 * (
            0.45 * severity_factor + 0.25 * confidence_factor
            + 0.15 * freshness_factor + 0.15 * corroboration_factor
        ))
        factors = (
            ("severity", round(severity_factor, 4)),
            ("confidence", round(confidence_factor, 4)),
            ("freshness", round(freshness_factor, 4)),
            ("corroboration", round(corroboration_factor, 4)),
        )
        ranked.append(PrioritizedCase(
            case.case_id, case.task_id, case.title, case.status, effective,
            score, _priority(score), len(findings), confidence_factor,
            round(age_hours, 3), factors, case.updated_at,
        ))
    ranked.sort(key=lambda item: (-item.score, -item.updated_at.timestamp(), item.case_id))
    return tuple(ranked)
