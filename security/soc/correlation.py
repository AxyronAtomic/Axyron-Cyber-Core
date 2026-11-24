"""Read-only, principal-scoped correlation of SOC findings across tasks.

Correlation is an analyst aid, not proof that observations share a root cause.
It is derived from durable cases/findings and never merges cases or authorizes
response actions.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
import re

from .cases import SecurityFinding, Severity, SQLiteSOCCaseStore


_SEVERITY_RANK = {
    Severity.INFORMATIONAL: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True, slots=True)
class AlertCorrelation:
    principal_id: str
    fingerprint: str
    category: str
    asset: str
    title: str
    severity: Severity
    occurrence_count: int
    task_ids: tuple[str, ...]
    case_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime


def _identity(finding: SecurityFinding, case_title: str) -> tuple[str, str, str]:
    category, separator, asset = case_title.partition(": ")
    if not separator:
        category, asset = "general", case_title
    normalized = {
        "category": re.sub(r"\s+", " ", category).strip().casefold(),
        "asset": re.sub(r"\s+", " ", asset).strip().casefold(),
        "title": re.sub(r"\s+", " ", finding.title).strip().casefold(),
        "description": re.sub(r"\s+", " ", finding.description).strip().casefold(),
    }
    encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    fingerprint = sha256(b"axyron-soc-cross-task-correlation-v1\0" + encoded.encode("utf-8")).hexdigest()
    return fingerprint, category, asset


def correlate_alerts(
    store: SQLiteSOCCaseStore,
    *,
    principal_id: str,
    limit: int = 100,
) -> tuple[AlertCorrelation, ...]:
    """Group matching findings for one principal across independent tasks.

    Confidence, severity and evidence/receipt IDs are excluded from identity:
    those attributes can legitimately change between observations. The cluster
    reports the highest observed severity while retaining every original finding.
    """
    if not isinstance(store, SQLiteSOCCaseStore):
        raise TypeError("store must be a SQLiteSOCCaseStore")
    if not isinstance(principal_id, str) or not principal_id.strip() or len(principal_id) > 256:
        raise ValueError("principal_id must be non-empty text of at most 256 characters")
    principal_id = principal_id.strip()
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
        raise ValueError("limit must be an integer between 1 and 500")

    cases = store.list_cases(principal_id=principal_id, limit=500)
    if len(cases) == 500:
        raise RuntimeError("case scan reached its safety cap; correlation may be incomplete")

    grouped: dict[str, dict] = {}
    for case in cases:
        findings = store.list_findings(
            case_id=case.case_id, principal_id=principal_id, limit=1000
        )
        if len(findings) == 1000:
            raise RuntimeError("finding scan reached its safety cap; correlation may be incomplete")
        for finding in findings:
            fingerprint, category, asset = _identity(finding, case.title)
            entry = grouped.get(fingerprint)
            if entry is None:
                entry = {
                    "category": category,
                    "asset": asset,
                    "title": finding.title,
                    "severity": finding.severity,
                    "findings": [],
                    "tasks": set(),
                    "cases": set(),
                    "times": [],
                }
                grouped[fingerprint] = entry
            if _SEVERITY_RANK[finding.severity] > _SEVERITY_RANK[entry["severity"]]:
                entry["severity"] = finding.severity
            entry["findings"].append(finding.finding_id)
            entry["tasks"].add(finding.task_id)
            entry["cases"].add(finding.case_id)
            entry["times"].append(finding.created_at)

    results = []
    for fingerprint, entry in grouped.items():
        times = entry["times"]
        results.append(AlertCorrelation(
            principal_id=principal_id,
            fingerprint=fingerprint,
            category=entry["category"],
            asset=entry["asset"],
            title=entry["title"],
            severity=entry["severity"],
            occurrence_count=len(entry["findings"]),
            task_ids=tuple(sorted(entry["tasks"])),
            case_ids=tuple(sorted(entry["cases"])),
            finding_ids=tuple(sorted(entry["findings"])),
            first_seen=min(times),
            last_seen=max(times),
        ))
    results.sort(key=lambda item: (
        -_SEVERITY_RANK[item.severity],
        -item.occurrence_count,
        item.fingerprint,
    ))
    return tuple(results[:limit])
