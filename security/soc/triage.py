"""Normalize untrusted agent findings and route them into scoped SOC cases.

This is an ingestion/triage primitive, not an alert source or an automated
response engine. It never executes containment actions or closes cases.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any

from .cases import CaseStatus, SOCCase, SecurityFinding, Severity, SQLiteSOCCaseStore


_SEVERITY_RANK = {
    Severity.INFORMATIONAL: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
_ACTIVE_STATUSES = (CaseStatus.OPEN, CaseStatus.INVESTIGATING, CaseStatus.CONTAINED)
_ALLOWED_FINDING_FIELDS = {
    "title", "description", "severity", "confidence", "asset", "category",
    "evidence_ids", "receipt_ids",
}


@dataclass(frozen=True, slots=True)
class NormalizedFinding:
    title: str
    description: str
    severity: Severity
    confidence: float
    asset: str
    category: str
    evidence_ids: tuple[str, ...]
    receipt_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class IngestionSummary:
    task_id: str
    principal_id: str
    agent_id: str
    cases_created: int
    findings_created: int
    duplicates_suppressed: int
    case_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]


def _text(value: Any, name: str, limit: int, *, required: bool = True) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be text")
    value = re.sub(r"\s+", " ", value).strip()
    if required and not value:
        raise ValueError(f"{name} must not be empty")
    if len(value) > limit:
        raise ValueError(f"{name} exceeds {limit} characters")
    if any(ord(ch) < 32 for ch in value):
        raise ValueError(f"{name} contains control characters")
    return value


def _references(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise TypeError(f"{name} must be a sequence of identifiers")
    if len(value) > 64:
        raise ValueError(f"{name} may contain at most 64 identifiers")
    result = tuple(_text(item, name, 128) for item in value)
    if len(set(result)) != len(result):
        raise ValueError(f"{name} must not contain duplicates")
    return result


def _normalize(item: Any) -> NormalizedFinding:
    if not isinstance(item, Mapping):
        raise TypeError("each finding must be an object")
    unknown = set(item) - _ALLOWED_FINDING_FIELDS
    if unknown:
        raise ValueError(f"unsupported finding fields: {', '.join(sorted(unknown))}")
    try:
        severity = Severity(_text(item.get("severity"), "severity", 16).lower())
    except ValueError as exc:
        raise ValueError("severity must be informational, low, medium, high or critical") from exc
    confidence = item.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise ValueError("confidence must be a finite number between 0 and 1")
    try:
        confidence = float(confidence)
    except (OverflowError, ValueError) as exc:
        raise ValueError("confidence must be a finite number between 0 and 1") from exc
    if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
        raise ValueError("confidence must be a finite number between 0 and 1")
    return NormalizedFinding(
        title=_text(item.get("title"), "title", 240),
        description=_text(item.get("description", ""), "description", 12000, required=False),
        severity=severity,
        confidence=float(confidence),
        asset=_text(item.get("asset", "unassigned"), "asset", 128),
        category=_text(item.get("category", "general"), "category", 48).lower(),
        evidence_ids=_references(item.get("evidence_ids", ()), "evidence_ids"),
        receipt_ids=_references(item.get("receipt_ids", ()), "receipt_ids"),
    )


def _fingerprint(finding: NormalizedFinding) -> str:
    body = {
        "title": finding.title.casefold(),
        "description": finding.description.casefold(),
        "severity": finding.severity.value,
        "confidence": finding.confidence,
        "asset": finding.asset.casefold(),
        "category": finding.category,
        "evidence_ids": sorted(finding.evidence_ids),
        "receipt_ids": sorted(finding.receipt_ids),
    }
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256(b"axyron-soc-ingestion-v1\0" + encoded.encode("utf-8")).hexdigest()


class SOCTriageEngine:
    """Validate, group, deduplicate and persist one agent result.

    principal_id must come from the authenticated local security boundary. The
    task's requested_by field and all agent-supplied identity fields are ignored.
    """

    def __init__(self, case_store: SQLiteSOCCaseStore) -> None:
        if not isinstance(case_store, SQLiteSOCCaseStore):
            raise TypeError("case_store must be a SQLiteSOCCaseStore")
        self._store = case_store

    def _validate_references(self, task_id: str, principal_id: str,
                             findings: tuple[NormalizedFinding, ...]) -> None:
        evidence_ids = {value for item in findings for value in item.evidence_ids}
        receipt_ids = {value for item in findings for value in item.receipt_ids}
        if evidence_ids:
            store = self._store.evidence_store
            if store is None or not store.verify():
                raise RuntimeError("evidence store is unavailable or failed integrity verification")
            available = {x.evidence_id for x in store.list_for_task(
                task_id, principal_id=principal_id
            )}
            if not evidence_ids.issubset(available):
                raise PermissionError("one or more evidence references are outside this task/principal")
        if receipt_ids:
            store = self._store.receipt_store
            if store is None or not store.verify():
                raise RuntimeError("receipt store is unavailable or failed integrity verification")
            available = {x.receipt_id for x in store.list_for_task(
                task_id, principal_id=principal_id
            )}
            if not receipt_ids.issubset(available):
                raise PermissionError("one or more receipt references are outside this task/principal")

    @staticmethod
    def _case_title(category: str, asset: str) -> str:
        return f"{category}: {asset}"[:240]

    def ingest(self, *, task_id: str, principal_id: str, agent_id: str,
               output: Mapping[str, Any]) -> IngestionSummary:
        task_id = _text(task_id, "task_id", 256)
        principal_id = _text(principal_id, "principal_id", 256)
        agent_id = _text(agent_id, "agent_id", 128)
        if not isinstance(output, Mapping):
            raise TypeError("agent output must be an object")
        if set(output) != {"findings"}:
            raise ValueError("agent output must contain only the findings field")
        raw_findings = output["findings"]
        if isinstance(raw_findings, (str, bytes)) or not isinstance(raw_findings, Sequence):
            raise TypeError("findings must be a sequence")
        if len(raw_findings) > 500:
            raise ValueError("a single ingestion batch may contain at most 500 findings")

        # Validate the entire batch and every referenced artifact before writing.
        normalized = tuple(_normalize(item) for item in raw_findings)
        self._validate_references(task_id, principal_id, normalized)

        groups: dict[tuple[str, str], list[NormalizedFinding]] = {}
        for item in normalized:
            groups.setdefault((item.category, item.asset), []).append(item)

        with self._store.transaction():
            existing_cases = self._store.list_cases(
                principal_id=principal_id, statuses=_ACTIVE_STATUSES, limit=500
            )
            if len(existing_cases) == 500:
                raise RuntimeError("active case scan reached its safety limit; refusing partial deduplication")
            created_cases = 0
            created_findings = 0
            duplicates = 0
            case_ids: list[str] = []
            finding_ids: list[str] = []
    
            for (category, asset), group in groups.items():
                case_title = self._case_title(category, asset)
                case = next((candidate for candidate in existing_cases
                             if candidate.task_id == task_id and candidate.title == case_title), None)
                if case is None:
                    highest = max(group, key=lambda x: _SEVERITY_RANK[x.severity])
                    case = self._store.create_case(
                        task_id=task_id, principal_id=principal_id,
                        title=case_title,
                        description=f"Agent triage group from {agent_id}; asset and category are untrusted observations.",
                        severity=highest.severity,
                    )
                    existing_cases = (case,) + existing_cases
                    created_cases += 1
                case_ids.append(case.case_id)
    
                prior = self._store.list_findings(case_id=case.case_id, principal_id=principal_id, limit=1000)
                prior_fingerprints = {
                    _fingerprint(NormalizedFinding(
                        title=finding.title, description=finding.description,
                        severity=finding.severity, confidence=finding.confidence,
                        asset=asset, category=category,
                        evidence_ids=finding.evidence_ids, receipt_ids=finding.receipt_ids,
                    ))
                    for finding in prior
                }
                if len(prior) == 1000:
                    raise RuntimeError("finding scan reached its safety limit; refusing partial deduplication")
                for prior_fingerprint in prior_fingerprints:
                    self._store.claim_fingerprint(
                        task_id=task_id, principal_id=principal_id,
                        fingerprint=prior_fingerprint,
                    )
    
                for item in group:
                    fingerprint = _fingerprint(item)
                    if not self._store.claim_fingerprint(
                        task_id=task_id, principal_id=principal_id,
                        fingerprint=fingerprint,
                    ):
                        duplicates += 1
                        continue
                    finding = self._store.add_finding(
                        case_id=case.case_id, task_id=task_id, principal_id=principal_id,
                        title=item.title, description=item.description,
                        severity=item.severity, confidence=item.confidence,
                        evidence_ids=item.evidence_ids, receipt_ids=item.receipt_ids,
                    )
                    finding_ids.append(finding.finding_id)
                    created_findings += 1
    
            return IngestionSummary(
            task_id, principal_id, agent_id, created_cases, created_findings,
            duplicates, tuple(dict.fromkeys(case_ids)), tuple(finding_ids),
        )
