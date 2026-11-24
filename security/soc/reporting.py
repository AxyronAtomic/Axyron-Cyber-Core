"""Principal-scoped, integrity-gated SOC incident report snapshots."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json

from .cases import SQLiteSOCCaseStore


@dataclass(frozen=True, slots=True)
class SOCIncidentReport:
    """Immutable report snapshot; references do not embed evidence or receipt data."""

    case_id: str
    principal_id: str
    generated_at: str
    payload_json: str
    digest: str

    @property
    def payload(self) -> dict:
        # Return a fresh decoded view so callers cannot mutate the stored snapshot.
        return json.loads(self.payload_json)

    def to_json(self) -> str:
        return json.dumps({
            "schema_version": 1,
            "case_id": self.case_id,
            "principal_id": self.principal_id,
            "generated_at": self.generated_at,
            "payload": self.payload,
            "sha256": self.digest,
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

    def to_markdown(self) -> str:
        case = self.payload["case"]
        lines = [
            f"# SOC incident report: {case['title']}",
            "",
            f"- Case: `{self.case_id}`",
            f"- Principal scope: `{self.principal_id}`",
            f"- Task: `{case['task_id']}`",
            f"- Status: **{case['status']}**",
            f"- Severity: **{case['severity']}**",
            f"- Created: {case['created_at']}",
            f"- Updated: {case['updated_at']}",
            f"- Snapshot: {self.generated_at}",
            f"- Snapshot SHA-256: `{self.digest}`",
            "",
            "## Summary",
            "",
            case["description"] or "_No description provided._",
            "",
            f"## Findings ({len(self.payload['findings'])})",
            "",
        ]
        for finding in self.payload["findings"]:
            evidence_refs = ", ".join("`" + x + "`" for x in finding["evidence_ids"]) or "None"
            receipt_refs = ", ".join("`" + x + "`" for x in finding["receipt_ids"]) or "None"
            lines.extend([
                f"### [{finding['severity'].upper()}] {finding['title']}",
                "",
                finding["description"] or "_No description provided._",
                "",
                f"- Confidence: {finding['confidence']:.3f}",
                f"- Created: {finding['created_at']}",
                f"- Evidence references: {evidence_refs}",
                f"- Execution receipt references: {receipt_refs}",
                "",
            ])
        lines.extend(["## Event timeline", ""])
        for event in self.payload["events"]:
            lines.append(
                f"- **{event['occurred_at']}** — {event['event_type']} "
                f"(event `{event['event_id']}`; digest `{event['digest']}`)"
            )
        lines.extend([
            "",
            "## Integrity and trust notes",
            "",
            "- The case store integrity check succeeded before this snapshot was assembled.",
            "- Event history is verified as a complete per-case chain by the store.",
            "- Evidence and receipt identifiers are scoped references, not proof that an observation is true.",
            "- This report is a point-in-time snapshot; later case changes require a newly generated report.",
            "",
        ])
        return "\n".join(lines)


def _canonical(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def build_incident_report(*, store: SQLiteSOCCaseStore, case_id: str,
                          principal_id: str) -> SOCIncidentReport:
    """Build a bounded report only after whole-store and event-chain verification."""
    if not isinstance(store, SQLiteSOCCaseStore):
        raise TypeError("store must be a SQLiteSOCCaseStore")
    if not store.verify():
        raise RuntimeError("SOC store integrity verification failed; report refused")
    case = store.get_case(case_id=case_id, principal_id=principal_id)
    if case is None:
        raise KeyError("SOC case does not exist in the requested principal scope")
    findings = store.list_findings(case_id=case_id, principal_id=principal_id, limit=1000)
    if len(findings) == 1000:
        raise RuntimeError("finding limit reached; refusing a potentially truncated report")
    events = store.list_events(case_id=case_id, principal_id=principal_id, limit=2000)
    if not events or len(events) == 2000:
        raise RuntimeError("event history is empty or may be truncated; report refused")

    payload = {
        "case": {
            "case_id": case.case_id, "task_id": case.task_id,
            "title": case.title, "description": case.description,
            "severity": case.severity.value, "status": case.status.value,
            "created_at": case.created_at.isoformat(),
            "updated_at": case.updated_at.isoformat(),
        },
        "findings": [{
            "finding_id": item.finding_id, "title": item.title,
            "description": item.description, "severity": item.severity.value,
            "confidence": item.confidence,
            "evidence_ids": list(item.evidence_ids),
            "receipt_ids": list(item.receipt_ids),
            "created_at": item.created_at.isoformat(),
            "digest": item.digest,
        } for item in findings],
        "events": [{
            "event_id": item.event_id, "event_type": item.event_type,
            "occurred_at": item.occurred_at.isoformat(),
            "payload": item.payload, "previous_digest": item.previous_digest,
            "digest": item.digest,
        } for item in events],
    }
    generated_at = datetime.now(timezone.utc).isoformat()
    digest = sha256(b"axyron-soc-report-v1:" + _canonical({
        "case_id": case_id, "principal_id": principal_id,
        "generated_at": generated_at, "payload": payload,
    }).encode("utf-8")).hexdigest()
    return SOCIncidentReport(case_id, principal_id, generated_at, _canonical(payload), digest)
