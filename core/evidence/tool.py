"""Authorized catalog adapter for task- and principal-scoped evidence."""
from __future__ import annotations

import base64
import re
from typing import Any

from core.audit.trail import AuditEvent
from core.evidence.store import EvidenceClassification, MAX_EVIDENCE_BYTES, MAX_EVIDENCE_LIST_ITEMS
from core.evidence.sqlite_store import SQLiteEvidenceStore


_CASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_KIND_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class AuthorizedEvidenceTool:
    """Use executor-supplied identity/task; never accept either from arguments."""

    def __init__(self, store: SQLiteEvidenceStore, audit_trail: Any) -> None:
        if not isinstance(store, SQLiteEvidenceStore):
            raise TypeError("store must be core.evidence.SQLiteEvidenceStore")
        if not callable(getattr(audit_trail, "append", None)):
            raise TypeError("audit_trail must provide append")
        self.store = store
        self.audit_trail = audit_trail

    @staticmethod
    def _scope(value: Any, pattern: re.Pattern[str], field: str) -> str:
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise ValueError(f"invalid {field}")
        return value

    def execute_authorized(self, invocation: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise TypeError("evidence arguments must be an object")
        context = getattr(invocation, "auth_context", None)
        principal = getattr(context, "principal", None)
        owner = getattr(principal, "principal_id", None)
        invocation_owner = getattr(invocation, "principal_id", None)
        task_id = getattr(invocation, "task_id", None)
        if (not isinstance(owner, str) or not owner.strip()
                or owner != invocation_owner
                or getattr(principal, "enabled", False) is not True):
            raise PermissionError("live principal-bound authentication context required")
        if not isinstance(task_id, str) or not task_id.strip():
            raise PermissionError("authorized task_id required")

        action = arguments.get("action")
        if action not in {"store", "get", "list"}:
            raise ValueError("unsupported evidence action")
        case_id = self._scope(arguments.get("case_id"), _CASE_ID, "case_id")
        prefix = f"case:{case_id}:"
        requested_id = arguments.get("evidence_id")
        if action in {"get"} and (not isinstance(requested_id, str) or not requested_id.strip()):
            raise ValueError("evidence_id is required for get")

        self.audit_trail.append(AuditEvent.create(
            event_type="evidence.operation.requested",
            principal_id=owner,
            action=f"evidence.{action}",
            resource=f"task:{task_id}/{prefix}" + (requested_id or ""),
            allowed=True,
            reason="authorized tool invocation",
        ))

        if action == "store":
            encoded = arguments.get("content_base64")
            max_encoded = ((MAX_EVIDENCE_BYTES + 2) // 3) * 4
            if not isinstance(encoded, str) or not encoded or len(encoded) > max_encoded:
                raise ValueError("content_base64 missing or exceeds 1 MiB limit")
            try:
                content = base64.b64decode(encoded, validate=True)
            except Exception as exc:
                raise ValueError("content_base64 must be valid base64") from exc
            kind = self._scope(arguments.get("kind", "artifact"), _KIND_ID, "kind")
            classification_value = arguments.get("classification", "unclassified")
            try:
                classification = EvidenceClassification(classification_value)
            except (TypeError, ValueError) as exc:
                raise ValueError("invalid evidence classification") from exc
            media_type = arguments.get("media_type", "application/octet-stream")
            if not isinstance(media_type, str) or not media_type.strip() or len(media_type) > 128:
                raise ValueError("invalid media_type")
            evidence_id = arguments.get("evidence_id")
            if evidence_id is not None and (
                not isinstance(evidence_id, str) or not evidence_id.strip() or len(evidence_id) > 128
            ):
                raise ValueError("invalid evidence_id")
            record = self.store.append(
                task_id, owner, f"{prefix}{kind}", content,
                source_label="local-source-unverified",
                classification=classification, media_type=media_type,
                evidence_id=evidence_id,
            )
            self.audit_trail.append(AuditEvent.create(
                event_type="evidence.operation.completed", principal_id=owner,
                action="evidence.store", resource=f"evidence:{record.evidence_id}",
                allowed=True, reason=f"sha256:{record.digest}",
            ))
            return {
                "tool_id": "evidence_store", "status": "ok", "action": action,
                "case_id": case_id, "evidence_id": record.evidence_id,
                "sha256": record.digest, "size": len(record.content),
                "classification": record.classification.value,
                "origin_verified": False,
            }

        if action == "get":
            record = self.store.get(requested_id, task_id, principal_id=owner)
            if record is not None and not record.kind.startswith(prefix):
                record = None
            if record is None:
                return {"tool_id": "evidence_store", "status": "not_found",
                        "case_id": case_id, "evidence_id": requested_id}
            self.audit_trail.append(AuditEvent.create(
                event_type="evidence.operation.completed", principal_id=owner,
                action="evidence.get", resource=f"evidence:{record.evidence_id}",
                allowed=True, reason=f"sha256:{record.digest}",
            ))
            return {
                "tool_id": "evidence_store", "status": "ok", "action": action,
                "case_id": case_id, "evidence_id": record.evidence_id,
                "sha256": record.digest,
                "content_base64": base64.b64encode(record.content).decode("ascii"),
                "classification": record.classification.value,
                "origin_verified": False,
            }

        records = self.store.list_for_task(
            task_id, principal_id=owner, limit=MAX_EVIDENCE_LIST_ITEMS + 1,
        )
        scoped = tuple(item for item in records if item.kind.startswith(prefix))
        truncated = len(scoped) > MAX_EVIDENCE_LIST_ITEMS
        visible = scoped[:MAX_EVIDENCE_LIST_ITEMS]
        self.audit_trail.append(AuditEvent.create(
            event_type="evidence.operation.completed", principal_id=owner,
            action="evidence.list", resource=f"task:{task_id}/{prefix}",
            allowed=True, reason=f"records:{len(visible)};truncated:{truncated}",
        ))
        return {
            "tool_id": "evidence_store", "status": "ok", "action": action,
            "case_id": case_id, "truncated": truncated,
            "items": [{
                "evidence_id": item.evidence_id,
                "sha256": item.digest,
                "size": len(item.content),
                "kind": item.kind[len(prefix):],
                "media_type": item.media_type,
                "classification": item.classification.value,
                "origin_verified": False,
                "created_at": item.created_at.isoformat(),
            } for item in visible],
        }

    def __call__(self, *args: Any, **kwargs: Any) -> None:
        raise PermissionError("evidence tool requires AuthorizedToolExecutor context")

    def __axyron_identity_material__(self) -> str:
        return f"authorized-evidence-tool:v1:{self.store.path}"
