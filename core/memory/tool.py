"""Authorized, principal-scoped operational-memory tool adapter."""
from __future__ import annotations

import re
from typing import Any

from core.secrets.store import SecretRedactor
from core.audit.trail import AuditEvent


class AuthorizedMemoryManagerTool:
    """Expose memory only through an authenticated ToolInvocation context."""

    def __init__(self, store, audit_trail):
        if audit_trail is None or not callable(getattr(audit_trail, "append", None)):
            raise ValueError("a durable or in-memory audit trail is required")
        self.store = store
        self.audit_trail = audit_trail
        self._redactor = SecretRedactor()

    def __axyron_identity_material__(self) -> str:
        store_type = type(self.store)
        audit_type = type(self.audit_trail)
        return (
            f"authorized-memory-manager-v1:"
            f"{store_type.__module__}.{store_type.__qualname__}:"
            f"{audit_type.__module__}.{audit_type.__qualname__}"
        )

    def __call__(self, *args, **kwargs):
        raise PermissionError("memory manager requires AuthorizedToolExecutor context")

    def execute_authorized(self, invocation, arguments: dict[str, Any]) -> dict[str, Any]:
        allowed = {"action", "query", "case_id", "limit"}
        if not isinstance(arguments, dict) or set(arguments) - allowed:
            raise ValueError("unsupported memory-manager arguments")

        auth_context = getattr(invocation, "auth_context", None)
        principal = getattr(auth_context, "principal", None)
        principal_id = getattr(principal, "principal_id", None)
        task_id = getattr(invocation, "task_id", None)
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise PermissionError("authenticated-principal-required")
        if not isinstance(task_id, str) or not task_id.strip():
            raise PermissionError("authenticated-task-required")

        action = arguments.get("action")
        if not isinstance(action, str) or action not in {"stats", "verify", "search"}:
            raise ValueError("unsupported memory action")

        case_id = arguments.get("case_id")
        if case_id is not None and (
            not isinstance(case_id, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", case_id)
        ):
            raise ValueError("invalid case_id")

        resource = f"case:{case_id}" if case_id is not None else f"task:{task_id}"
        # Audit must be durable before any memory content or statistics are read.
        self.audit_trail.append(AuditEvent.create(
            event_type="memory.operation.requested",
            principal_id=principal_id,
            action=f"memory.{action}",
            resource=resource,
            allowed=True,
            reason=f"authorized task:{task_id}",
        ))

        # Verify the local hash chain before exposing any stored content.
        verified = self.store._verify_sync()
        if not verified:
            return {
                "tool_id": "memory_manager",
                "status": "error",
                "executed": False,
                "reason": "operational-memory-integrity-check-failed",
            }

        if action == "verify":
            return {
                "tool_id": "memory_manager",
                "status": "ok",
                "executed": True,
                "verified": True,
            }

        if action == "stats":
            with self.store._lock:
                self.store._ensure_open()
                if case_id is None:
                    row = self.store._db.execute(
                        "SELECT COUNT(*) FROM operational_memory WHERE principal_id=?",
                        (principal_id,),
                    ).fetchone()
                else:
                    row = self.store._db.execute(
                        "SELECT COUNT(*) FROM operational_memory WHERE principal_id=? AND case_id=?",
                        (principal_id, case_id),
                    ).fetchone()
            return {
                "tool_id": "memory_manager",
                "status": "ok",
                "executed": True,
                "verified": True,
                "count": int(row[0]),
                "case_id": case_id,
            }

        query = arguments.get("query")
        if not isinstance(query, str) or not query.strip() or len(query) > 512:
            raise ValueError("query must contain 1..512 characters")
        limit = arguments.get("limit", 10)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
            raise ValueError("limit must be between 1 and 20")

        # Without an explicit case, constrain retrieval to the current task.
        scoped_task_id = None if case_id is not None else task_id
        rows = self.store._search_sync(
            query, principal_id, case_id, scoped_task_id, limit,
        )
        records = [
            {
                "memory_id": row[0],
                "case_id": row[1],
                "task_id": row[2],
                "source": self._redactor.redact_text(row[4]),
                "content": self._redactor.redact_text(row[5])[:2000],
            }
            for row in rows
        ]
        return {
            "tool_id": "memory_manager",
            "status": "ok",
            "executed": True,
            "verified": True,
            "count": len(records),
            "records": records,
        }
