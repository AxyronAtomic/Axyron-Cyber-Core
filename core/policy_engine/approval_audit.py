"""Audit event helpers for the human-approval lifecycle."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone

@dataclass(frozen=True, slots=True)
class ApprovalAuditEvent:
    approval_id: str
    task_id: str
    principal_id: str
    action: str
    resource: str
    event: str
    actor_id: str
    timestamp: datetime
    reason: str

    @classmethod
    def create(cls, approval_id, task_id, principal_id, action, resource, event, actor_id, reason):
        return cls(approval_id, task_id, principal_id, action, resource, event, actor_id,
                   datetime.now(timezone.utc), reason)
