"""Audit helpers for human-approval lifecycle events."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from core.audit.trail import AuditEvent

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

    def to_audit_event(self) -> AuditEvent:
        allowed = self.event in {"approved", "consumed"}
        return AuditEvent(
            event_id=f"{self.approval_id}:{self.event}",
            event_type=f"approval.{self.event}",
            principal_id=self.actor_id,
            action=self.action,
            resource=self.resource,
            allowed=allowed,
            reason=self.reason,
            occurred_at=self.timestamp,
        )
