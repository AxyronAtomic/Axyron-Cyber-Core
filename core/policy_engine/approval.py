"""Approval lifecycle service with durable persistence."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import uuid4
from .approval_store import ApprovalStore
from .approval_audit import ApprovalAuditEvent

@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    approval_id: str; task_id: str; principal_id: str; action: str; resource: str
    risk_level: str; requested_at: datetime; expires_at: datetime

@dataclass(frozen=True, slots=True)
class ApprovalDecision:
    approval_id: str; task_id: str; principal_id: str; action: str; resource: str
    expires_at: datetime; approved: bool; decided_at: datetime; decided_by: str; reason: str

class ApprovalGate:
    def __init__(self, store: ApprovalStore, default_ttl_seconds: float = 300.0, audit=None) -> None:
        if isinstance(default_ttl_seconds,bool) or default_ttl_seconds<=0: raise ValueError("default_ttl_seconds must be positive")
        self._store=store; self._ttl=float(default_ttl_seconds); self._audit=audit

    def request(self, task_id, principal_id, action, resource, risk_level, ttl_seconds=None):
        ttl=self._ttl if ttl_seconds is None else float(ttl_seconds)
        if ttl<=0: raise ValueError("ttl_seconds must be positive")
        now=datetime.now(timezone.utc)
        r=ApprovalRequest(str(uuid4()),task_id,principal_id,action,resource,risk_level,now,now+timedelta(seconds=ttl))
        self._store.put_request(r)
        self._emit(r.approval_id,task_id,principal_id,action,resource,"requested",principal_id,"human approval required")
        return r

    def decide(self, approval_id, decided_by, approved, reason):
        if not isinstance(decided_by,str) or not decided_by.strip() or not isinstance(reason,str) or not reason.strip():
            raise ValueError("decided_by and reason are required")
        r=self._store.get_request(approval_id)
        if r is None: raise ValueError("approval unknown or already decided")
        now=datetime.now(timezone.utc)
        effective=bool(approved) and now<r.expires_at
        d=ApprovalDecision(approval_id,r.task_id,r.principal_id,r.action,r.resource,r.expires_at,
                           effective,now,decided_by,reason if effective else "approval expired")
        self._store.put_decision(d)
        self._emit(approval_id,r.task_id,r.principal_id,r.action,r.resource,
                   "approved" if effective else "expired",decided_by,d.reason)
        return d

    def consume(self, approval_id, *, task_id, principal_id, action, resource, approver_id):
        d=self._store.consume(approval_id,task_id=task_id,principal_id=principal_id,
                              action=action,resource=resource,approver_id=approver_id)
        if d is None:
            raise ValueError("approval denied, expired, out of scope, self-approved, or replayed")
        self._emit(approval_id,d.task_id,d.principal_id,d.action,d.resource,"consumed",
                   approver_id,"single-use authorization consumed")
        return d

    def decision(self, approval_id): return self._store.get_decision(approval_id)

    def find_pending(self, *, task_id, principal_id, action, resource):
        for approval_id in self._store.approval_ids(
            task_id=task_id,
            principal_id=principal_id,
            action=action,
            resource=resource,
        ):
            request = self._store.get_request(approval_id)
            if (
                request is not None
                and self._store.get_decision(approval_id) is None
                and datetime.now(timezone.utc) < request.expires_at.astimezone(timezone.utc)
            ):
                return request
        return None

    def recover(self): return self._store.recover()

    def _emit(self,approval_id,task_id,principal_id,action,resource,event,actor,reason):
        if self._audit is not None:
            self._audit.append(
                ApprovalAuditEvent.create(approval_id,task_id,principal_id,action,resource,event,actor,reason)
                .to_audit_event()
            )
