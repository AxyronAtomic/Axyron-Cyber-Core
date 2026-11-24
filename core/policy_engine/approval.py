"""Approval lifecycle service with durable persistence boundary."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from uuid import uuid4
from .approval_store import ApprovalStore

@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    approval_id: str; task_id: str; principal_id: str; action: str; resource: str
    risk_level: str; requested_at: datetime; expires_at: datetime

@dataclass(frozen=True, slots=True)
class ApprovalDecision:
    approval_id: str; task_id: str; principal_id: str; action: str; resource: str
    expires_at: datetime; approved: bool; decided_at: datetime; decided_by: str; reason: str

class ApprovalGate:
    def __init__(self, store: ApprovalStore, default_ttl_seconds: float = 300.0) -> None:
        if isinstance(default_ttl_seconds,bool) or default_ttl_seconds <= 0: raise ValueError("default_ttl_seconds must be positive")
        self._store=store; self._ttl=float(default_ttl_seconds); self._lock=RLock()
    def request(self, task_id, principal_id, action, resource, risk_level, ttl_seconds=None):
        ttl=self._ttl if ttl_seconds is None else float(ttl_seconds)
        if ttl <= 0: raise ValueError("ttl_seconds must be positive")
        now=datetime.now(timezone.utc)
        req=ApprovalRequest(str(uuid4()),task_id,principal_id,action,resource,risk_level,now,now+timedelta(seconds=ttl))
        self._store.put_request(req); return req
    def decide(self, approval_id, decided_by, approved, reason):
        if not decided_by.strip() or not reason.strip(): raise ValueError("decided_by and reason are required")
        req=self._store.get_request(approval_id)
        if req is None: raise ValueError("approval unknown or already decided")
        now=datetime.now(timezone.utc); effective=bool(approved) and now < req.expires_at
        d=ApprovalDecision(approval_id,req.task_id,req.principal_id,req.action,req.resource,req.expires_at,effective,now,decided_by,reason if effective else "approval expired")
        self._store.put_decision(d); return d
    def consume(self, approval_id, *, task_id, principal_id, action, resource, approver_id):
        d=self._store.consume(approval_id,task_id=task_id,principal_id=principal_id,action=action,resource=resource,approver_id=approver_id)
        if d is None: raise ValueError("approval denied, expired, out of scope, self-approved, or replayed")
        return d
    def decision(self, approval_id): return self._store.get_decision(approval_id)
