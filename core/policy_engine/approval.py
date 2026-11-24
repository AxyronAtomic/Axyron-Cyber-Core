"""Scoped, expiring, single-use human approval gates backed by an ApprovalStore."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from uuid import uuid4
from .approval_store import ApprovalStore, InMemoryApprovalStore

@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    approval_id: str
    task_id: str
    principal_id: str
    action: str
    resource: str
    risk_level: str
    requested_at: datetime
    expires_at: datetime

@dataclass(frozen=True, slots=True)
class ApprovalDecision:
    approval_id: str
    task_id: str
    principal_id: str
    action: str
    resource: str
    expires_at: datetime
    approved: bool
    decided_at: datetime
    decided_by: str
    reason: str

class ApprovalGate:
    def __init__(self, store: ApprovalStore | None = None, default_ttl_seconds: float = 300.0) -> None:
        if isinstance(default_ttl_seconds, bool) or default_ttl_seconds <= 0:
            raise ValueError("default_ttl_seconds must be positive")
        self._ttl=float(default_ttl_seconds); self._store=store or InMemoryApprovalStore(); self._lock=RLock()

    def request(self, task_id: str, principal_id: str, action: str, resource: str,
                risk_level: str, ttl_seconds: float | None = None) -> ApprovalRequest:
        ttl=self._ttl if ttl_seconds is None else float(ttl_seconds)
        if ttl <= 0: raise ValueError("ttl_seconds must be positive")
        now=datetime.now(timezone.utc)
        req=ApprovalRequest(str(uuid4()),task_id,principal_id,action,resource,risk_level,now,now+timedelta(seconds=ttl))
        self._store.put_request(req); return req

    def decide(self, approval_id: str, decided_by: str, approved: bool, reason: str) -> ApprovalDecision:
        if not decided_by.strip() or not reason.strip(): raise ValueError("decided_by and reason are required")
        req=self._store.get_request(approval_id)
        if req is None: raise ValueError("approval is unknown, already decided, or consumed")
        now=datetime.now(timezone.utc); effective=bool(approved) and now < req.expires_at
        decision=ApprovalDecision(req.approval_id,req.task_id,req.principal_id,req.action,req.resource,req.expires_at,
                                  effective,now,decided_by,reason if effective else "approval expired")
        self._store.put_decision(decision); return decision

    def consume(self, approval_id: str, *, task_id: str, principal_id: str,
                action: str, resource: str, approver_id: str) -> ApprovalDecision:
        decision=self._store.get_decision(approval_id)
        if decision is None: raise ValueError("approval unknown, pending, or already consumed")
        if not decision.approved: raise ValueError("approval denied")
        if decision.decided_by == approver_id: raise ValueError("self-approval forbidden")
        if (decision.task_id != task_id or decision.principal_id != principal_id
            or decision.action != action or decision.resource != resource):
            raise ValueError("approval scope mismatch")
        if datetime.now(timezone.utc) >= decision.expires_at: raise ValueError("approval expired")
        consumed=self._store.consume(approval_id)
        if consumed is None: raise ValueError("approval replay or concurrent consumption")
        return consumed

    def decision(self, approval_id: str) -> ApprovalDecision | None:
        return self._store.get_decision(approval_id)
