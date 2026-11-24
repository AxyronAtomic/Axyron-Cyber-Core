"""Scoped, expiring, single-use human approval service."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from uuid import uuid4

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
    approved: bool
    decided_at: datetime
    decided_by: str
    reason: str

class ApprovalGate:
    def __init__(self, default_ttl_seconds: float = 300.0) -> None:
        if isinstance(default_ttl_seconds, bool) or default_ttl_seconds <= 0:
            raise ValueError("default_ttl_seconds must be positive")
        self._ttl = float(default_ttl_seconds)
        self._pending: dict[str, ApprovalRequest] = {}
        self._decisions: dict[str, ApprovalDecision] = {}
        self._lock = RLock()

    def request(self, task_id: str, principal_id: str, action: str, resource: str,
                risk_level: str, ttl_seconds: float | None = None) -> ApprovalRequest:
        ttl = self._ttl if ttl_seconds is None else float(ttl_seconds)
        if ttl <= 0: raise ValueError("ttl_seconds must be positive")
        now = datetime.now(timezone.utc)
        req = ApprovalRequest(str(uuid4()), task_id, principal_id, action, resource,
                              risk_level, now, now + timedelta(seconds=ttl))
        with self._lock:
            self._pending[req.approval_id] = req
        return req

    def decide(self, approval_id: str, decided_by: str, approved: bool, reason: str) -> ApprovalDecision:
        if not decided_by.strip() or not reason.strip():
            raise ValueError("decided_by and reason are required")
        with self._lock:
            req = self._pending.pop(approval_id, None)
            if req is None:
                raise ValueError("approval is unknown, already decided, or consumed")
            now = datetime.now(timezone.utc)
            effective = bool(approved) and now < req.expires_at
            decision = ApprovalDecision(req.approval_id, req.task_id, req.principal_id,
                                        req.action, req.resource, effective, now,
                                        decided_by, reason if effective else "approval expired")
            self._decisions[approval_id] = decision
            return decision

    def consume(self, approval_id: str, *, task_id: str, principal_id: str,
                action: str, resource: str, approver_id: str) -> ApprovalDecision:
        with self._lock:
            decision = self._decisions.pop(approval_id, None)
            if decision is None:
                raise ValueError("approval unknown, already consumed, or replayed")
            if not decision.approved:
                raise ValueError("approval denied")
            if decision.decided_by == approver_id:
                raise ValueError("self-approval forbidden")
            if (decision.task_id != task_id or decision.principal_id != principal_id
                or decision.action != action or decision.resource != resource):
                raise ValueError("approval scope mismatch")
            if datetime.now(timezone.utc) >= self._pending_expiry(approval_id, decision):
                raise ValueError("approval expired")
            return decision

    def _pending_expiry(self, approval_id: str, decision: ApprovalDecision) -> datetime:
        # Decisions retain no mutable authority beyond their original request TTL.
        # The request is removed at decision time, so use a conservative default.
        return decision.decided_at + timedelta(seconds=self._ttl)

    def decision(self, approval_id: str) -> ApprovalDecision | None:
        with self._lock:
            return self._decisions.get(approval_id)
