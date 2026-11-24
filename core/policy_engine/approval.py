"""Explicit, scoped, expiring, single-use human approval gates."""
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
        self._history: dict[str, ApprovalRequest] = {}
        self._decisions: dict[str, ApprovalDecision] = {}
        self._lock = RLock()

    def request(self, task_id: str, principal_id: str, action: str, resource: str,
                risk_level: str, ttl_seconds: float | None = None) -> ApprovalRequest:
        ttl = self._ttl if ttl_seconds is None else float(ttl_seconds)
        if ttl <= 0: raise ValueError("ttl_seconds must be positive")
        now = datetime.now(timezone.utc)
        item = ApprovalRequest(str(uuid4()), task_id, principal_id, action, resource,
                               risk_level, now, now + timedelta(seconds=ttl))
        with self._lock:
            self._pending[item.approval_id] = item
            self._history[item.approval_id] = item
        return item

    def decide(self, approval_id: str, decided_by: str, approved: bool, reason: str) -> ApprovalDecision:
        if not decided_by.strip() or not reason.strip():
            raise ValueError("decided_by and reason are required")
        with self._lock:
            request = self._pending.pop(approval_id, None)
            if request is None: raise ValueError("approval is unknown, already decided, or consumed")
            now = datetime.now(timezone.utc)
            if now >= request.expires_at:
                decision = ApprovalDecision(approval_id, False, now, decided_by, "approval expired")
            else:
                decision = ApprovalDecision(approval_id, bool(approved), now, decided_by, reason)
            self._decisions[approval_id] = decision
            return decision

    def find_approved(self, *, task_id: str, principal_id: str, action: str, resource: str,
                      approver_id: str) -> str | None:
        with self._lock:
            now = datetime.now(timezone.utc)
            for approval_id, decision in self._decisions.items():
                request = self._history.get(approval_id)
                if request is None or not decision.approved:
                    continue
                if decision.decided_by == approver_id:
                    continue
                if now >= request.expires_at:
                    continue
                if (request.task_id == task_id and request.principal_id == principal_id
                    and request.action == action and request.resource == resource):
                    return approval_id
            return None

    def consume(self, approval_id: str) -> ApprovalDecision:
        with self._lock:
            decision = self._decisions.pop(approval_id, None)
            if decision is None: raise ValueError("approval unknown or already consumed")
            return decision
