"""Explicit, single-use human approval gates for high-risk actions."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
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

@dataclass(frozen=True, slots=True)
class ApprovalDecision:
    approval_id: str
    approved: bool
    decided_at: datetime
    decided_by: str
    reason: str

class ApprovalGate:
    def __init__(self) -> None:
        self._pending: dict[str, ApprovalRequest] = {}
        self._decisions: dict[str, ApprovalDecision] = {}
        self._lock = RLock()
    def request(self, task_id: str, principal_id: str, action: str, resource: str, risk_level: str) -> ApprovalRequest:
        item=ApprovalRequest(str(uuid4()),task_id,principal_id,action,resource,risk_level,datetime.now(timezone.utc))
        with self._lock: self._pending[item.approval_id]=item
        return item
    def decide(self, approval_id: str, decided_by: str, approved: bool, reason: str) -> ApprovalDecision:
        if not decided_by.strip() or not reason.strip(): raise ValueError("decided_by and reason are required")
        with self._lock:
            request=self._pending.pop(approval_id,None)
            if request is None: raise ValueError("approval is unknown, already decided, or consumed")
            decision=ApprovalDecision(approval_id,approved,datetime.now(timezone.utc),decided_by,reason)
            self._decisions[approval_id]=decision
            return decision
    def decision(self, approval_id: str) -> ApprovalDecision | None:
        with self._lock: return self._decisions.get(approval_id)
