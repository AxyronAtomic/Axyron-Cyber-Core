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
        self._decisions: dict[str, ApprovalDecision] = {}
        self._lock = RLock()

    def request(self, task_id: str, principal_id: str, action: str, resource: str,
                risk_level: str, ttl_seconds: float | None = None) -> ApprovalRequest:
        ttl = self._ttl if ttl_seconds is None else float(ttl_seconds)
        if ttl <= 0: raise ValueError("ttl_seconds must be positive")
        now = datetime.now(timezone.utc)
        item = ApprovalRequest(str(uuid4()), task_id, principal_id, action, resource,
                               risk_level, now, now + timedelta(seconds=ttl))
        with self._lock: self._pending[item.approval_id] = item
        return item

    def decide(self, approval_id: str, decided_by: str, approved: bool, reason: str) -> ApprovalDecision:
        if not decided_by.strip() or not reason.strip():
            raise ValueError("decided_by and reason are required")
        with self._lock:
            request = self._pending.pop(approval_id, None)
            if request is None: raise ValueError("approval is unknown, already decided, or consumed")
            if datetime.now(timezone.utc) >= request.expires_at:
                decision = ApprovalDecision(approval_id, False, datetime.now(timezone.utc),
                                            decided_by, "approval expired")
                self._decisions[approval_id] = decision
                return decision
            decision = ApprovalDecision(approval_id, bool(approved), datetime.now(timezone.utc),
                                        decided_by, reason)
            self._decisions[approval_id] = decision
            return decision

    def validate(self, approval_id: str, *, task_id: str, principal_id: str,
                 action: str, resource: str) -> tuple[bool, str]:
        with self._lock:
            request = self._pending.get(approval_id)
            decision = self._decisions.get(approval_id)
            if request is not None:
                return False, "approval-not-decided"
            if decision is None or not decision.approved:
                return False, "approval-denied-or-unknown"
            # A consumed decision is intentionally not reusable.
            return False, "approval-already-consumed"

    def decision(self, approval_id: str) -> ApprovalDecision | None:
        with self._lock: return self._decisions.get(approval_id)

    def request_for(self, approval_id: str) -> ApprovalRequest | None:
        with self._lock: return self._pending.get(approval_id)
