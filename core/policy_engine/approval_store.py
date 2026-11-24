"""Durable approval state contract and SQLite implementation."""
from __future__ import annotations
import sqlite3
from datetime import datetime
from threading import RLock
from core.policy_engine.approval import ApprovalDecision, ApprovalRequest

class ApprovalStore:
    def put_request(self, request: ApprovalRequest) -> None: raise NotImplementedError
    def put_decision(self, decision: ApprovalDecision) -> None: raise NotImplementedError
    def get_request(self, approval_id: str) -> ApprovalRequest | None: raise NotImplementedError
    def get_decision(self, approval_id: str) -> ApprovalDecision | None: raise NotImplementedError
    def consume(self, approval_id: str, *, task_id: str, principal_id: str,
                action: str, resource: str, approver_id: str) -> ApprovalDecision | None: raise NotImplementedError

class InMemoryApprovalStore(ApprovalStore):
    def __init__(self) -> None:
        self._requests={}; self._decisions={}; self._lock=RLock()
    def put_request(self, request):
        with self._lock: self._requests[request.approval_id]=request
    def put_decision(self, decision):
        with self._lock: self._decisions[decision.approval_id]=decision
    def get_request(self, approval_id):
        with self._lock: return self._requests.get(approval_id)
    def get_decision(self, approval_id):
        with self._lock: return self._decisions.get(approval_id)
    def consume(self, approval_id, *, task_id, principal_id, action, resource, approver_id):
        with self._lock:
            d=self._decisions.get(approval_id)
            if d is None: return None
            if not d.approved or d.decided_by == approver_id: return None
            if (d.task_id,d.principal_id,d.action,d.resource)!=(task_id,principal_id,action,resource): return None
            if datetime.now(d.expires_at.tzinfo) >= d.expires_at: return None
            return self._decisions.pop(approval_id)

class SQLiteApprovalStore(ApprovalStore):
    def __init__(self, connection: sqlite3.Connection) -> None:
        self._db=connection; self._lock=RLock()
        with self._lock:
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("""CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, principal_id TEXT NOT NULL,
                action TEXT NOT NULL, resource TEXT NOT NULL, risk_level TEXT NOT NULL,
                requested_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                decided_at TEXT, decided_by TEXT, approved INTEGER, reason TEXT)""")
            self._db.commit()
    def put_request(self, request):
        with self._lock:
            self._db.execute("""INSERT INTO approvals
                (approval_id,task_id,principal_id,action,resource,risk_level,requested_at,expires_at)
                VALUES (?,?,?,?,?,?,?,?)""",
                (request.approval_id,request.task_id,request.principal_id,request.action,
                 request.resource,request.risk_level,request.requested_at.isoformat(),request.expires_at.isoformat()))
            self._db.commit()
    def put_decision(self, decision):
        with self._lock:
            self._db.execute("""UPDATE approvals SET decided_at=?,decided_by=?,approved=?,reason=?
                WHERE approval_id=? AND decided_at IS NULL""",
                (decision.decided_at.isoformat(),decision.decided_by,int(decision.approved),
                 decision.reason,decision.approval_id))
            self._db.commit()
    def _decode(self, row):
        if not row or row[8] is None: return None
        return ApprovalDecision(row[0],row[1],row[2],row[3],row[4],datetime.fromisoformat(row[7]),
                                bool(row[10]),datetime.fromisoformat(row[8]),row[9],row[11])
    def get_request(self, approval_id):
        with self._lock:
            r=self._db.execute("SELECT approval_id,task_id,principal_id,action,resource,risk_level,requested_at,expires_at,decided_at,decided_by,approved,reason FROM approvals WHERE approval_id=?",(approval_id,)).fetchone()
            if not r: return None
            return ApprovalRequest(r[0],r[1],r[2],r[3],r[4],r[5],datetime.fromisoformat(r[6]),datetime.fromisoformat(r[7]))
    def get_decision(self, approval_id):
        with self._lock:
            return self._decode(self._db.execute("SELECT approval_id,task_id,principal_id,action,resource,risk_level,requested_at,expires_at,decided_at,decided_by,approved,reason FROM approvals WHERE approval_id=?",(approval_id,)).fetchone())
    def consume(self, approval_id, *, task_id, principal_id, action, resource, approver_id):
        with self._lock:
            row=self._db.execute("SELECT approval_id,task_id,principal_id,action,resource,risk_level,requested_at,expires_at,decided_at,decided_by,approved,reason FROM approvals WHERE approval_id=? AND decided_at IS NOT NULL AND approved=1",(approval_id,)).fetchone()
            d=self._decode(row)
            if d is None or d.decided_by == approver_id or (d.task_id,d.principal_id,d.action,d.resource)!=(task_id,principal_id,action,resource) or datetime.now(d.expires_at.tzinfo) >= d.expires_at:
                return None
            cur=self._db.execute("DELETE FROM approvals WHERE approval_id=? AND decided_at IS NOT NULL AND approved=1",(approval_id,))
            if cur.rowcount != 1: return None
            self._db.commit(); return d
