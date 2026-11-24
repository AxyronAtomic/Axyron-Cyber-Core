"""Durable approval persistence implementations."""
from __future__ import annotations
import sqlite3
from datetime import datetime, timezone
from threading import RLock
from .approval import ApprovalDecision, ApprovalRequest

class InMemoryApprovalStore:
    def __init__(self): self._requests={}; self._decisions={}; self._lock=RLock()
    def put_request(self,r,audit_event=None):
        with self._lock: self._requests[r.approval_id]=r
    def put_decision(self,d,audit_event=None):
        with self._lock: self._decisions[d.approval_id]=d
    def get_request(self,i):
        with self._lock: return self._requests.get(i)
    def get_decision(self,i):
        with self._lock: return self._decisions.get(i)
    def approval_ids(self,**scope):
        with self._lock: return tuple(i for i,r in self._requests.items() if all(getattr(r,k)==v for k,v in scope.items()))
    def consume(self,i,**scope):
        with self._lock:
            d=self._decisions.get(i)
            if not d or not d.approved or d.decided_by==scope["approver_id"]: return None
            if any(getattr(d,k)!=v for k,v in scope.items() if k!="approver_id") or datetime.now(d.expires_at.tzinfo)>=d.expires_at: return None
            return self._decisions.pop(i)
    def recover(self): return tuple(self._requests.values())

class SQLiteApprovalStore:
    def __init__(self,db):
        self._db=db; self._lock=RLock()
        with self._lock:
            db.execute("""CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,task_id TEXT NOT NULL,principal_id TEXT NOT NULL,
                action TEXT NOT NULL,resource TEXT NOT NULL,risk_level TEXT NOT NULL,
                requested_at TEXT NOT NULL,expires_at TEXT NOT NULL,decided_at TEXT,
                decided_by TEXT,approved INTEGER,reason TEXT)""")
            db.commit()
    def put_request(self,r,audit_event=None):
        with self._lock:
            self._db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (r.approval_id,r.task_id,r.principal_id,r.action,r.resource,r.risk_level,
                 r.requested_at.isoformat(),r.expires_at.isoformat(),None,None,None,None))
            self._db.commit()
    def put_decision(self,d,audit_event=None):
        with self._lock:
            self._db.execute("""UPDATE approvals SET decided_at=?,decided_by=?,approved=?,reason=?
                WHERE approval_id=? AND decided_at IS NULL""",
                (d.decided_at.isoformat(),d.decided_by,int(d.approved),d.reason,d.approval_id))
            self._db.commit()
    def get_request(self,i):
        with self._lock:
            r=self._db.execute("SELECT * FROM approvals WHERE approval_id=?",(i,)).fetchone()
            return None if not r else ApprovalRequest(r[0],r[1],r[2],r[3],r[4],r[5],
                datetime.fromisoformat(r[6]),datetime.fromisoformat(r[7]))
    def get_decision(self,i):
        with self._lock:
            r=self._db.execute("SELECT * FROM approvals WHERE approval_id=?",(i,)).fetchone()
            if not r or r[8] is None: return None
            return ApprovalDecision(r[0],r[1],r[2],r[3],r[4],datetime.fromisoformat(r[7]),
                bool(r[10]),datetime.fromisoformat(r[8]),r[9],r[11])
    def approval_ids(self,**scope):
        cols={"task_id","principal_id","action","resource"}
        where=[k for k in scope if k in cols]
        q="SELECT approval_id FROM approvals"+((" WHERE "+" AND ".join(k+"=?" for k in where)) if where else "")
        with self._lock: return tuple(r[0] for r in self._db.execute(q,tuple(scope[k] for k in where)).fetchall())
    def consume(self,i,**scope):
        with self._lock:
            d=self.get_decision(i)
            if not d or not d.approved or d.decided_by==scope["approver_id"]: return None
            if any(getattr(d,k)!=v for k,v in scope.items() if k!="approver_id") or datetime.now(d.expires_at.tzinfo)>=d.expires_at: return None
            cur=self._db.execute("DELETE FROM approvals WHERE approval_id=? AND decided_at IS NOT NULL AND approved=1",(i,))
            if cur.rowcount!=1: return None
            self._db.commit(); return d
    def recover(self):
        with self._lock:
            rows=self._db.execute("SELECT * FROM approvals WHERE decided_at IS NULL AND expires_at>?",
                                  (datetime.now(timezone.utc).isoformat(),)).fetchall()
            return tuple(ApprovalRequest(r[0],r[1],r[2],r[3],r[4],r[5],
                datetime.fromisoformat(r[6]),datetime.fromisoformat(r[7])) for r in rows)
