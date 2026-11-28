"""Durable approval persistence implementations."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from threading import RLock

from .approval import ApprovalDecision, ApprovalRequest


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


class InMemoryApprovalStore:
    def __init__(self) -> None:
        self._requests: dict[str, ApprovalRequest] = {}
        self._decisions: dict[str, ApprovalDecision] = {}
        self._lock = RLock()

    def put_request(self, request: ApprovalRequest, audit_event=None) -> None:
        with self._lock:
            if request.approval_id in self._requests:
                raise ValueError("approval already exists")
            self._requests[request.approval_id] = request

    def put_decision(self, decision: ApprovalDecision, audit_event=None) -> None:
        with self._lock:
            if decision.approval_id not in self._requests:
                raise ValueError("approval request does not exist")
            if decision.approval_id in self._decisions:
                raise ValueError("approval already decided")
            self._decisions[decision.approval_id] = decision

    def get_request(self, approval_id: str):
        with self._lock:
            return self._requests.get(approval_id)

    def get_decision(self, approval_id: str):
        with self._lock:
            return self._decisions.get(approval_id)

    def approval_ids(self, **scope):
        allowed = {"task_id", "principal_id", "action", "resource"}
        if any(key not in allowed for key in scope):
            raise ValueError("unsupported approval scope")
        with self._lock:
            return tuple(
                approval_id
                for approval_id, request in self._requests.items()
                if all(getattr(request, key) == value for key, value in scope.items())
            )

    def consume(self, approval_id: str, **scope):
        with self._lock:
            decision = self._decisions.get(approval_id)
            if decision is None or not decision.approved:
                return None
            approver_id = scope.get("approver_id")
            if not isinstance(approver_id, str) or approver_id == decision.principal_id:
                return None
            if any(
                getattr(decision, key) != value
                for key, value in scope.items()
                if key != "approver_id"
            ):
                return None
            if _now_utc() >= decision.expires_at.astimezone(timezone.utc):
                return None
            # Holding the lock across the check and removal makes consumption
            # a single-use state transition for concurrent callers.
            return self._decisions.pop(approval_id, None)

    def recover(self):
        with self._lock:
            now = _now_utc()
            return tuple(
                request
                for request in self._requests.values()
                if request.approval_id not in self._decisions
                and now < request.expires_at.astimezone(timezone.utc)
            )


class SQLiteApprovalStore:
    """SQLite approval store with transactional single-use consumption."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self._db = db
        self._lock = RLock()
        with self._lock:
            self._db.execute(
                """CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    requested_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    decided_at TEXT,
                    decided_by TEXT,
                    approved INTEGER,
                    reason TEXT
                )"""
            )
            self._db.commit()

    def put_request(self, request: ApprovalRequest, audit_event=None) -> None:
        with self._lock:
            try:
                self._db.execute(
                    """INSERT INTO approvals
                    (approval_id,task_id,principal_id,action,resource,risk_level,
                     requested_at,expires_at,decided_at,decided_by,approved,reason)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        request.approval_id,
                        request.task_id,
                        request.principal_id,
                        request.action,
                        request.resource,
                        request.risk_level,
                        request.requested_at.isoformat(),
                        request.expires_at.isoformat(),
                        None,
                        None,
                        None,
                        None,
                    ),
                )
                self._db.commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError("approval already exists") from exc

    def put_decision(self, decision: ApprovalDecision, audit_event=None) -> None:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cursor = self._db.execute(
                    """UPDATE approvals
                       SET decided_at=?,decided_by=?,approved=?,reason=?
                       WHERE approval_id=? AND decided_at IS NULL""",
                    (
                        decision.decided_at.isoformat(),
                        decision.decided_by,
                        int(decision.approved),
                        decision.reason,
                        decision.approval_id,
                    ),
                )
                if cursor.rowcount != 1:
                    raise ValueError("approval request missing or already decided")
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def get_request(self, approval_id: str):
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM approvals WHERE approval_id=?", (approval_id,)
            ).fetchone()
        return None if row is None else self._request_from_row(row)

    def get_decision(self, approval_id: str):
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM approvals WHERE approval_id=?", (approval_id,)
            ).fetchone()
        if row is None or row[8] is None:
            return None
        return self._decision_from_row(row)

    def approval_ids(self, **scope):
        allowed = {"task_id", "principal_id", "action", "resource"}
        if any(key not in allowed for key in scope):
            raise ValueError("unsupported approval scope")
        where = list(scope)
        query = "SELECT approval_id FROM approvals"
        if where:
            query += " WHERE " + " AND ".join(f"{key}=?" for key in where)
        with self._lock:
            return tuple(row[0] for row in self._db.execute(
                query, tuple(scope[key] for key in where)
            ).fetchall())

    def consume(self, approval_id: str, **scope):
        """Atomically validate and consume an approval.

        BEGIN IMMEDIATE serializes competing writers. The decision is read,
        scope/expiry/self-approval are checked, and the row is deleted before
        COMMIT. A second consumer therefore observes no approval and cannot
        authorize a replay.
        """
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT * FROM approvals WHERE approval_id=?", (approval_id,)
                ).fetchone()
                if row is None:
                    self._db.execute("ROLLBACK")
                    return None
                decision = self._decision_from_row(row)
                approver_id = scope.get("approver_id")
                if (
                    decision is None
                    or not decision.approved
                    or not isinstance(approver_id, str)
                    or approver_id == decision.principal_id
                    or any(
                        getattr(decision, key) != value
                        for key, value in scope.items()
                        if key != "approver_id"
                    )
                    or _now_utc() >= decision.expires_at.astimezone(timezone.utc)
                ):
                    self._db.execute("ROLLBACK")
                    return None
                cursor = self._db.execute(
                    "DELETE FROM approvals WHERE approval_id=? AND decided_at IS NOT NULL AND approved=1",
                    (approval_id,),
                )
                if cursor.rowcount != 1:
                    self._db.execute("ROLLBACK")
                    return None
                self._db.execute("COMMIT")
                return decision
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def recover(self):
        with self._lock:
            now = _now_utc().isoformat()
            rows = self._db.execute(
                """SELECT * FROM approvals
                   WHERE decided_at IS NULL AND expires_at > ?
                   ORDER BY requested_at, approval_id""",
                (now,),
            ).fetchall()
        return tuple(self._request_from_row(row) for row in rows)

    @staticmethod
    def _request_from_row(row) -> ApprovalRequest:
        return ApprovalRequest(
            row[0], row[1], row[2], row[3], row[4], row[5],
            datetime.fromisoformat(row[6]),
            datetime.fromisoformat(row[7]),
        )

    @staticmethod
    def _decision_from_row(row) -> ApprovalDecision | None:
        if row[8] is None:
            return None
        return ApprovalDecision(
            row[0], row[1], row[2], row[3], row[4],
            datetime.fromisoformat(row[7]),
            bool(row[10]),
            datetime.fromisoformat(row[8]),
            row[9],
            row[11],
        )
