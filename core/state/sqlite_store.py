"""Durable SQLite task state and immutable integrity-checked checkpoints."""
from __future__ import annotations
import asyncio
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from uuid import uuid4
from core.contracts import CheckpointRecord, TaskRequest, TaskResult, TaskStatus
from core.state.store import CancellationPendingError, _validate_transition
from core.policy_engine.approval import ApprovalDecision, ApprovalRequest

_SCHEMA_VERSION = 6
_MAX_CHECKPOINT_BYTES = 1_048_576

class SQLiteStateStore:
    """Local durable state adapter; checkpoint snapshots are append-only."""
    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._closed = False
        self._connection = sqlite3.connect(
            self.path, timeout=timeout_seconds, isolation_level=None,
            check_same_thread=False,
        )
        try:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.execute("PRAGMA busy_timeout=5000")
            self._initialize()
            if self.path.exists() and self.path.stat().st_mode & 0o777 != 0o600:
                try:
                    self.path.chmod(0o600)
                except OSError:
                    pass
        except Exception:
            self._connection.close()
            self._closed = True
            raise

    def _initialize(self) -> None:
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            row = self._connection.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()
            version = int(row[0]) if row else 0
            if version not in (0, 1, 2, 3, 4, 5, _SCHEMA_VERSION):
                raise RuntimeError("unsupported SQLite state schema version")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                status TEXT NOT NULL CHECK(status IN ('pending','running','succeeded','failed','cancelled')),
                payload TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""")
            self._connection.execute("CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status)")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS task_metadata (
                task_id TEXT PRIMARY KEY REFERENCES tasks(task_id) ON DELETE CASCADE,
                principal_id TEXT NOT NULL,
                task_type TEXT NOT NULL,
                target TEXT NOT NULL,
                requested_by TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""")
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_task_metadata_principal "
                "ON task_metadata(principal_id,created_at,task_id)"
            )
            self._connection.execute("""CREATE TABLE IF NOT EXISTS checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT,
                sequence INTEGER NOT NULL CHECK(sequence > 0),
                payload TEXT NOT NULL,
                digest TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(task_id, sequence)
            )""")
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_checkpoints_task ON checkpoints(task_id, sequence)"
            )
            self._connection.execute("""CREATE TABLE IF NOT EXISTS cancellation_requests (
                task_id TEXT PRIMARY KEY REFERENCES tasks(task_id) ON DELETE RESTRICT,
                requested_at TEXT NOT NULL
            )""")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS approvals (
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
            )""")
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_approvals_scope "
                "ON approvals(task_id,principal_id,action,resource)"
            )
            self._connection.execute("""CREATE TABLE IF NOT EXISTS approval_audit_outbox (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                principal_id TEXT,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                allowed INTEGER NOT NULL CHECK(allowed IN (0,1)),
                reason TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                dispatched INTEGER NOT NULL DEFAULT 0 CHECK(dispatched IN (0,1))
            )""")
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_audit_outbox_pending "
                "ON approval_audit_outbox(dispatched,sequence)"
            )
            self._connection.execute(
                "INSERT INTO metadata(key,value) VALUES('schema_version',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(_SCHEMA_VERSION),),
            )
            self._connection.execute("COMMIT")
        except Exception:
            self._connection.execute("ROLLBACK")
            raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("state store is closed")

    @staticmethod
    def _encode(result: TaskResult) -> str:
        payload = {
            "task_id": result.task_id, "status": result.status.value,
            "output": result.output, "error": result.error,
            "started_at": result.started_at.isoformat() if result.started_at else None,
            "finished_at": result.finished_at.isoformat(),
        }
        return json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False)

    @staticmethod
    def _decode(payload: str) -> TaskResult:
        try:
            data = json.loads(payload)
            return TaskResult(
                task_id=data["task_id"], status=TaskStatus(data["status"]),
                output=data["output"], error=data["error"],
                started_at=datetime.fromisoformat(data["started_at"]) if data["started_at"] else None,
                finished_at=datetime.fromisoformat(data["finished_at"]),
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeError("corrupt task record; refusing unsafe recovery") from exc

    @staticmethod
    def _canonical_payload(payload: dict[str, object]) -> str:
        if not isinstance(payload, dict):
            raise TypeError("checkpoint payload must be a dictionary")
        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True,
                             ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > _MAX_CHECKPOINT_BYTES:
            raise ValueError("checkpoint payload exceeds 1 MiB")
        return encoded

    @staticmethod
    def _checkpoint_digest(task_id: str, sequence: int, payload: str) -> str:
        material = f"axyron-checkpoint-v1\\0{task_id}\\0{sequence}\\0{payload}".encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    @staticmethod
    def _checkpoint_from_row(row) -> CheckpointRecord:
        try:
            payload = json.loads(row[3])
            if not isinstance(payload, dict):
                raise ValueError("checkpoint payload is not an object")
            return CheckpointRecord(
                checkpoint_id=row[0], task_id=row[1], sequence=row[2],
                payload=payload, digest=row[4],
                created_at=datetime.fromisoformat(row[5]),
            )
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeError("corrupt checkpoint record") from exc

    def _create_task_sync(self, task: TaskRequest, principal_id: str) -> bool:
        if not isinstance(task, TaskRequest):
            raise TypeError("task must be a TaskRequest")
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id is required")
        now = datetime.now(timezone.utc)
        payload = self._encode(TaskResult(task.task_id, TaskStatus.PENDING, finished_at=now))
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = self._connection.execute(
                    "INSERT OR IGNORE INTO tasks(task_id,status,payload,updated_at) VALUES(?,?,?,?)",
                    (task.task_id, TaskStatus.PENDING.value, payload, now.isoformat()),
                )
                if cursor.rowcount != 1:
                    self._connection.execute("ROLLBACK")
                    return False
                self._connection.execute(
                    """INSERT INTO task_metadata(
                        task_id,principal_id,task_type,target,requested_by,created_at
                    ) VALUES(?,?,?,?,?,?)""",
                    (task.task_id, principal_id, task.task_type, task.target, task.requested_by, now.isoformat()),
                )
                self._connection.execute("COMMIT")
                return True
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _list_task_views_sync(self, principal_id: str) -> list[tuple[str, str, str, str, str, datetime]]:
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id is required")
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute(
                """SELECT m.task_id,m.task_type,m.target,t.status,m.requested_by,t.updated_at
                   FROM task_metadata AS m
                   JOIN tasks AS t ON t.task_id=m.task_id
                   WHERE m.principal_id=?
                   ORDER BY t.updated_at,m.task_id""",
                (principal_id,),
            ).fetchall()
        return [(row[0], row[1], row[2], row[3], row[4], datetime.fromisoformat(row[5])) for row in rows]

    def _create_if_absent_sync(self, result: TaskResult) -> bool:
        if result.status is not TaskStatus.PENDING:
            raise ValueError("new tasks must begin in pending state")
        payload = self._encode(result)
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = self._connection.execute(
                    "INSERT OR IGNORE INTO tasks(task_id,status,payload,updated_at) VALUES(?,?,?,?)",
                    (result.task_id, result.status.value, payload, result.finished_at.isoformat()),
                )
                self._connection.execute("COMMIT")
                return cursor.rowcount == 1
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _save_sync(self, result: TaskResult) -> None:
        payload = self._encode(result)
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT status FROM tasks WHERE task_id=?", (result.task_id,)
                ).fetchone()
                if row is None:
                    raise KeyError("task does not exist")
                _validate_transition(TaskStatus(row[0]), result.status)
                if result.status is TaskStatus.SUCCEEDED:
                    cancellation = self._connection.execute(
                        "SELECT 1 FROM cancellation_requests WHERE task_id=?",
                        (result.task_id,),
                    ).fetchone()
                    if cancellation is not None:
                        raise CancellationPendingError(
                            "cancellation was requested before task success could be committed"
                        )
                self._connection.execute(
                    "UPDATE tasks SET status=?,payload=?,updated_at=? WHERE task_id=?",
                    (result.status.value, payload, result.finished_at.isoformat(), result.task_id),
                )
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _get_sync(self, task_id: str) -> TaskResult | None:
        with self._lock:
            self._ensure_open()
            row = self._connection.execute(
                "SELECT payload FROM tasks WHERE task_id=?", (task_id,)
            ).fetchone()
        return self._decode(row[0]) if row else None

    def _list_by_status_sync(self, status: TaskStatus) -> list[TaskResult]:
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute(
                "SELECT payload FROM tasks WHERE status=? ORDER BY updated_at,task_id",
                (status.value,),
            ).fetchall()
        return [self._decode(row[0]) for row in rows]

    def _save_checkpoint_sync(self, task_id: str, payload: dict[str, object]) -> CheckpointRecord:
        """Append a checkpoint only while the owning task is running."""
        encoded = self._canonical_payload(payload)
        created_at = datetime.now(timezone.utc)
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                task = self._connection.execute(
                    "SELECT status FROM tasks WHERE task_id=?", (task_id,)
                ).fetchone()
                if task is None:
                    raise KeyError("task does not exist")
                if task[0] != TaskStatus.RUNNING.value:
                    raise ValueError("checkpoints may only be written for running tasks")
                row = self._connection.execute(
                    "SELECT COALESCE(MAX(sequence),0)+1 FROM checkpoints WHERE task_id=?",
                    (task_id,),
                ).fetchone()
                sequence = int(row[0])
                digest = self._checkpoint_digest(task_id, sequence, encoded)
                checkpoint_id = str(uuid4())
                self._connection.execute(
                    "INSERT INTO checkpoints(checkpoint_id,task_id,sequence,payload,digest,created_at) "
                    "VALUES(?,?,?,?,?,?)",
                    (checkpoint_id, task_id, sequence, encoded, digest, created_at.isoformat()),
                )
                self._connection.execute("COMMIT")
                return CheckpointRecord(checkpoint_id, task_id, sequence, payload, digest, created_at)
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _list_checkpoints_sync(self, task_id: str) -> list[CheckpointRecord]:
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute(
                "SELECT checkpoint_id,task_id,sequence,payload,digest,created_at "
                "FROM checkpoints WHERE task_id=? ORDER BY sequence", (task_id,),
            ).fetchall()
        return [self._checkpoint_from_row(row) for row in rows]

    def _verify_checkpoint_sync(self, checkpoint: CheckpointRecord) -> bool:
        try:
            encoded = self._canonical_payload(checkpoint.payload)
            expected = self._checkpoint_digest(checkpoint.task_id, checkpoint.sequence, encoded)
            if expected != checkpoint.digest:
                return False
            with self._lock:
                self._ensure_open()
                row = self._connection.execute(
                    "SELECT digest,payload FROM checkpoints WHERE checkpoint_id=? AND task_id=? AND sequence=?",
                    (checkpoint.checkpoint_id, checkpoint.task_id, checkpoint.sequence),
                ).fetchone()
            return row is not None and row[0] == expected and row[1] == encoded
        except (TypeError, ValueError, RuntimeError):
            return False

    def _recover_interrupted_tasks_sync(self) -> int:
        """Mark unfinished tasks failed; never replay side-effecting cybersecurity actions."""
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                rows = self._connection.execute(
                    "SELECT payload FROM tasks WHERE status IN ('pending','running')"
                ).fetchall()
                now = datetime.now(timezone.utc)
                for (payload,) in rows:
                    old = self._decode(payload)
                    failed = TaskResult(
                        task_id=old.task_id, status=TaskStatus.FAILED,
                        error="Task interrupted before completion; human review required before retry.",
                        started_at=old.started_at, finished_at=now,
                    )
                    self._connection.execute(
                        "UPDATE tasks SET status='failed',payload=?,updated_at=? "
                        "WHERE task_id=? AND status IN ('pending','running')",
                        (self._encode(failed), now.isoformat(), old.task_id),
                    )
                self._connection.execute("COMMIT")
                return len(rows)
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _resume_from_checkpoint_sync(self, task_id: str, checkpoint_id: str) -> TaskResult:
        """Resume only a failed task from an intact checkpoint after external approval."""
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT status,payload FROM tasks WHERE task_id=?", (task_id,)
                ).fetchone()
                if row is None:
                    raise KeyError("task does not exist")
                if row[0] != TaskStatus.FAILED.value:
                    raise ValueError("only failed tasks can be resumed")
                checkpoint = self._connection.execute(
                    "SELECT checkpoint_id,task_id,sequence,payload,digest,created_at "
                    "FROM checkpoints WHERE checkpoint_id=? AND task_id=?",
                    (checkpoint_id, task_id),
                ).fetchone()
                if checkpoint is None:
                    raise ValueError("checkpoint does not belong to task")
                record = self._checkpoint_from_row(checkpoint)
                encoded = self._canonical_payload(record.payload)
                if self._checkpoint_digest(task_id, record.sequence, encoded) != record.digest:
                    raise ValueError("checkpoint integrity verification failed")
                old = self._decode(row[1])
                now = datetime.now(timezone.utc)
                resumed = TaskResult(
                    task_id=task_id,
                    status=TaskStatus.RUNNING,
                    output={},
                    error=None,
                    started_at=old.started_at or now,
                    finished_at=now,
                )
                self._connection.execute(
                    "UPDATE tasks SET status='running',payload=?,updated_at=? "
                    "WHERE task_id=? AND status='failed'",
                    (self._encode(resumed), now.isoformat(), task_id),
                )
                self._connection.execute("DELETE FROM cancellation_requests WHERE task_id=?", (task_id,))
                self._connection.execute("COMMIT")
                return resumed
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _integrity_check_sync(self) -> bool:
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute("PRAGMA integrity_check").fetchall()
            checkpoints = self._connection.execute(
                "SELECT checkpoint_id,task_id,sequence,payload,digest,created_at FROM checkpoints"
            ).fetchall()
        if rows != [("ok",)]:
            return False
        try:
            for row in checkpoints:
                record = self._checkpoint_from_row(row)
                encoded = self._canonical_payload(record.payload)
                if self._checkpoint_digest(record.task_id, record.sequence, encoded) != record.digest:
                    return False
        except (RuntimeError, TypeError, ValueError):
            return False
        return True



    def _request_cancel_sync(self, task_id: str) -> bool:
        """Persist a cooperative cancellation request only for unfinished tasks."""
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT status FROM tasks WHERE task_id=?", (task_id,)
                ).fetchone()
                if row is None or row[0] not in (TaskStatus.PENDING.value, TaskStatus.RUNNING.value):
                    self._connection.execute("COMMIT")
                    return False
                self._connection.execute(
                    "INSERT OR IGNORE INTO cancellation_requests(task_id,requested_at) VALUES(?,?)",
                    (task_id, datetime.now(timezone.utc).isoformat()),
                )
                self._connection.execute("COMMIT")
                return True
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _is_cancel_requested_sync(self, task_id: str) -> bool:
        with self._lock:
            self._ensure_open()
            row = self._connection.execute(
                "SELECT 1 FROM cancellation_requests WHERE task_id=?", (task_id,)
            ).fetchone()
            return row is not None

    def approval_store(self):
        """Return an approval store bound to this state store's SQLite connection."""
        return SQLiteStateApprovalStore(self)

    # Async public API: every SQLite operation runs off the event-loop thread.
    async def create_task(self, task: TaskRequest, *, principal_id: str) -> bool:
        return await asyncio.to_thread(self._create_task_sync, task, principal_id)

    async def list_task_views(self, principal_id: str) -> list[tuple[str, str, str, str, str, datetime]]:
        return await asyncio.to_thread(self._list_task_views_sync, principal_id)

    async def create_if_absent(self, result: TaskResult) -> bool:
        return await asyncio.to_thread(self._create_if_absent_sync, result)

    async def save(self, result: TaskResult) -> None:
        await asyncio.to_thread(self._save_sync, result)

    async def get(self, task_id: str) -> TaskResult | None:
        return await asyncio.to_thread(self._get_sync, task_id)

    async def request_cancel(self, task_id: str) -> bool:
        return await asyncio.to_thread(self._request_cancel_sync, task_id)

    async def is_cancel_requested(self, task_id: str) -> bool:
        return await asyncio.to_thread(self._is_cancel_requested_sync, task_id)

    async def list_by_status(self, status: TaskStatus) -> list[TaskResult]:
        return await asyncio.to_thread(self._list_by_status_sync, status)

    async def save_checkpoint(self, task_id: str, payload: dict[str, object]) -> CheckpointRecord:
        return await asyncio.to_thread(self._save_checkpoint_sync, task_id, payload)

    async def list_checkpoints(self, task_id: str) -> list[CheckpointRecord]:
        return await asyncio.to_thread(self._list_checkpoints_sync, task_id)

    async def verify_checkpoint(self, checkpoint: CheckpointRecord) -> bool:
        return await asyncio.to_thread(self._verify_checkpoint_sync, checkpoint)

    async def resume_from_checkpoint(self, task_id: str, checkpoint_id: str) -> TaskResult:
        return await asyncio.to_thread(self._resume_from_checkpoint_sync, task_id, checkpoint_id)

    async def recover_interrupted_tasks(self) -> int:
        return await asyncio.to_thread(self._recover_interrupted_tasks_sync)

    async def integrity_check(self) -> bool:
        return await asyncio.to_thread(self._integrity_check_sync)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True


class SQLiteStateApprovalStore:
    """Approval persistence sharing the SQLiteStateStore connection and lock."""

    def __init__(self, state_store: SQLiteStateStore) -> None:
        self._state = state_store

    def _db(self):
        self._state._ensure_open()
        return self._state._connection

    @staticmethod
    def _queue_audit_event(db, audit_event) -> None:
        if audit_event is None:
            return
        db.execute(
            """INSERT INTO approval_audit_outbox
            (event_id,event_type,principal_id,action,resource,allowed,reason,occurred_at,dispatched)
            VALUES(?,?,?,?,?,?,?,?,0)""",
            (audit_event.event_id, audit_event.event_type, audit_event.principal_id,
             audit_event.action, audit_event.resource, int(audit_event.allowed),
             audit_event.reason, audit_event.occurred_at.isoformat()),
        )

    def put_request(self, request, audit_event=None) -> None:
        with self._state._lock:
            db = self._db()
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """INSERT INTO approvals
                    (approval_id,task_id,principal_id,action,resource,risk_level,
                     requested_at,expires_at,decided_at,decided_by,approved,reason)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (request.approval_id,request.task_id,request.principal_id,
                     request.action,request.resource,request.risk_level,
                     request.requested_at.isoformat(),request.expires_at.isoformat(),
                     None,None,None,None))
                self._queue_audit_event(db, audit_event)
                db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                db.execute("ROLLBACK")
                raise ValueError("approval already exists") from exc
            except Exception:
                db.execute("ROLLBACK")
                raise

    def put_decision(self, decision, audit_event=None) -> None:
        with self._state._lock:
            db=self._db()
            db.execute("BEGIN IMMEDIATE")
            try:
                cur=db.execute(
                    """UPDATE approvals SET decided_at=?,decided_by=?,approved=?,reason=?
                       WHERE approval_id=? AND decided_at IS NULL""",
                    (decision.decided_at.isoformat(),decision.decided_by,int(decision.approved),
                     decision.reason,decision.approval_id))
                if cur.rowcount != 1:
                    raise ValueError("approval request missing or already decided")
                self._queue_audit_event(db, audit_event)
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

    def get_request(self, approval_id):
        with self._state._lock:
            row=self._db().execute("SELECT * FROM approvals WHERE approval_id=?",(approval_id,)).fetchone()
        return None if row is None else ApprovalRequest(
            row[0],row[1],row[2],row[3],row[4],row[5],
            datetime.fromisoformat(row[6]),datetime.fromisoformat(row[7]))

    def get_decision(self, approval_id):
        with self._state._lock:
            row=self._db().execute("SELECT * FROM approvals WHERE approval_id=?",(approval_id,)).fetchone()
        if row is None or row[8] is None:
            return None
        return ApprovalDecision(
            row[0],row[1],row[2],row[3],row[4],datetime.fromisoformat(row[7]),
            bool(row[10]),datetime.fromisoformat(row[8]),row[9],row[11])

    def approval_ids(self, **scope):
        allowed={"task_id","principal_id","action","resource"}
        if any(k not in allowed for k in scope):
            raise ValueError("unsupported approval scope")
        keys=list(scope)
        query="SELECT approval_id FROM approvals"
        if keys:
            query += " WHERE " + " AND ".join(f"{k}=?" for k in keys)
        with self._state._lock:
            return tuple(r[0] for r in self._db().execute(query,tuple(scope[k] for k in keys)).fetchall())

    def consume(self, approval_id, audit_event=None, **scope):
        with self._state._lock:
            db=self._db()
            db.execute("BEGIN IMMEDIATE")
            try:
                row=db.execute("SELECT * FROM approvals WHERE approval_id=?",(approval_id,)).fetchone()
                if row is None:
                    db.execute("ROLLBACK"); return None
                d=self.get_decision(approval_id)
                approver_id=scope.get("approver_id")
                if (d is None or not d.approved or not isinstance(approver_id,str)
                    or approver_id == d.principal_id
                    or any(getattr(d,k)!=v for k,v in scope.items() if k!="approver_id")
                    or datetime.now(timezone.utc) >= d.expires_at.astimezone(timezone.utc)):
                    db.execute("ROLLBACK"); return None
                cur=db.execute(
                    "DELETE FROM approvals WHERE approval_id=? AND decided_at IS NOT NULL AND approved=1",
                    (approval_id,))
                if cur.rowcount != 1:
                    db.execute("ROLLBACK"); return None
                self._queue_audit_event(db, audit_event)
                db.execute("COMMIT")
                return d
            except Exception:
                db.execute("ROLLBACK")
                raise

    def pending_audit_events(self):
        from core.audit.trail import AuditEvent
        with self._state._lock:
            rows=self._db().execute(
                """SELECT event_id,event_type,principal_id,action,resource,allowed,reason,occurred_at
                   FROM approval_audit_outbox WHERE dispatched=0 ORDER BY sequence"""
            ).fetchall()
        return tuple(AuditEvent(
            event_id=row[0], event_type=row[1], principal_id=row[2], action=row[3],
            resource=row[4], allowed=bool(row[5]), reason=row[6],
            occurred_at=datetime.fromisoformat(row[7]),
        ) for row in rows)

    def drain_audit_outbox(self, audit) -> int:
        if audit is None or not callable(getattr(audit, "append", None)):
            raise TypeError("audit trail with append() is required")
        pending=self.pending_audit_events()
        dispatched=0
        existing_events=getattr(audit, "events", None)
        existing_ids=set()
        if callable(existing_events):
            existing_ids={event.event_id for event in existing_events()}
        for event in pending:
            if event.event_id in existing_ids:
                existing = next((e for e in existing_events() if e.event_id == event.event_id), None) if callable(existing_events) else None
                if existing is not None and (
                    existing.event_type != event.event_type
                    or existing.principal_id != event.principal_id
                    or existing.action != event.action
                    or existing.resource != event.resource
                    or bool(existing.allowed) != bool(event.allowed)
                    or existing.reason != event.reason
                ):
                    raise ValueError("approval audit outbox conflicts with existing audit event: different payload")
            else:
                audit.append(event)
            with self._state._lock:
                db=self._db()
                db.execute(
                    "UPDATE approval_audit_outbox SET dispatched=1 WHERE event_id=? AND dispatched=0",
                    (event.event_id,),
                )
                db.commit()
            existing_ids.add(event.event_id)
            dispatched += 1
        return dispatched

    def recover(self):
        with self._state._lock:
            rows=self._db().execute(
                "SELECT * FROM approvals WHERE decided_at IS NULL AND expires_at>? ORDER BY requested_at,approval_id",
                (datetime.now(timezone.utc).isoformat(),)).fetchall()
        return tuple(ApprovalRequest(
            r[0],r[1],r[2],r[3],r[4],r[5],datetime.fromisoformat(r[6]),datetime.fromisoformat(r[7]))
            for r in rows)
    def approval_store(self):
        """Return an approval store bound to this state store's SQLite connection."""
        return SQLiteStateApprovalStore(self)

