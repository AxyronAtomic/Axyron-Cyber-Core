"""Durable SQLite task state with atomic creation and guarded transitions."""
from __future__ import annotations
import json
import sqlite3
from datetime import datetime
from pathlib import Path
from threading import RLock
from core.contracts import TaskResult, TaskStatus
from core.state.store import _validate_transition

_SCHEMA_VERSION = 1

class SQLiteStateStore:
    """Local durable state adapter. Task payloads contain results, not request secrets."""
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
        with self._connection:
            self._connection.execute("CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            row = self._connection.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
            if row is None:
                self._connection.execute("INSERT INTO metadata(key,value) VALUES('schema_version',?)", (str(_SCHEMA_VERSION),))
            elif int(row[0]) != _SCHEMA_VERSION:
                raise RuntimeError("unsupported SQLite state schema version")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                status TEXT NOT NULL CHECK(status IN ('pending','running','succeeded','failed','cancelled')),
                payload TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""")
            self._connection.execute("CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status)")

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("state store is closed")

    @staticmethod
    def _encode(result: TaskResult) -> str:
        payload = {
            "task_id": result.task_id,
            "status": result.status.value,
            "output": result.output,
            "error": result.error,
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

    async def create_if_absent(self, result: TaskResult) -> bool:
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

    async def save(self, result: TaskResult) -> None:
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
                self._connection.execute(
                    "UPDATE tasks SET status=?,payload=?,updated_at=? WHERE task_id=?",
                    (result.status.value, payload, result.finished_at.isoformat(), result.task_id),
                )
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    async def get(self, task_id: str) -> TaskResult | None:
        with self._lock:
            self._ensure_open()
            row = self._connection.execute("SELECT payload FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        return self._decode(row[0]) if row else None

    async def list_by_status(self, status: TaskStatus) -> list[TaskResult]:
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute(
                "SELECT payload FROM tasks WHERE status=? ORDER BY updated_at,task_id", (status.value,)
            ).fetchall()
        return [self._decode(row[0]) for row in rows]

    async def recover_interrupted_tasks(self) -> int:
        """Mark unfinished tasks failed; never replay side-effecting cybersecurity actions."""
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                rows = self._connection.execute(
                    "SELECT payload FROM tasks WHERE status IN ('pending','running')"
                ).fetchall()
                now = datetime.now().astimezone()
                for (payload,) in rows:
                    old = self._decode(payload)
                    failed = TaskResult(
                        task_id=old.task_id, status=TaskStatus.FAILED,
                        error="Task interrupted before completion; human review required before retry.",
                        started_at=old.started_at, finished_at=now,
                    )
                    self._connection.execute(
                        "UPDATE tasks SET status='failed',payload=?,updated_at=? WHERE task_id=? AND status IN ('pending','running')",
                        (self._encode(failed), now.isoformat(), old.task_id),
                    )
                self._connection.execute("COMMIT")
                return len(rows)
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    async def integrity_check(self) -> bool:
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute("PRAGMA integrity_check").fetchall()
        return rows == [("ok",)]

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True
