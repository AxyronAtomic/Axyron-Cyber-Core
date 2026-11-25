"""Durable task scheduler with leased claims and fail-closed recovery.

The scheduler persists job intent and execution metadata in SQLite. It never
replays an interrupted job unless the job explicitly declares retry_safe and
has remaining attempts. Non-idempotent or exhausted jobs are moved to FAILED
with human-review metadata instead of being replayed.
"""
from __future__ import annotations

import asyncio
import json
import math
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from pathlib import Path
from threading import RLock
from typing import Awaitable, Callable
from uuid import uuid4

from core.contracts import TaskRequest, TaskResult, TaskStatus


class JobStatus(StrEnum):
    SCHEDULED = "scheduled"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class JobRecord:
    job_id: str
    task_id: str
    task_type: str
    target: str
    requested_by: str
    parameters: dict[str, object]
    status: JobStatus
    attempt: int
    max_attempts: int
    retry_safe: bool
    run_after: datetime
    lease_owner: str | None
    lease_until: datetime | None
    last_error: str | None
    manual_review_required: bool
    created_at: datetime
    updated_at: datetime

    def task_request(self) -> TaskRequest:
        return TaskRequest(
            task_type=self.task_type,
            target=self.target,
            requested_by=self.requested_by,
            parameters=dict(self.parameters),
            task_id=self.task_id,
        )


def _utc(value: datetime | None = None) -> datetime:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(timezone.utc)


def _encode_parameters(parameters: dict[str, object]) -> str:
    if not isinstance(parameters, dict):
        raise TypeError("parameters must be a dictionary")
    return json.dumps(parameters, separators=(",", ":"), sort_keys=True, allow_nan=False)


class SQLiteJobStore:
    """Durable job metadata and lease state stored in a dedicated SQLite DB."""

    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a finite positive number")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._closed = False
        self._connection = sqlite3.connect(
            self.path, timeout=timeout_seconds, isolation_level=None, check_same_thread=False
        )
        try:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA busy_timeout=5000")
            self._initialize()
            try:
                self.path.chmod(0o600)
            except OSError:
                pass
        except Exception:
            self._connection.close()
            self._closed = True
            raise

    def _initialize(self) -> None:
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.execute(
                    "CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                row = self._connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()
                if row and row[0] != "1":
                    raise RuntimeError("unsupported SQLite job schema version")
                self._connection.execute(
                    """CREATE TABLE IF NOT EXISTS jobs (
                        job_id TEXT PRIMARY KEY,
                        task_id TEXT NOT NULL UNIQUE,
                        task_type TEXT NOT NULL,
                        target TEXT NOT NULL,
                        requested_by TEXT NOT NULL,
                        parameters TEXT NOT NULL,
                        status TEXT NOT NULL CHECK(status IN ('scheduled','running','succeeded','failed','cancelled')),
                        attempt INTEGER NOT NULL CHECK(attempt >= 0),
                        max_attempts INTEGER NOT NULL CHECK(max_attempts >= 1),
                        retry_safe INTEGER NOT NULL CHECK(retry_safe IN (0,1)),
                        run_after TEXT NOT NULL,
                        lease_owner TEXT,
                        lease_until TEXT,
                        last_error TEXT,
                        manual_review_required INTEGER NOT NULL CHECK(manual_review_required IN (0,1)),
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )"""
                )
                self._connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_jobs_due ON jobs(status,run_after,job_id)"
                )
                self._connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_jobs_lease ON jobs(status,lease_until)"
                )
                self._connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('schema_version','1') "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
                )
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("job store is closed")

    @staticmethod
    def _decode(row) -> JobRecord:
        try:
            parameters = json.loads(row[5])
            if not isinstance(parameters, dict):
                raise ValueError("parameters must be an object")
            return JobRecord(
                job_id=row[0], task_id=row[1], task_type=row[2], target=row[3],
                requested_by=row[4], parameters=parameters, status=JobStatus(row[6]),
                attempt=int(row[7]), max_attempts=int(row[8]), retry_safe=bool(row[9]),
                run_after=datetime.fromisoformat(row[10]),
                lease_owner=row[11],
                lease_until=datetime.fromisoformat(row[12]) if row[12] else None,
                last_error=row[13], manual_review_required=bool(row[14]),
                created_at=datetime.fromisoformat(row[15]),
                updated_at=datetime.fromisoformat(row[16]),
            )
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeError("corrupt durable job record; refusing recovery") from exc

    def _row(self, job_id: str):
        return self._connection.execute(
            "SELECT job_id,task_id,task_type,target,requested_by,parameters,status,attempt,"
            "max_attempts,retry_safe,run_after,lease_owner,lease_until,last_error,"
            "manual_review_required,created_at,updated_at FROM jobs WHERE job_id=?",
            (job_id,),
        ).fetchone()

    def _create_sync(
        self, task: TaskRequest, *, max_attempts: int, retry_safe: bool, run_after: datetime
    ) -> JobRecord:
        if max_attempts < 1:
            raise ValueError("max_attempts must be positive")
        if not isinstance(retry_safe, bool):
            raise TypeError("retry_safe must be a boolean")
        now = _utc()
        run_after = _utc(run_after)
        record = JobRecord(
            job_id=str(uuid4()), task_id=task.task_id, task_type=task.task_type,
            target=task.target, requested_by=task.requested_by, parameters=dict(task.parameters),
            status=JobStatus.SCHEDULED, attempt=0, max_attempts=max_attempts,
            retry_safe=retry_safe, run_after=run_after, lease_owner=None, lease_until=None,
            last_error=None, manual_review_required=False, created_at=now, updated_at=now,
        )
        with self._lock:
            self._ensure_open()
            try:
                self._connection.execute(
                    """INSERT INTO jobs
                    (job_id,task_id,task_type,target,requested_by,parameters,status,attempt,
                     max_attempts,retry_safe,run_after,lease_owner,lease_until,last_error,
                     manual_review_required,created_at,updated_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (record.job_id,record.task_id,record.task_type,record.target,record.requested_by,
                     _encode_parameters(record.parameters),record.status.value,record.attempt,
                     record.max_attempts,int(record.retry_safe),record.run_after.isoformat(),
                     None,None,None,0,record.created_at.isoformat(),record.updated_at.isoformat()),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("task already has a durable job") from exc
        return record

    def _claim_due_sync(self, owner_id: str, *, lease_seconds: float, limit: int, now: datetime) -> list[JobRecord]:
        if not owner_id.strip():
            raise ValueError("owner_id must be non-empty")
        if lease_seconds <= 0 or limit < 1:
            raise ValueError("lease_seconds and limit must be positive")
        now = _utc(now)
        lease_until = now + timedelta(seconds=lease_seconds)
        claimed: list[JobRecord] = []
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                rows = self._connection.execute(
                    """SELECT job_id FROM jobs
                       WHERE status='scheduled' AND run_after<=?
                       ORDER BY run_after,created_at,job_id LIMIT ?""",
                    (now.isoformat(), limit),
                ).fetchall()
                for (job_id,) in rows:
                    cur = self._connection.execute(
                        """UPDATE jobs SET status='running',attempt=attempt+1,
                           lease_owner=?,lease_until=?,updated_at=?
                           WHERE job_id=? AND status='scheduled'""",
                        (owner_id,lease_until.isoformat(),now.isoformat(),job_id),
                    )
                    if cur.rowcount == 1:
                        claimed.append(self._decode(self._row(job_id)))
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return claimed

    def _recover_expired_sync(self, now: datetime) -> int:
        now = _utc(now)
        recovered = 0
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                rows = self._connection.execute(
                    """SELECT job_id,attempt,max_attempts,retry_safe FROM jobs
                       WHERE status='running' AND lease_until IS NOT NULL AND lease_until<=?""",
                    (now.isoformat(),),
                ).fetchall()
                for job_id, attempt, max_attempts, retry_safe in rows:
                    if bool(retry_safe) and int(attempt) < int(max_attempts):
                        self._connection.execute(
                            """UPDATE jobs SET status='scheduled',lease_owner=NULL,lease_until=NULL,
                               last_error=?,run_after=?,updated_at=?
                               WHERE job_id=? AND status='running'""",
                            ("Worker lease expired; safe retry scheduled.",now.isoformat(),
                             now.isoformat(),job_id),
                        )
                    else:
                        self._connection.execute(
                            """UPDATE jobs SET status='failed',lease_owner=NULL,lease_until=NULL,
                               last_error=?,manual_review_required=1,updated_at=?
                               WHERE job_id=? AND status='running'""",
                            ("Worker lease expired; automatic replay denied; human review required.",
                             now.isoformat(),job_id),
                        )
                    recovered += 1
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return recovered

    def _finish_sync(self, job_id: str, owner_id: str, result: TaskResult) -> JobRecord:
        now = _utc()
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._row(job_id)
                if row is None:
                    raise KeyError("job does not exist")
                job = self._decode(row)
                if job.status is not JobStatus.RUNNING or job.lease_owner != owner_id:
                    raise PermissionError("job lease is not owned by this worker")
                if result.status is TaskStatus.SUCCEEDED:
                    status, error, review, run_after = JobStatus.SUCCEEDED, None, False, now
                elif result.status is TaskStatus.CANCELLED:
                    status, error, review, run_after = JobStatus.CANCELLED, result.error, False, now
                elif job.retry_safe and job.attempt < job.max_attempts:
                    delay = min(3600.0, 2.0 ** max(0, job.attempt - 1))
                    status, error, review = JobStatus.SCHEDULED, result.error or "job failed", False
                    run_after = now + timedelta(seconds=delay)
                else:
                    status, error, review, run_after = JobStatus.FAILED, result.error or "job failed", True, now
                self._connection.execute(
                    """UPDATE jobs SET status=?,lease_owner=NULL,lease_until=NULL,last_error=?,
                       manual_review_required=?,run_after=?,updated_at=?
                       WHERE job_id=? AND status='running' AND lease_owner=?""",
                    (status.value,error,int(review),run_after.isoformat(),now.isoformat(),job_id,owner_id),
                )
                self._connection.execute("COMMIT")
                return self._decode(self._row(job_id))
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _get_sync(self, job_id: str) -> JobRecord | None:
        with self._lock:
            self._ensure_open()
            row = self._row(job_id)
        return self._decode(row) if row else None

    def _cancel_sync(self, job_id: str) -> bool:
        now = _utc()
        with self._lock:
            self._ensure_open()
            cur = self._connection.execute(
                """UPDATE jobs SET status='cancelled',lease_owner=NULL,lease_until=NULL,
                   last_error='Cancelled before execution.',updated_at=?
                   WHERE job_id=? AND status='scheduled'""",
                (now.isoformat(),job_id),
            )
            return cur.rowcount == 1

    async def create(self, task: TaskRequest, *, max_attempts: int = 1,
                     retry_safe: bool = False, run_after: datetime | None = None) -> JobRecord:
        return await asyncio.to_thread(
            self._create_sync, task, max_attempts=max_attempts, retry_safe=retry_safe,
            run_after=run_after or _utc()
        )

    async def claim_due(self, owner_id: str, *, lease_seconds: float = 60.0,
                        limit: int = 1, now: datetime | None = None) -> list[JobRecord]:
        return await asyncio.to_thread(
            self._claim_due_sync, owner_id, lease_seconds=lease_seconds, limit=limit,
            now=now or _utc()
        )

    async def recover_expired(self, *, now: datetime | None = None) -> int:
        return await asyncio.to_thread(self._recover_expired_sync, now or _utc())

    async def finish(self, job_id: str, owner_id: str, result: TaskResult) -> JobRecord:
        return await asyncio.to_thread(self._finish_sync, job_id, owner_id, result)

    async def get(self, job_id: str) -> JobRecord | None:
        return await asyncio.to_thread(self._get_sync, job_id)

    async def cancel(self, job_id: str) -> bool:
        return await asyncio.to_thread(self._cancel_sync, job_id)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True


class DurableScheduler:
    """Bounded async worker over SQLite jobs.

    The executor must dispatch through the orchestrator/security kernel. The
    scheduler only controls durable timing, leasing and retry/recovery; it is
    not an authorization boundary.
    """

    def __init__(
        self,
        store: SQLiteJobStore,
        executor: Callable[[TaskRequest], Awaitable[TaskResult]],
        *,
        worker_id: str | None = None,
        lease_seconds: float = 60.0,
        batch_size: int = 1,
        idle_seconds: float = 0.5,
    ) -> None:
        if lease_seconds <= 0 or batch_size < 1 or idle_seconds <= 0:
            raise ValueError("lease_seconds, batch_size and idle_seconds must be positive")
        self._store = store
        self._executor = executor
        self._worker_id = worker_id or str(uuid4())
        self._lease_seconds = lease_seconds
        self._batch_size = batch_size
        self._idle_seconds = idle_seconds

    async def run_once(self) -> int:
        await self._store.recover_expired()
        jobs = await self._store.claim_due(
            self._worker_id, lease_seconds=self._lease_seconds, limit=self._batch_size
        )
        for job in jobs:
            try:
                result = await self._executor(job.task_request())
                if not isinstance(result, TaskResult):
                    result = TaskResult(job.task_id, TaskStatus.FAILED, error="scheduler executor returned an invalid result")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                result = TaskResult(job.task_id, TaskStatus.FAILED, error=f"{type(exc).__name__}: scheduler executor failed")
            await self._store.finish(job.job_id, self._worker_id, result)
        return len(jobs)

    async def run(self, *, stop_event: asyncio.Event | None = None,
                  max_iterations: int | None = None,
                  max_runtime_seconds: float | None = None) -> int:
        if max_iterations is not None and max_iterations < 1:
            raise ValueError("max_iterations must be positive")
        if max_runtime_seconds is not None and max_runtime_seconds <= 0:
            raise ValueError("max_runtime_seconds must be positive")
        started = asyncio.get_running_loop().time()
        iterations = 0
        while stop_event is None or not stop_event.is_set():
            if max_iterations is not None and iterations >= max_iterations:
                break
            if max_runtime_seconds is not None and asyncio.get_running_loop().time() - started >= max_runtime_seconds:
                break
            await self.run_once()
            iterations += 1
            if stop_event is not None and stop_event.is_set():
                break
            await asyncio.sleep(self._idle_seconds)
        return iterations
