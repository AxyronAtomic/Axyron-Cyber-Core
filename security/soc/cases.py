"""Durable SOC case and finding management with scoped evidence references.

This module records analyst workflow state. It does not decide whether a finding is
true, authenticate caller identity, or make a security authorization decision.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from threading import RLock
from typing import Any
from uuid import uuid4


class Severity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CaseStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


_ALLOWED_TRANSITIONS = {
    CaseStatus.OPEN: {CaseStatus.INVESTIGATING, CaseStatus.CLOSED},
    CaseStatus.INVESTIGATING: {CaseStatus.CONTAINED, CaseStatus.RESOLVED, CaseStatus.CLOSED},
    CaseStatus.CONTAINED: {CaseStatus.INVESTIGATING, CaseStatus.RESOLVED},
    CaseStatus.RESOLVED: {CaseStatus.INVESTIGATING, CaseStatus.CLOSED},
    CaseStatus.CLOSED: set(),
}


@dataclass(frozen=True, slots=True)
class SOCCase:
    case_id: str
    task_id: str
    principal_id: str
    title: str
    description: str
    severity: Severity
    status: CaseStatus
    created_at: datetime
    updated_at: datetime
    digest: str


@dataclass(frozen=True, slots=True)
class SecurityFinding:
    finding_id: str
    case_id: str
    task_id: str
    principal_id: str
    title: str
    description: str
    severity: Severity
    confidence: float
    evidence_ids: tuple[str, ...]
    receipt_ids: tuple[str, ...]
    created_at: datetime
    digest: str


@dataclass(frozen=True, slots=True)
class SOCCaseEvent:
    event_id: str
    case_id: str
    task_id: str
    principal_id: str
    event_type: str
    payload: dict[str, Any]
    occurred_at: datetime
    previous_digest: str
    digest: str


def _required(value: str, name: str, limit: int = 4096) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{name} must be a non-empty string of at most {limit} characters")
    return value.strip()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def _hash(domain: str, value: Any) -> str:
    return sha256((domain + "\\0" + _canonical(value)).encode("utf-8")).hexdigest()


class SQLiteSOCCaseStore:
    """SQLite-backed case/finding store with a per-case append-only event chain.

    Evidence and execution-receipt IDs are accepted only if the supplied stores
    return matching records for the same task and principal. The IDs remain
    references; evidence bytes and receipt payloads are not copied into cases.
    """

    def __init__(self, path: str | Path, *, evidence_store=None,
                 receipt_store=None, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive number")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.evidence_store = evidence_store
        self.receipt_store = receipt_store
        self._lock = RLock()
        self._closed = False
        self._db = sqlite3.connect(self.path, timeout=float(timeout_seconds),
                                   isolation_level=None, check_same_thread=False)
        try:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA busy_timeout=5000")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS soc_cases (
                    case_id TEXT PRIMARY KEY, task_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL, status TEXT NOT NULL,
                    payload TEXT NOT NULL, digest TEXT NOT NULL,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_soc_cases_scope
                    ON soc_cases(principal_id, status, updated_at);
                CREATE TABLE IF NOT EXISTS soc_findings (
                    finding_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL REFERENCES soc_cases(case_id) ON DELETE RESTRICT,
                    task_id TEXT NOT NULL, principal_id TEXT NOT NULL,
                    payload TEXT NOT NULL, digest TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_soc_findings_scope
                    ON soc_findings(case_id, principal_id, created_at);
                CREATE TABLE IF NOT EXISTS soc_case_events (
                    event_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL REFERENCES soc_cases(case_id) ON DELETE RESTRICT,
                    sequence INTEGER NOT NULL CHECK(sequence > 0),
                    task_id TEXT NOT NULL, principal_id TEXT NOT NULL,
                    payload TEXT NOT NULL, previous_digest TEXT NOT NULL,
                    digest TEXT NOT NULL, occurred_at TEXT NOT NULL,
                    UNIQUE(case_id, sequence)
                );
                CREATE INDEX IF NOT EXISTS idx_soc_events_case
                    ON soc_case_events(case_id, sequence);
                CREATE TABLE IF NOT EXISTS soc_finding_fingerprints (
                    principal_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    PRIMARY KEY(principal_id, task_id, fingerprint)
                );
                CREATE TABLE IF NOT EXISTS soc_evidence_outbox (
                    outbox_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending','delivered')),
                    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
                    last_error TEXT,
                    next_attempt_at TEXT,
                    dead_letter INTEGER NOT NULL DEFAULT 0 CHECK(dead_letter IN (0,1)),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_soc_evidence_outbox_pending
                    ON soc_evidence_outbox(status, created_at, outbox_id);
                CREATE TABLE IF NOT EXISTS soc_source_checkpoints (
                    principal_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    cursor TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(principal_id, source_id)
                );
                CREATE TABLE IF NOT EXISTS soc_source_runtime (
                    principal_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    consecutive_failures INTEGER NOT NULL CHECK(consecutive_failures >= 0),
                    next_poll_at TEXT NOT NULL,
                    last_success_at TEXT,
                    last_error TEXT,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(principal_id, source_id)
                );
                CREATE TABLE IF NOT EXISTS soc_source_leases (
                    principal_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    lease_until TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(principal_id, source_id)
                );
                CREATE TRIGGER IF NOT EXISTS soc_findings_no_update
                    BEFORE UPDATE ON soc_findings BEGIN
                    SELECT RAISE(ABORT, 'SOC findings are append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS soc_findings_no_delete
                    BEFORE DELETE ON soc_findings BEGIN
                    SELECT RAISE(ABORT, 'SOC findings are append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS soc_events_no_update
                    BEFORE UPDATE ON soc_case_events BEGIN
                    SELECT RAISE(ABORT, 'SOC case events are append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS soc_events_no_delete
                    BEFORE DELETE ON soc_case_events BEGIN
                    SELECT RAISE(ABORT, 'SOC case events are append-only');
                END;
            """)
            columns = {row[1] for row in self._db.execute("PRAGMA table_info(soc_evidence_outbox)")}
            if "next_attempt_at" not in columns:
                self._db.execute("ALTER TABLE soc_evidence_outbox ADD COLUMN next_attempt_at TEXT")
                self._db.execute("UPDATE soc_evidence_outbox SET next_attempt_at=created_at")
            if "dead_letter" not in columns:
                self._db.execute("ALTER TABLE soc_evidence_outbox ADD COLUMN dead_letter INTEGER NOT NULL DEFAULT 0 CHECK(dead_letter IN (0,1))")
            self._db.execute("CREATE INDEX IF NOT EXISTS idx_soc_outbox_due ON soc_evidence_outbox(principal_id,status,dead_letter,next_attempt_at,created_at)")
            try:
                self.path.chmod(0o600)
            except OSError:
                pass
        except Exception:
            self._db.close()
            self._closed = True
            raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("SOC case store is closed")

    @contextmanager
    def transaction(self):
        """Serialize a complete SOC write batch across threads and processes."""
        with self._lock:
            self._ensure_open()
            if self._db.in_transaction:
                raise RuntimeError("cannot start a top-level SOC transaction inside another transaction")
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def claim_fingerprint(self, *, task_id: str, principal_id: str,
                          fingerprint: str) -> bool:
        """Atomically claim a scoped deduplication key inside a write transaction."""
        task_id = _required(task_id, "task_id", 256)
        principal_id = _required(principal_id, "principal_id", 256)
        fingerprint = _required(fingerprint, "fingerprint", 64)
        with self._lock:
            self._ensure_open()
            if not self._db.in_transaction:
                raise RuntimeError("fingerprint claims require an active SOC transaction")
            cursor = self._db.execute(
                "INSERT OR IGNORE INTO soc_finding_fingerprints(principal_id,task_id,fingerprint) "
                "VALUES(?,?,?)", (principal_id, task_id, fingerprint),
            )
            return cursor.rowcount == 1

    def enqueue_evidence_delivery(
        self, *, outbox_id: str, task_id: str, principal_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Persist an immutable, idempotent evidence-delivery intent."""
        outbox_id = _required(outbox_id, "outbox_id", 128)
        task_id = _required(task_id, "task_id", 256)
        principal_id = _required(principal_id, "principal_id", 256)
        if not isinstance(payload, dict):
            raise TypeError("payload must be a dictionary")
        encoded = _canonical(payload)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._ensure_open()
            owns_transaction = not self._db.in_transaction
            if owns_transaction:
                self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT task_id,principal_id,payload,status,attempts,last_error "
                    "FROM soc_evidence_outbox WHERE outbox_id=?", (outbox_id,)
                ).fetchone()
                if row is not None:
                    if row[0] != task_id or row[1] != principal_id or row[2] != encoded:
                        raise ValueError("outbox id already exists with different immutable content")
                    result = {
                        "outbox_id": outbox_id, "task_id": row[0],
                        "principal_id": row[1], "payload": json.loads(row[2]),
                        "status": row[3], "attempts": int(row[4]), "last_error": row[5],
                    }
                else:
                    self._db.execute(
                        "INSERT INTO soc_evidence_outbox(outbox_id,task_id,principal_id,payload,status,attempts,last_error,next_attempt_at,dead_letter,created_at,updated_at) "
                        "VALUES(?,?,?,?, 'pending',0,NULL,?,0,?,?)",
                        (outbox_id, task_id, principal_id, encoded, now, now, now),
                    )
                    result = {
                        "outbox_id": outbox_id, "task_id": task_id,
                        "principal_id": principal_id, "payload": payload,
                        "status": "pending", "attempts": 0, "last_error": None,
                    }
                if owns_transaction:
                    self._db.execute("COMMIT")
                return result
            except BaseException:
                if owns_transaction and self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def list_pending_evidence_deliveries(
        self, *, limit: int = 100,
    ) -> tuple[dict[str, Any], ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._ensure_open()
            rows = self._db.execute(
                "SELECT outbox_id,task_id,principal_id,payload,status,attempts,last_error,next_attempt_at "
                "FROM soc_evidence_outbox WHERE status='pending' AND dead_letter=0 "
                "AND (next_attempt_at IS NULL OR next_attempt_at<=?) "
                "ORDER BY created_at,outbox_id LIMIT ?", (now, limit),
            ).fetchall()
        return tuple({
            "outbox_id": row[0], "task_id": row[1], "principal_id": row[2],
            "payload": json.loads(row[3]), "status": row[4],
            "attempts": int(row[5]), "last_error": row[6],
            "next_attempt_at": None if row[7] is None else datetime.fromisoformat(row[7]),
        } for row in rows)

    def record_evidence_delivery_failure(
        self, *, outbox_id: str, error: str, retry_delay_seconds: int = 1,
        max_attempts: int = 8,
    ) -> bool:
        outbox_id = _required(outbox_id, "outbox_id", 128)
        error = _required(error, "error", 2000)
        if isinstance(retry_delay_seconds, bool) or not isinstance(retry_delay_seconds, int) or not 0 <= retry_delay_seconds <= 86400:
            raise ValueError("retry_delay_seconds must be between 0 and 86400")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or not 1 <= max_attempts <= 100:
            raise ValueError("max_attempts must be between 1 and 100")
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        with self._lock:
            self._ensure_open()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT attempts FROM soc_evidence_outbox WHERE outbox_id=? AND status='pending' AND dead_letter=0",
                    (outbox_id,),
                ).fetchone()
                if row is None:
                    self._db.execute("ROLLBACK")
                    return False
                attempts = int(row[0]) + 1
                dead = attempts >= max_attempts
                next_attempt = now_dt.timestamp() + retry_delay_seconds
                next_text = datetime.fromtimestamp(next_attempt, timezone.utc).isoformat()
                cursor = self._db.execute(
                    "UPDATE soc_evidence_outbox SET attempts=?,last_error=?,next_attempt_at=?,dead_letter=?,updated_at=? "
                    "WHERE outbox_id=? AND status='pending' AND dead_letter=0",
                    (attempts, error, next_text, int(dead), now, outbox_id),
                )
                self._db.execute("COMMIT")
                return cursor.rowcount == 1
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def get_dead_letter_evidence_delivery(
        self, *, outbox_id: str, principal_id: str,
    ) -> dict[str, Any] | None:
        """Read one dead-letter intent only inside its authenticated principal scope."""
        outbox_id = _required(outbox_id, "outbox_id", 128)
        principal_id = _required(principal_id, "principal_id", 256)
        with self._lock:
            self._ensure_open()
            row = self._db.execute(
                "SELECT outbox_id,task_id,principal_id,payload,attempts,last_error "
                "FROM soc_evidence_outbox WHERE outbox_id=? AND principal_id=? "
                "AND status='pending' AND dead_letter=1",
                (outbox_id, principal_id),
            ).fetchone()
        if row is None:
            return None
        return {
            "outbox_id": row[0], "task_id": row[1], "principal_id": row[2],
            "payload": json.loads(row[3]), "attempts": int(row[4]),
            "last_error": row[5],
        }

    def requeue_dead_letter_evidence_delivery(
        self, *, outbox_id: str, principal_id: str,
    ) -> bool:
        """Explicitly requeue a dead letter without erasing its retry history."""
        outbox_id = _required(outbox_id, "outbox_id", 128)
        principal_id = _required(principal_id, "principal_id", 256)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._ensure_open()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cursor = self._db.execute(
                    "UPDATE soc_evidence_outbox SET dead_letter=0,next_attempt_at=?,updated_at=? "
                    "WHERE outbox_id=? AND principal_id=? AND status='pending' AND dead_letter=1",
                    (now, now, outbox_id, principal_id),
                )
                self._db.execute("COMMIT")
                return cursor.rowcount == 1
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def evidence_outbox_metrics(self, *, principal_id: str) -> dict[str, int | float | None]:
        principal_id = _required(principal_id, "principal_id", 256)
        now = datetime.now(timezone.utc)
        with self._lock:
            self._ensure_open()
            rows = self._db.execute(
                "SELECT status,dead_letter,created_at,next_attempt_at FROM soc_evidence_outbox WHERE principal_id=?",
                (principal_id,),
            ).fetchall()
        pending = sum(1 for row in rows if row[0] == "pending" and not row[1])
        dead = sum(1 for row in rows if row[1])
        delivered = sum(1 for row in rows if row[0] == "delivered")
        due = sum(1 for row in rows if row[0] == "pending" and not row[1] and (row[3] is None or datetime.fromisoformat(row[3]) <= now))
        oldest = [datetime.fromisoformat(row[2]) for row in rows if row[0] == "pending" and not row[1]]
        age = None if not oldest else max(0.0, (now - min(oldest)).total_seconds())
        return {"pending": pending, "due": due, "delivered": delivered, "dead_letter": dead, "oldest_pending_age_seconds": age}

    def mark_evidence_delivered(self, *, outbox_id: str) -> bool:
        outbox_id = _required(outbox_id, "outbox_id", 128)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._ensure_open()
            cursor = self._db.execute(
                "UPDATE soc_evidence_outbox SET status='delivered',last_error=NULL,updated_at=? "
                "WHERE outbox_id=? AND status='pending'",
                (now, outbox_id),
            )
            return cursor.rowcount == 1

    def get_source_runtime(self, *, principal_id: str, source_id: str) -> dict[str, Any] | None:
        principal_id = _required(principal_id, "principal_id", 256)
        source_id = _required(source_id, "source_id", 128)
        with self._lock:
            self._ensure_open()
            row = self._db.execute(
                "SELECT consecutive_failures,next_poll_at,last_success_at,last_error "
                "FROM soc_source_runtime WHERE principal_id=? AND source_id=?",
                (principal_id, source_id),
            ).fetchone()
        if row is None:
            return None
        return {
            "consecutive_failures": int(row[0]),
            "next_poll_at": datetime.fromisoformat(row[1]),
            "last_success_at": None if row[2] is None else datetime.fromisoformat(row[2]),
            "last_error": row[3],
        }

    def save_source_runtime(
        self, *, principal_id: str, source_id: str,
        consecutive_failures: int, next_poll_at: datetime,
        last_success_at: datetime | None, last_error: str | None,
    ) -> None:
        principal_id = _required(principal_id, "principal_id", 256)
        source_id = _required(source_id, "source_id", 128)
        if (
            isinstance(consecutive_failures, bool)
            or not isinstance(consecutive_failures, int)
            or consecutive_failures < 0
        ):
            raise ValueError("consecutive_failures must be a non-negative integer")
        if next_poll_at.tzinfo is None:
            raise ValueError("next_poll_at must be timezone-aware")
        if last_success_at is not None and last_success_at.tzinfo is None:
            raise ValueError("last_success_at must be timezone-aware")
        if last_error is not None:
            last_error = _required(last_error, "last_error", 2000)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._ensure_open()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "INSERT INTO soc_source_runtime("
                    "principal_id,source_id,consecutive_failures,next_poll_at,"
                    "last_success_at,last_error,updated_at) VALUES(?,?,?,?,?,?,?) "
                    "ON CONFLICT(principal_id,source_id) DO UPDATE SET "
                    "consecutive_failures=excluded.consecutive_failures,"
                    "next_poll_at=excluded.next_poll_at,"
                    "last_success_at=excluded.last_success_at,"
                    "last_error=excluded.last_error,"
                    "updated_at=excluded.updated_at",
                    (
                        principal_id, source_id, consecutive_failures,
                        next_poll_at.isoformat(),
                        None if last_success_at is None else last_success_at.isoformat(),
                        last_error, now,
                    ),
                )
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def acquire_source_lease(
        self, *, principal_id: str, source_id: str, owner_id: str,
        lease_until: datetime,
    ) -> bool:
        principal_id = _required(principal_id, "principal_id", 256)
        source_id = _required(source_id, "source_id", 128)
        owner_id = _required(owner_id, "owner_id", 128)
        if lease_until.tzinfo is None:
            raise ValueError("lease_until must be timezone-aware")
        now = datetime.now(timezone.utc)
        with self._lock:
            self._ensure_open()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT owner_id,lease_until FROM soc_source_leases "
                    "WHERE principal_id=? AND source_id=?",
                    (principal_id, source_id),
                ).fetchone()
                if row is not None:
                    current_until = datetime.fromisoformat(row[1])
                    if current_until > now and row[0] != owner_id:
                        self._db.execute("ROLLBACK")
                        return False
                self._db.execute(
                    "INSERT INTO soc_source_leases(principal_id,source_id,owner_id,lease_until,updated_at) "
                    "VALUES(?,?,?,?,?) ON CONFLICT(principal_id,source_id) DO UPDATE SET "
                    "owner_id=excluded.owner_id,lease_until=excluded.lease_until,updated_at=excluded.updated_at",
                    (principal_id, source_id, owner_id, lease_until.isoformat(), now.isoformat()),
                )
                self._db.execute("COMMIT")
                return True
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def renew_source_lease(
        self, *, principal_id: str, source_id: str, owner_id: str,
        lease_until: datetime,
    ) -> bool:
        principal_id = _required(principal_id, "principal_id", 256)
        source_id = _required(source_id, "source_id", 128)
        owner_id = _required(owner_id, "owner_id", 128)
        if lease_until.tzinfo is None:
            raise ValueError("lease_until must be timezone-aware")
        with self._lock:
            self._ensure_open()
            cursor = self._db.execute(
                "UPDATE soc_source_leases SET lease_until=?,updated_at=? "
                "WHERE principal_id=? AND source_id=? AND owner_id=?",
                (lease_until.isoformat(), datetime.now(timezone.utc).isoformat(),
                 principal_id, source_id, owner_id),
            )
            return cursor.rowcount == 1

    def release_source_lease(
        self, *, principal_id: str, source_id: str, owner_id: str,
    ) -> bool:
        principal_id = _required(principal_id, "principal_id", 256)
        source_id = _required(source_id, "source_id", 128)
        owner_id = _required(owner_id, "owner_id", 128)
        with self._lock:
            self._ensure_open()
            cursor = self._db.execute(
                "DELETE FROM soc_source_leases WHERE principal_id=? AND source_id=? AND owner_id=?",
                (principal_id, source_id, owner_id),
            )
            return cursor.rowcount == 1

    def get_source_cursor(self, *, principal_id: str, source_id: str | None) -> str | None:
        principal_id = _required(principal_id, "principal_id", 256)
        if source_id is None:
            return None
        source_id = _required(source_id, "source_id", 128)
        with self._lock:
            self._ensure_open()
            row = self._db.execute(
                "SELECT cursor FROM soc_source_checkpoints WHERE principal_id=? AND source_id=?",
                (principal_id, source_id),
            ).fetchone()
            return None if row is None else row[0]

    def save_source_cursor(self, *, principal_id: str, source_id: str,
                           cursor: str) -> None:
        principal_id = _required(principal_id, "principal_id", 256)
        source_id = _required(source_id, "source_id", 128)
        cursor = _required(cursor, "cursor", 512)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._ensure_open()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "INSERT INTO soc_source_checkpoints(principal_id,source_id,cursor,updated_at) "
                    "VALUES(?,?,?,?) "
                    "ON CONFLICT(principal_id,source_id) DO UPDATE SET "
                    "cursor=excluded.cursor,updated_at=excluded.updated_at",
                    (principal_id, source_id, cursor, now),
                )
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    @staticmethod
    def _case_payload(case: SOCCase) -> dict[str, Any]:
        return {
            "case_id": case.case_id, "task_id": case.task_id,
            "principal_id": case.principal_id, "title": case.title,
            "description": case.description, "severity": case.severity.value,
            "status": case.status.value, "created_at": case.created_at.isoformat(),
            "updated_at": case.updated_at.isoformat(),
        }

    @staticmethod
    def _finding_payload(finding: SecurityFinding) -> dict[str, Any]:
        return {
            "finding_id": finding.finding_id, "case_id": finding.case_id,
            "task_id": finding.task_id, "principal_id": finding.principal_id,
            "title": finding.title, "description": finding.description,
            "severity": finding.severity.value, "confidence": finding.confidence,
            "evidence_ids": list(finding.evidence_ids),
            "receipt_ids": list(finding.receipt_ids),
            "created_at": finding.created_at.isoformat(),
        }

    @staticmethod
    def _decode_case(payload: str, digest: str) -> SOCCase:
        try:
            data = json.loads(payload)
            expected = _hash("axyron-soc-case-v1", data)
            if expected != digest:
                raise ValueError("case digest mismatch")
            return SOCCase(
                data["case_id"], data["task_id"], data["principal_id"],
                data["title"], data["description"], Severity(data["severity"]),
                CaseStatus(data["status"]), datetime.fromisoformat(data["created_at"]),
                datetime.fromisoformat(data["updated_at"]), digest,
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeError("corrupt SOC case; refusing retrieval") from exc

    @staticmethod
    def _decode_finding(payload: str, digest: str) -> SecurityFinding:
        try:
            data = json.loads(payload)
            if _hash("axyron-soc-finding-v1", data) != digest:
                raise ValueError("finding digest mismatch")
            return SecurityFinding(
                data["finding_id"], data["case_id"], data["task_id"],
                data["principal_id"], data["title"], data["description"],
                Severity(data["severity"]), float(data["confidence"]),
                tuple(data["evidence_ids"]), tuple(data["receipt_ids"]),
                datetime.fromisoformat(data["created_at"]), digest,
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeError("corrupt SOC finding; refusing retrieval") from exc

    def _append_event_sync(self, case_id: str, task_id: str, principal_id: str,
                           event_type: str, payload: dict[str, Any],
                           occurred_at: datetime) -> SOCCaseEvent:
        row = self._db.execute(
            "SELECT sequence,digest FROM soc_case_events WHERE case_id=? "
            "ORDER BY sequence DESC LIMIT 1", (case_id,)
        ).fetchone()
        sequence = (row[0] + 1) if row else 1
        previous = row[1] if row else ""
        event_id = str(uuid4())
        body = {
            "event_id": event_id, "case_id": case_id, "sequence": sequence,
            "task_id": task_id, "principal_id": principal_id,
            "event_type": event_type, "payload": payload,
            "occurred_at": occurred_at.isoformat(), "previous_digest": previous,
        }
        digest = _hash("axyron-soc-event-v1", body)
        self._db.execute(
            "INSERT INTO soc_case_events(event_id,case_id,sequence,task_id,principal_id,"
            "payload,previous_digest,digest,occurred_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (event_id, case_id, sequence, task_id, principal_id, _canonical(body),
             previous, digest, occurred_at.isoformat()),
        )
        return SOCCaseEvent(event_id, case_id, task_id, principal_id,
                            event_type, payload, occurred_at, previous, digest)

    def create_case(self, *, task_id: str, principal_id: str, title: str,
                    description: str, severity: Severity) -> SOCCase:
        task_id = _required(task_id, "task_id", 256)
        principal_id = _required(principal_id, "principal_id", 256)
        title = _required(title, "title", 240)
        if not isinstance(description, str) or len(description) > 12000:
            raise ValueError("description must be text of at most 12000 characters")
        if not isinstance(severity, Severity):
            raise TypeError("severity must be a Severity")
        now = datetime.now(timezone.utc)
        case_id = str(uuid4())
        payload = {
            "case_id": case_id, "task_id": task_id, "principal_id": principal_id,
            "title": title, "description": description, "severity": severity.value,
            "status": CaseStatus.OPEN.value, "created_at": now.isoformat(),
            "updated_at": now.isoformat(),
        }
        digest = _hash("axyron-soc-case-v1", payload)
        case = SOCCase(case_id, task_id, principal_id, title, description,
                       severity, CaseStatus.OPEN, now, now, digest)
        with self._lock:
            self._ensure_open()
            owns_transaction = not self._db.in_transaction
            if owns_transaction:
                self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "INSERT INTO soc_cases VALUES(?,?,?,?,?,?,?,?)",
                    (case_id, task_id, principal_id, CaseStatus.OPEN.value,
                     _canonical(payload), digest, now.isoformat(), now.isoformat()),
                )
                self._append_event_sync(case_id, task_id, principal_id, "case.created",
                                        {"severity": severity.value, "title": title}, now)
                if owns_transaction:
                    self._db.execute("COMMIT")
            except Exception:
                if owns_transaction and self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return case

    def _validate_references(self, *, task_id: str, principal_id: str,
                             evidence_ids: tuple[str, ...],
                             receipt_ids: tuple[str, ...]) -> None:
        if len(set(evidence_ids)) != len(evidence_ids) or len(set(receipt_ids)) != len(receipt_ids):
            raise ValueError("evidence and receipt references must be unique")
        if evidence_ids:
            if self.evidence_store is None:
                raise ValueError("evidence_store is required to validate evidence references")
            if not self.evidence_store.verify():
                raise RuntimeError("evidence store integrity verification failed")
            records = self.evidence_store.list_for_task(task_id, principal_id=principal_id)
            available = {item.evidence_id for item in records}
            if not set(evidence_ids).issubset(available):
                raise PermissionError("evidence reference is missing or outside task/principal scope")
        if receipt_ids:
            if self.receipt_store is None:
                raise ValueError("receipt_store is required to validate execution receipt references")
            if not self.receipt_store.verify():
                raise RuntimeError("execution receipt store integrity verification failed")
            records = self.receipt_store.list_for_task(task_id, principal_id=principal_id)
            available = {item.receipt_id for item in records}
            if not set(receipt_ids).issubset(available):
                raise PermissionError("receipt reference is missing or outside task/principal scope")

    def add_finding(self, *, case_id: str, task_id: str, principal_id: str,
                    title: str, description: str, severity: Severity,
                    confidence: float, evidence_ids=(), receipt_ids=()) -> SecurityFinding:
        case_id = _required(case_id, "case_id", 64)
        task_id = _required(task_id, "task_id", 256)
        principal_id = _required(principal_id, "principal_id", 256)
        title = _required(title, "title", 240)
        if not isinstance(description, str) or len(description) > 12000:
            raise ValueError("description must be text of at most 12000 characters")
        if not isinstance(severity, Severity):
            raise TypeError("severity must be a Severity")
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0.0 <= confidence <= 1.0:
            raise ValueError("confidence must be a number between 0 and 1")
        evidence_ids = tuple(_required(x, "evidence_id", 128) for x in evidence_ids)
        receipt_ids = tuple(_required(x, "receipt_id", 128) for x in receipt_ids)
        self._validate_references(task_id=task_id, principal_id=principal_id,
                                  evidence_ids=evidence_ids, receipt_ids=receipt_ids)
        now = datetime.now(timezone.utc)
        finding_id = str(uuid4())
        payload = {
            "finding_id": finding_id, "case_id": case_id, "task_id": task_id,
            "principal_id": principal_id, "title": title, "description": description,
            "severity": severity.value, "confidence": float(confidence),
            "evidence_ids": list(evidence_ids), "receipt_ids": list(receipt_ids),
            "created_at": now.isoformat(),
        }
        digest = _hash("axyron-soc-finding-v1", payload)
        finding = SecurityFinding(finding_id, case_id, task_id, principal_id,
                                  title, description, severity, float(confidence),
                                  evidence_ids, receipt_ids, now, digest)
        with self._lock:
            self._ensure_open()
            owns_transaction = not self._db.in_transaction
            if owns_transaction:
                self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT task_id,principal_id,status FROM soc_cases WHERE case_id=?",
                    (case_id,),
                ).fetchone()
                if row is None:
                    raise KeyError("SOC case does not exist")
                if row[0] != task_id or row[1] != principal_id:
                    raise PermissionError("case is outside task/principal scope")
                if row[2] in (CaseStatus.RESOLVED.value, CaseStatus.CLOSED.value):
                    raise ValueError("cannot add findings to a resolved or closed case")
                self._db.execute(
                    "INSERT INTO soc_findings VALUES(?,?,?,?,?,?,?)",
                    (finding_id, case_id, task_id, principal_id,
                     _canonical(payload), digest, now.isoformat()),
                )
                self._append_event_sync(case_id, task_id, principal_id, "finding.added",
                                        {"finding_id": finding_id, "severity": severity.value,
                                         "confidence": float(confidence),
                                         "evidence_ids": list(evidence_ids),
                                         "receipt_ids": list(receipt_ids)}, now)
                if owns_transaction:
                    self._db.execute("COMMIT")
            except Exception:
                if owns_transaction and self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return finding

    def transition_case(self, *, case_id: str, task_id: str, principal_id: str,
                        new_status: CaseStatus, reason: str) -> SOCCase:
        case_id = _required(case_id, "case_id", 64)
        task_id = _required(task_id, "task_id", 256)
        principal_id = _required(principal_id, "principal_id", 256)
        reason = _required(reason, "reason", 2000)
        if not isinstance(new_status, CaseStatus):
            raise TypeError("new_status must be a CaseStatus")
        now = datetime.now(timezone.utc)
        with self._lock:
            self._ensure_open()
            owns_transaction = not self._db.in_transaction
            if owns_transaction:
                self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT payload,digest,task_id,principal_id FROM soc_cases WHERE case_id=?",
                    (case_id,),
                ).fetchone()
                if row is None:
                    raise KeyError("SOC case does not exist")
                if row[2] != task_id or row[3] != principal_id:
                    raise PermissionError("case is outside task/principal scope")
                current = self._decode_case(row[0], row[1])
                if new_status not in _ALLOWED_TRANSITIONS[current.status]:
                    raise ValueError(f"invalid case transition: {current.status.value} -> {new_status.value}")
                payload = self._case_payload(SOCCase(
                    current.case_id, current.task_id, current.principal_id,
                    current.title, current.description, current.severity,
                    new_status, current.created_at, now, "",
                ))
                digest = _hash("axyron-soc-case-v1", payload)
                self._db.execute(
                    "UPDATE soc_cases SET status=?,payload=?,digest=?,updated_at=? WHERE case_id=?",
                    (new_status.value, _canonical(payload), digest, now.isoformat(), case_id),
                )
                self._append_event_sync(case_id, task_id, principal_id, "case.status_changed",
                                        {"from": current.status.value, "to": new_status.value,
                                         "reason": reason}, now)
                if owns_transaction:
                    self._db.execute("COMMIT")
            except Exception:
                if owns_transaction and self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return self.get_case(case_id=case_id, principal_id=principal_id)

    def get_case(self, *, case_id: str, principal_id: str) -> SOCCase | None:
        case_id = _required(case_id, "case_id", 64)
        principal_id = _required(principal_id, "principal_id", 256)
        with self._lock:
            self._ensure_open()
            row = self._db.execute(
                "SELECT payload,digest FROM soc_cases WHERE case_id=? AND principal_id=?",
                (case_id, principal_id),
            ).fetchone()
        return self._decode_case(*row) if row else None

    def list_cases(self, *, principal_id: str, statuses=None, limit: int = 100) -> tuple[SOCCase, ...]:
        principal_id = _required(principal_id, "principal_id", 256)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("limit must be an integer between 1 and 500")
        values = None if statuses is None else tuple(
            x.value if isinstance(x, CaseStatus) else str(x) for x in statuses
        )
        if values is not None and any(x not in {s.value for s in CaseStatus} for x in values):
            raise ValueError("unknown case status filter")
        query = "SELECT payload,digest FROM soc_cases WHERE principal_id=?"
        args: list[Any] = [principal_id]
        if values is not None:
            if not values:
                return ()
            query += " AND status IN (" + ",".join("?" for _ in values) + ")"
            args.extend(values)
        query += " ORDER BY updated_at DESC,case_id LIMIT ?"
        args.append(limit)
        with self._lock:
            self._ensure_open()
            rows = self._db.execute(query, args).fetchall()
        return tuple(self._decode_case(*row) for row in rows)

    def list_findings(self, *, case_id: str, principal_id: str,
                      limit: int = 200) -> tuple[SecurityFinding, ...]:
        case_id = _required(case_id, "case_id", 64)
        principal_id = _required(principal_id, "principal_id", 256)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")
        with self._lock:
            self._ensure_open()
            owner = self._db.execute(
                "SELECT 1 FROM soc_cases WHERE case_id=? AND principal_id=?",
                (case_id, principal_id),
            ).fetchone()
            if owner is None:
                return ()
            rows = self._db.execute(
                "SELECT payload,digest FROM soc_findings WHERE case_id=? AND principal_id=? "
                "ORDER BY created_at,finding_id LIMIT ?", (case_id, principal_id, limit),
            ).fetchall()
        return tuple(self._decode_finding(*row) for row in rows)

    def list_events(self, *, case_id: str, principal_id: str,
                    limit: int = 500) -> tuple[SOCCaseEvent, ...]:
        case_id = _required(case_id, "case_id", 64)
        principal_id = _required(principal_id, "principal_id", 256)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 2000:
            raise ValueError("limit must be an integer between 1 and 2000")
        with self._lock:
            self._ensure_open()
            rows = self._db.execute(
                "SELECT event_id,sequence,task_id,principal_id,payload,previous_digest,digest FROM soc_case_events "
                "WHERE case_id=? AND principal_id=? ORDER BY sequence LIMIT ?",
                (case_id, principal_id, limit),
            ).fetchall()
        events = []
        previous = ""
        for event_id, sequence, event_task, event_principal, payload, stored_previous, stored_digest in rows:
            try:
                body = json.loads(payload)
                digest = _hash("axyron-soc-event-v1", body)
                if (body["event_id"] != event_id or body["sequence"] != len(events) + 1
                        or body["task_id"] != event_task or body["principal_id"] != event_principal
                        or body["case_id"] != case_id or body["principal_id"] != principal_id
                        or body["previous_digest"] != previous or stored_previous != previous
                        or digest != stored_digest):
                    raise ValueError("event chain mismatch")
                events.append(SOCCaseEvent(
                    body["event_id"], body["case_id"], body["task_id"],
                    body["principal_id"], body["event_type"], body["payload"],
                    datetime.fromisoformat(body["occurred_at"]), previous, digest,
                ))
                previous = digest
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                raise RuntimeError("corrupt SOC case event chain; refusing retrieval") from exc
        return tuple(events)

    def verify(self) -> bool:
        with self._lock:
            self._ensure_open()
            if self._db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                return False
            cases = self._db.execute(
                "SELECT case_id,task_id,principal_id,status,payload,digest FROM soc_cases"
            ).fetchall()
            findings = self._db.execute(
                "SELECT case_id,task_id,principal_id,payload,digest FROM soc_findings"
            ).fetchall()
            case_ids = [row[0] for row in self._db.execute("SELECT case_id FROM soc_cases").fetchall()]
            try:
                for case_id, task_id, principal_id, status, payload, digest in cases:
                    case = self._decode_case(payload, digest)
                    if (case.case_id != case_id or case.task_id != task_id
                            or case.principal_id != principal_id or case.status.value != status):
                        return False
                for case_id, task_id, principal_id, payload, digest in findings:
                    finding = self._decode_finding(payload, digest)
                    if (finding.case_id != case_id or finding.task_id != task_id
                            or finding.principal_id != principal_id):
                        return False
                for case_id in case_ids:
                    owner = self._db.execute(
                        "SELECT principal_id FROM soc_cases WHERE case_id=?", (case_id,)
                    ).fetchone()
                    if owner is None:
                        return False
                    events = self.list_events(case_id=case_id, principal_id=owner[0], limit=2000)
                    # Refuse a truncated event chain instead of treating a prefix as complete.
                    count = self._db.execute(
                        "SELECT COUNT(*) FROM soc_case_events WHERE case_id=?", (case_id,)
                    ).fetchone()[0]
                    if len(events) != count or not events:
                        return False
            except (RuntimeError, TypeError, ValueError):
                return False
            return True

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._db.close()
                self._closed = True
