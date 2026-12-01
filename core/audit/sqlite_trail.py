"""Durable append-only hash-chained SQLite audit trail."""
from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from uuid import uuid4

from .trail import AuditEvent, sanitize_audit_event


class SQLiteAuditTrail:
    """Persist security decisions in a transactionally ordered hash chain.

    The chain detects accidental or unsophisticated tampering. It is not
    externally anchored and cannot resist an attacker who can rewrite the
    database and recompute every subsequent digest.
    """

    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._closed = False
        self._connection = sqlite3.connect(
            self.path, timeout=float(timeout_seconds), check_same_thread=False,
        )
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA synchronous=FULL")
        self._connection.execute("PRAGMA busy_timeout=5000")
        self._connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                principal_id TEXT,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                allowed INTEGER NOT NULL CHECK (allowed IN (0, 1)),
                reason TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                previous_digest TEXT NOT NULL,
                digest TEXT NOT NULL UNIQUE
            )
        """)
        self._connection.commit()
        if os.name == "posix":
            try:
                self.path.chmod(0o600)
            except OSError:
                pass

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("audit trail is closed")

    @staticmethod
    def _event(row: tuple) -> AuditEvent:
        return AuditEvent(
            event_id=row[1], event_type=row[2], principal_id=row[3],
            action=row[4], resource=row[5], allowed=bool(row[6]),
            reason=row[7], occurred_at=datetime.fromisoformat(row[8]),
            previous_digest=row[9], digest=row[10],
        )

    def append(self, event: AuditEvent) -> AuditEvent:
        if not isinstance(event, AuditEvent):
            raise TypeError("event must be an AuditEvent")
        event = sanitize_audit_event(event)
        if event.occurred_at.tzinfo is None:
            raise ValueError("audit event timestamp must be timezone-aware")
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                previous = self._connection.execute(
                    "SELECT digest FROM audit_events ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                existing = self._connection.execute(
                    """SELECT sequence,event_id,event_type,principal_id,action,
                    resource,allowed,reason,occurred_at,previous_digest,digest
                    FROM audit_events WHERE event_id=?""",
                    (event.event_id,),
                ).fetchone()
                if existing is not None:
                    stored = self._event(existing)
                    candidate = AuditEvent(
                        event_id=event.event_id,
                        event_type=event.event_type,
                        principal_id=event.principal_id,
                        action=event.action,
                        resource=event.resource,
                        allowed=event.allowed,
                        reason=event.reason,
                        occurred_at=event.occurred_at,
                        previous_digest="",
                        digest="",
                    )
                    expected = AuditEvent(
                        event_id=stored.event_id,
                        event_type=stored.event_type,
                        principal_id=stored.principal_id,
                        action=stored.action,
                        resource=stored.resource,
                        allowed=stored.allowed,
                        reason=stored.reason,
                        occurred_at=stored.occurred_at,
                        previous_digest="",
                        digest="",
                    )
                    if candidate.canonical() != expected.canonical():
                        raise ValueError("audit event_id already exists with different payload")
                    self._connection.execute("COMMIT")
                    return stored

                candidate = AuditEvent(
                    event_id=event.event_id or str(uuid4()),
                    event_type=event.event_type,
                    principal_id=event.principal_id,
                    action=event.action,
                    resource=event.resource,
                    allowed=event.allowed,
                    reason=event.reason,
                    occurred_at=event.occurred_at,
                    previous_digest=previous[0] if previous else "",
                    digest="",
                )
                from hashlib import sha256
                digest = sha256(candidate.canonical()).hexdigest()
                stored = AuditEvent(
                    candidate.event_id, candidate.event_type,
                    candidate.principal_id, candidate.action,
                    candidate.resource, candidate.allowed, candidate.reason,
                    candidate.occurred_at, candidate.previous_digest, digest,
                )
                self._connection.execute(
                    """INSERT INTO audit_events
                    (event_id,event_type,principal_id,action,resource,allowed,
                     reason,occurred_at,previous_digest,digest)
                    VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (stored.event_id, stored.event_type, stored.principal_id,
                     stored.action, stored.resource, int(stored.allowed),
                     stored.reason, stored.occurred_at.isoformat(),
                     stored.previous_digest, stored.digest),
                )
                self._connection.execute("COMMIT")
                return stored
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def events(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute(
                """SELECT sequence,event_id,event_type,principal_id,action,
                resource,allowed,reason,occurred_at,previous_digest,digest
                FROM audit_events ORDER BY sequence"""
            ).fetchall()
        return tuple(self._event(row) for row in rows)

    def verify(self) -> bool:
        from hashlib import sha256
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute(
                """SELECT sequence,event_id,event_type,principal_id,action,
                resource,allowed,reason,occurred_at,previous_digest,digest
                FROM audit_events ORDER BY sequence"""
            ).fetchall()
        previous = ""
        expected_sequence = 1
        for row in rows:
            if row[0] != expected_sequence or row[9] != previous:
                return False
            try:
                event = self._event(row)
            except (TypeError, ValueError):
                return False
            if event.occurred_at.tzinfo is None:
                return False
            canonical = AuditEvent(
                event.event_id, event.event_type, event.principal_id,
                event.action, event.resource, event.allowed, event.reason,
                event.occurred_at, event.previous_digest, "",
            ).canonical()
            if sha256(canonical).hexdigest() != event.digest:
                return False
            previous = event.digest
            expected_sequence += 1
        return True

    def integrity_check(self) -> bool:
        with self._lock:
            self._ensure_open()
            result = self._connection.execute("PRAGMA integrity_check").fetchall()
        return result == [("ok",)] and self.verify()

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True
