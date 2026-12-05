"""Durable, fail-closed SQLite persistence for ARPS state transitions."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from uuid import uuid4

from core.protection.state_machine import ARPSEvent, ARPSState, ARPSStateMachine

_SCHEMA_VERSION = 1
_MAX_EVENTS = 1_000_000

# Internal API capability: prevents accidental direct completion transitions.
# This is not a security boundary against code executing in the same process.
_RECOVERY_COMPLETION_CAPABILITY = object()
_POST_RECOVERY_ASSESSMENT_CAPABILITY = object()
_POST_RECOVERY_ASSESSMENT_EVENTS = frozenset({
    ARPSEvent.POST_RECOVERY_VERIFICATION_PASSED,
    ARPSEvent.POST_RECOVERY_LICENSE_INVALID,
    ARPSEvent.POST_RECOVERY_INTEGRITY_FAILED,
})


class ARPSStateIntegrityError(RuntimeError):
    """Raised when the durable ARPS event chain or snapshot is inconsistent."""


@dataclass(frozen=True, slots=True)
class ARPSStateEvent:
    sequence: int
    event_id: str
    from_state: ARPSState
    event: ARPSEvent
    to_state: ARPSState
    occurred_at: datetime
    previous_digest: str
    digest: str


class ARPSStateStore:
    """Persist ARPS state and its append-only hash chain in one SQLite DB.

    This store persists decisions only. It does not stop services, delete files,
    authorize recovery, or make a caller's process safe by itself. Callers must
    treat every read/transition error as a deny decision.
    """

    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ValueError("ARPS database path must not be a symbolic link")
        if self.path.exists() and not stat.S_ISREG(self.path.lstat().st_mode):
            raise ValueError("ARPS database path must be a regular file")
        self._lock = RLock()
        self._closed = False
        self._connection = sqlite3.connect(
            self.path, timeout=float(timeout_seconds), isolation_level=None,
            check_same_thread=False,
        )
        try:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.execute("PRAGMA busy_timeout=5000")
            self._initialize()
            if os.name == "posix":
                self.path.chmod(0o600)
        except Exception:
            self._connection.close()
            self._closed = True
            raise

    def _initialize(self) -> None:
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS arps_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            row = self._connection.execute(
                "SELECT value FROM arps_metadata WHERE key='schema_version'"
            ).fetchone()
            version = int(row[0]) if row else 0
            if version not in (0, _SCHEMA_VERSION):
                raise RuntimeError("unsupported ARPS state schema version")
            self._connection.execute("""
                CREATE TABLE IF NOT EXISTS arps_events (
                    sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
                    event_id TEXT NOT NULL UNIQUE,
                    from_state TEXT NOT NULL,
                    event TEXT NOT NULL,
                    to_state TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    previous_digest TEXT NOT NULL,
                    digest TEXT NOT NULL UNIQUE
                )
            """)
            self._connection.execute("""
                CREATE TABLE IF NOT EXISTS arps_snapshot (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    state TEXT NOT NULL,
                    sequence INTEGER NOT NULL CHECK(sequence >= 0),
                    digest TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            self._connection.execute(
                "INSERT OR IGNORE INTO arps_snapshot(singleton,state,sequence,digest,updated_at) VALUES(1,?,?,?,?)",
                (ARPSState.UNVERIFIED.value, 0, "", datetime.now(timezone.utc).isoformat()),
            )
            self._connection.execute(
                "INSERT INTO arps_metadata(key,value) VALUES('schema_version',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(_SCHEMA_VERSION),),
            )
            self._connection.execute("COMMIT")
        except Exception:
            self._connection.execute("ROLLBACK")
            raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("ARPS state store is closed")

    @staticmethod
    def _canonical(
        sequence: int,
        event_id: str,
        from_state: str,
        event: str,
        to_state: str,
        occurred_at: str,
        previous_digest: str,
    ) -> bytes:
        return json.dumps({
            "domain": "axyron-arps-event-v1",
            "sequence": sequence,
            "event_id": event_id,
            "from_state": from_state,
            "event": event,
            "to_state": to_state,
            "occurred_at": occurred_at,
            "previous_digest": previous_digest,
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")

    @classmethod
    def _digest(cls, *args) -> str:
        return hashlib.sha256(cls._canonical(*args)).hexdigest()

    @staticmethod
    def _decode_event(row) -> ARPSStateEvent:
        try:
            occurred_at = datetime.fromisoformat(row[5])
            if occurred_at.tzinfo is None:
                raise ValueError("naive timestamp")
            return ARPSStateEvent(
                sequence=row[0], event_id=row[1],
                from_state=ARPSState(row[2]), event=ARPSEvent(row[3]),
                to_state=ARPSState(row[4]), occurred_at=occurred_at,
                previous_digest=row[6], digest=row[7],
            )
        except (TypeError, ValueError) as exc:
            raise ARPSStateIntegrityError("ARPS event record is malformed") from exc

    def _verify_locked(self) -> bool:
        rows = self._connection.execute("""
            SELECT sequence,event_id,from_state,event,to_state,occurred_at,previous_digest,digest
            FROM arps_events ORDER BY sequence
        """).fetchall()
        if len(rows) > _MAX_EVENTS:
            raise ARPSStateIntegrityError("ARPS event history exceeds the verification limit")
        previous = ""
        expected_sequence = 1
        for row in rows:
            if row[0] != expected_sequence or row[6] != previous:
                raise ARPSStateIntegrityError("ARPS event chain sequence or link is invalid")
            expected = self._digest(*row[:7])
            if not hmac.compare_digest(expected, row[7]):
                raise ARPSStateIntegrityError("ARPS event digest is invalid")
            self._decode_event(row)
            previous = row[7]
            expected_sequence += 1
        snapshot = self._connection.execute(
            "SELECT state,sequence,digest FROM arps_snapshot WHERE singleton=1"
        ).fetchone()
        if snapshot is None:
            raise ARPSStateIntegrityError("ARPS state snapshot is missing")
        expected_state = ARPSState.UNVERIFIED.value if not rows else rows[-1][4]
        expected_digest = "" if not rows else rows[-1][7]
        if snapshot != (expected_state, len(rows), expected_digest):
            raise ARPSStateIntegrityError("ARPS state snapshot does not match its event chain")
        return True

    @property
    def state(self) -> ARPSState:
        return self.snapshot()[0]

    def snapshot(self) -> tuple[ARPSState, int, str]:
        """Return one verified state/sequence/digest snapshot in a read transaction."""
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN")
            try:
                self._verify_locked()
                row = self._connection.execute(
                    "SELECT state,sequence,digest FROM arps_snapshot WHERE singleton=1"
                ).fetchone()
                result = (ARPSState(row[0]), row[1], row[2])
                self._connection.execute("COMMIT")
                return result
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def history(self) -> tuple[ARPSStateEvent, ...]:
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN")
            try:
                self._verify_locked()
                rows = self._connection.execute("""
                    SELECT sequence,event_id,from_state,event,to_state,occurred_at,previous_digest,digest
                    FROM arps_events ORDER BY sequence
                """).fetchall()
                result = tuple(self._decode_event(row) for row in rows)
                self._connection.execute("COMMIT")
                return result
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def verify(self) -> bool:
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN")
            try:
                result = self._verify_locked()
                self._connection.execute("COMMIT")
                return result
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def transition(
        self,
        event: ARPSEvent,
        *,
        expected_state: ARPSState | None = None,
        event_id: str | None = None,
        _recovery_completion_capability: object | None = None,
        _post_recovery_assessment_capability: object | None = None,
    ) -> ARPSState:
        if not isinstance(event, ARPSEvent):
            raise TypeError("event must be ARPSEvent")
        if expected_state is not None and not isinstance(expected_state, ARPSState):
            raise TypeError("expected_state must be ARPSState or None")
        if event_id is not None and (
            not isinstance(event_id, str) or not event_id.strip() or len(event_id) > 128
        ):
            raise ValueError("event_id must be a non-empty string up to 128 characters")
        if event is ARPSEvent.RECOVERY_ACTIONS_COMPLETED and (
            _recovery_completion_capability is not _RECOVERY_COMPLETION_CAPABILITY
        ):
            raise PermissionError("RECOVERY_ACTIONS_COMPLETED requires the RecoveryManager completion gate")
        if event in _POST_RECOVERY_ASSESSMENT_EVENTS and (
            _post_recovery_assessment_capability is not _POST_RECOVERY_ASSESSMENT_CAPABILITY
        ):
            raise PermissionError("post-recovery state transitions require the ARPS assessment gate")
        stable_event_id = event_id or str(uuid4())
        occurred_at = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._verify_locked()
                snapshot = self._connection.execute(
                    "SELECT state,sequence,digest FROM arps_snapshot WHERE singleton=1"
                ).fetchone()
                current = ARPSState(snapshot[0])
                if expected_state is not None and current is not expected_state:
                    raise RuntimeError("ARPS state changed; expected-state precondition failed")
                machine = ARPSStateMachine(current)
                target = machine.transition(event)
                sequence = snapshot[1] + 1
                previous_digest = snapshot[2]
                digest = self._digest(
                    sequence, stable_event_id, current.value, event.value,
                    target.value, occurred_at, previous_digest,
                )
                self._connection.execute("""
                    INSERT INTO arps_events(
                        sequence,event_id,from_state,event,to_state,occurred_at,previous_digest,digest
                    ) VALUES(?,?,?,?,?,?,?,?)
                """, (
                    sequence, stable_event_id, current.value, event.value,
                    target.value, occurred_at, previous_digest, digest,
                ))
                self._connection.execute("""
                    UPDATE arps_snapshot
                    SET state=?,sequence=?,digest=?,updated_at=?
                    WHERE singleton=1
                """, (target.value, sequence, digest, occurred_at))
                self._connection.execute("COMMIT")
                return target
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._connection.close()
            self._closed = True

    def __enter__(self) -> "ARPSStateStore":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
