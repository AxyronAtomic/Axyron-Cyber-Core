"""Durable execution journal for ARPS recovery plans.

This module records intent and progress only. It never touches installation
files, downloads artifacts, starts services, or performs rollback itself.
"""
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

from core.protection.cleanup_plan import ARPSCleanupPlan
from core.protection.recovery_authority import VerifiedRecoveryAuthorization


class RecoveryJournalError(RuntimeError):
    """Raised when a recovery journal operation is invalid or unverifiable."""


@dataclass(frozen=True, slots=True)
class RecoveryJournalAction:
    index: int
    relative_path: str
    action: str
    status: str
    expected_sha256: str
    actual_sha256: str | None


@dataclass(frozen=True, slots=True)
class RecoveryJournalSnapshot:
    plan_id: str
    plan_digest: str
    authorization_digest: str
    state_sequence: int
    state_digest: str
    status: str
    actions: tuple[RecoveryJournalAction, ...]
    last_event_sequence: int
    last_event_digest: str


_ALLOWED_ACTIONS = {
    "quarantine_mismatched_file": "quarantine_manifest_owned_component",
    "restore_missing_file": "restore_manifest_owned_component",
}
_ACTION_TRANSITIONS = {
    "planned": {"started"},
    "started": {"completed", "failed"},
    "failed": {"rollback_required"},
    "rollback_required": {"rolled_back"},
    "completed": {"verified", "rollback_required"},
    "rolled_back": set(),
    "verified": set(),
}


class RecoveryExecutionJournal:
    """Append-only hash-chained journal with transactional action state."""

    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ValueError("recovery journal path must not be a symbolic link")
        if self.path.exists() and not stat.S_ISREG(self.path.lstat().st_mode):
            raise ValueError("recovery journal path must be a regular file")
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
                for candidate in (self.path, Path(str(self.path) + "-wal"), Path(str(self.path) + "-shm")):
                    if candidate.exists() and not candidate.is_symlink():
                        candidate.chmod(0o600)
        except Exception:
            self._connection.close()
            self._closed = True
            raise

    def _initialize(self) -> None:
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            self._connection.execute("""
                CREATE TABLE IF NOT EXISTS recovery_plans (
                    plan_id TEXT PRIMARY KEY,
                    plan_digest TEXT NOT NULL UNIQUE,
                    plan_payload TEXT NOT NULL,
                    authorization_digest TEXT NOT NULL,
                    state_sequence INTEGER NOT NULL CHECK(state_sequence > 0),
                    state_digest TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            self._connection.execute("""
                CREATE TABLE IF NOT EXISTS recovery_actions (
                    plan_id TEXT NOT NULL REFERENCES recovery_plans(plan_id),
                    action_index INTEGER NOT NULL CHECK(action_index >= 0),
                    relative_path TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    expected_sha256 TEXT NOT NULL,
                    actual_sha256 TEXT,
                    PRIMARY KEY(plan_id, action_index),
                    UNIQUE(plan_id, relative_path)
                )
            """)
            self._connection.execute("""
                CREATE TABLE IF NOT EXISTS recovery_journal_events (
                    sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
                    event_id TEXT NOT NULL UNIQUE,
                    plan_id TEXT NOT NULL REFERENCES recovery_plans(plan_id),
                    action_index INTEGER,
                    event TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    previous_digest TEXT NOT NULL,
                    digest TEXT NOT NULL UNIQUE
                )
            """)
            self._connection.execute("COMMIT")
        except Exception:
            self._connection.execute("ROLLBACK")
            raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("recovery execution journal is closed")

    @staticmethod
    def _canonical_event(sequence, event_id, plan_id, action_index, event, occurred_at, previous_digest) -> bytes:
        return json.dumps({
            "domain": "axyron-arps-recovery-journal-v1",
            "sequence": sequence,
            "event_id": event_id,
            "plan_id": plan_id,
            "action_index": action_index,
            "event": event,
            "occurred_at": occurred_at,
            "previous_digest": previous_digest,
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")

    @classmethod
    def _event_digest(cls, *args) -> str:
        return hashlib.sha256(cls._canonical_event(*args)).hexdigest()

    def _append_event_locked(self, plan_id: str, action_index: int | None, event: str, now: datetime) -> None:
        row = self._connection.execute(
            "SELECT sequence,digest FROM recovery_journal_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        sequence, previous = (row[0] + 1, row[1]) if row else (1, "")
        event_id = str(uuid4())
        occurred_at = now.isoformat()
        digest = self._event_digest(sequence, event_id, plan_id, action_index, event, occurred_at, previous)
        self._connection.execute("""
            INSERT INTO recovery_journal_events(
                sequence,event_id,plan_id,action_index,event,occurred_at,previous_digest,digest
            ) VALUES(?,?,?,?,?,?,?,?)
        """, (sequence, event_id, plan_id, action_index, event, occurred_at, previous, digest))

    def prepare(
        self,
        plan: ARPSCleanupPlan,
        authorization: VerifiedRecoveryAuthorization,
        *,
        now: datetime | None = None,
    ) -> RecoveryJournalSnapshot:
        """Persist a plan already approved by RecoveryManager; no side effects."""
        if not isinstance(plan, ARPSCleanupPlan) or not plan.verify_digest() or not plan.items:
            raise RecoveryJournalError("cleanup plan is invalid or empty")
        if not isinstance(authorization, VerifiedRecoveryAuthorization):
            raise TypeError("authorization must be a verified recovery authorization")
        if authorization.target_plan_digest != plan.digest or authorization.recovery_sequence != plan.state_sequence:
            raise RecoveryJournalError("authorization is not bound to this plan and state sequence")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        if current < authorization.issued_at or current >= authorization.expires_at:
            raise RecoveryJournalError("recovery authorization is not currently valid")
        required = set()
        for item in plan.items:
            expected_action = _ALLOWED_ACTIONS.get(item.action.value)
            if expected_action is None:
                raise RecoveryJournalError("plan contains an unsupported recovery action")
            required.add(expected_action)
        if any(item.action.value == "restore_missing_file" for item in plan.items):
            required.add("restore_signed_release")
        if not required.issubset(set(authorization.actions)):
            raise RecoveryJournalError("authorization does not cover every plan action")
        if not set(authorization.actions).issubset(required | {"revalidate_installation"}):
            raise RecoveryJournalError("authorization contains actions outside this plan")
        with self._lock:
            self._ensure_open()
            self.verify()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                existing = self._connection.execute(
                    "SELECT plan_digest,authorization_digest FROM recovery_plans WHERE plan_id=?",
                    (plan.plan_id,),
                ).fetchone()
                if existing:
                    if existing != (plan.digest, authorization.payload_sha256):
                        raise RecoveryJournalError("plan ID is already bound to different recovery material")
                    self._connection.execute("COMMIT")
                    return self.snapshot(plan.plan_id)
                self._connection.execute("""
                    INSERT INTO recovery_plans(
                        plan_id,plan_digest,plan_payload,authorization_digest,state_sequence,state_digest,status,created_at
                    ) VALUES(?,?,?,?,?,?,?,?)
                """, (
                    plan.plan_id, plan.digest, plan._canonical_payload().decode("utf-8"), authorization.payload_sha256,
                    plan.state_sequence, plan.state_digest, "prepared", current.isoformat(),
                ))
                for index, item in enumerate(plan.items):
                    self._connection.execute("""
                        INSERT INTO recovery_actions(
                            plan_id,action_index,relative_path,action,status,expected_sha256,actual_sha256
                        ) VALUES(?,?,?,?,?,?,?)
                    """, (
                        plan.plan_id, index, item.relative_path, item.action.value,
                        "planned", item.expected_sha256, item.actual_sha256,
                    ))
                self._append_event_locked(plan.plan_id, None, "plan_prepared", current)
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return self.snapshot(plan.plan_id)

    def transition_action(
        self,
        plan_id: str,
        action_index: int,
        target_status: str,
        *,
        now: datetime | None = None,
    ) -> RecoveryJournalSnapshot:
        if not isinstance(plan_id, str) or not plan_id.strip():
            raise ValueError("plan_id is required")
        if type(action_index) is not int or action_index < 0:
            raise ValueError("action_index must be a non-negative integer")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        with self._lock:
            self._ensure_open()
            self.verify()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute("""
                    SELECT status FROM recovery_actions WHERE plan_id=? AND action_index=?
                """, (plan_id, action_index)).fetchone()
                if row is None:
                    raise RecoveryJournalError("recovery action does not exist")
                previous = row[0]
                if target_status not in _ACTION_TRANSITIONS.get(previous, set()):
                    raise RecoveryJournalError("invalid recovery action journal transition")
                updated = self._connection.execute("""
                    UPDATE recovery_actions SET status=?
                    WHERE plan_id=? AND action_index=? AND status=?
                """, (target_status, plan_id, action_index, previous))
                if updated.rowcount != 1:
                    raise RecoveryJournalError("recovery action state changed concurrently")
                statuses = [
                    item[0] for item in self._connection.execute(
                        "SELECT status FROM recovery_actions WHERE plan_id=? ORDER BY action_index",
                        (plan_id,),
                    ).fetchall()
                ]
                if all(status == "verified" for status in statuses):
                    plan_status = "verified"
                elif all(status == "rolled_back" for status in statuses):
                    plan_status = "rolled_back"
                elif "rollback_required" in statuses:
                    plan_status = "rollback_required"
                elif "failed" in statuses:
                    plan_status = "failed"
                elif all(status in {"completed", "verified"} for status in statuses):
                    plan_status = "awaiting_verification"
                else:
                    plan_status = "in_progress"
                self._connection.execute(
                    "UPDATE recovery_plans SET status=? WHERE plan_id=?",
                    (plan_status, plan_id),
                )
                self._append_event_locked(plan_id, action_index, f"action_{target_status}", current)
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return self.snapshot(plan_id)

    def snapshot(self, plan_id: str) -> RecoveryJournalSnapshot:
        with self._lock:
            self._ensure_open()
            self.verify()
            plan = self._connection.execute("""
                SELECT plan_digest,authorization_digest,state_sequence,state_digest,status
                FROM recovery_plans WHERE plan_id=?
            """, (plan_id,)).fetchone()
            if plan is None:
                raise RecoveryJournalError("recovery plan is not journaled")
            actions = self._connection.execute("""
                SELECT action_index,relative_path,action,status,expected_sha256,actual_sha256
                FROM recovery_actions WHERE plan_id=? ORDER BY action_index
            """, (plan_id,)).fetchall()
            last = self._connection.execute("""
                SELECT sequence,digest FROM recovery_journal_events ORDER BY sequence DESC LIMIT 1
            """).fetchone()
            return RecoveryJournalSnapshot(
                plan_id=plan_id, plan_digest=plan[0], authorization_digest=plan[1],
                state_sequence=plan[2], state_digest=plan[3], status=plan[4],
                actions=tuple(RecoveryJournalAction(*row) for row in actions),
                last_event_sequence=last[0] if last else 0,
                last_event_digest=last[1] if last else "",
            )

    def verify(self) -> bool:
        with self._lock:
            self._ensure_open()
            plans = self._connection.execute("""
                SELECT plan_id,plan_digest,plan_payload,state_sequence,state_digest,status
                FROM recovery_plans ORDER BY plan_id
            """).fetchall()
            expected_actions = {}
            for plan_id, plan_digest, plan_payload, state_sequence, state_digest, stored_plan_status in plans:
                if hashlib.sha256(plan_payload.encode("utf-8")).hexdigest() != plan_digest:
                    raise RecoveryJournalError("stored recovery plan payload digest is invalid")
                try:
                    payload = json.loads(plan_payload)
                    items = payload["items"]
                    if (
                        payload["plan_id"] != plan_id
                        or payload["state_sequence"] != state_sequence
                        or payload["state_digest"] != state_digest
                        or not isinstance(items, list)
                        or not items
                    ):
                        raise ValueError("invalid plan payload")
                except (ValueError, TypeError, KeyError):
                    raise RecoveryJournalError("stored recovery plan payload is malformed") from None
                expected_actions[plan_id] = ["planned"] * len(items)
                stored = self._connection.execute("""
                    SELECT action_index,relative_path,action,expected_sha256,actual_sha256
                    FROM recovery_actions WHERE plan_id=? ORDER BY action_index
                """, (plan_id,)).fetchall()
                if len(stored) != len(items):
                    raise RecoveryJournalError("recovery action rows do not match the stored plan")
                for index, (row, item) in enumerate(zip(stored, items)):
                    if row != (
                        index, item["relative_path"], item["action"],
                        item["expected_sha256"], item["actual_sha256"],
                    ):
                        raise RecoveryJournalError("recovery action row differs from the stored plan")

            rows = self._connection.execute("""
                SELECT sequence,event_id,plan_id,action_index,event,occurred_at,previous_digest,digest
                FROM recovery_journal_events ORDER BY sequence
            """).fetchall()
            previous = ""
            expected_sequence = 1
            prepared_plans = set()
            for row in rows:
                if row[0] != expected_sequence or row[6] != previous:
                    raise RecoveryJournalError("recovery journal sequence or chain link is invalid")
                expected = self._event_digest(*row[:7])
                if not hmac.compare_digest(expected, row[7]):
                    raise RecoveryJournalError("recovery journal event digest is invalid")
                plan_id, action_index, event = row[2], row[3], row[4]
                if plan_id not in expected_actions:
                    raise RecoveryJournalError("recovery journal event references an unknown plan")
                if event == "plan_prepared":
                    if action_index is not None or plan_id in prepared_plans:
                        raise RecoveryJournalError("recovery plan preparation event is duplicated or malformed")
                    prepared_plans.add(plan_id)
                elif event.startswith("action_"):
                    if plan_id not in prepared_plans or type(action_index) is not int:
                        raise RecoveryJournalError("action event has no prepared plan or valid index")
                    statuses = expected_actions[plan_id]
                    if not 0 <= action_index < len(statuses):
                        raise RecoveryJournalError("action event references an unknown action")
                    target = event.removeprefix("action_")
                    current_status = statuses[action_index]
                    if target not in _ACTION_TRANSITIONS.get(current_status, set()):
                        raise RecoveryJournalError("journal event sequence contains an invalid action transition")
                    statuses[action_index] = target
                else:
                    raise RecoveryJournalError("recovery journal contains an unknown event")
                previous = row[7]
                expected_sequence += 1

            if prepared_plans != set(expected_actions):
                raise RecoveryJournalError("one or more recovery plans lack a preparation event")
            for plan_id, expected_statuses in expected_actions.items():
                stored_statuses = [
                    row[0] for row in self._connection.execute(
                        "SELECT status FROM recovery_actions WHERE plan_id=? ORDER BY action_index",
                        (plan_id,),
                    ).fetchall()
                ]
                if stored_statuses != expected_statuses:
                    raise RecoveryJournalError("recovery action state differs from the verified event history")
                if all(status == "verified" for status in expected_statuses):
                    expected_plan_status = "verified"
                elif all(status == "rolled_back" for status in expected_statuses):
                    expected_plan_status = "rolled_back"
                elif "rollback_required" in expected_statuses:
                    expected_plan_status = "rollback_required"
                elif "failed" in expected_statuses:
                    expected_plan_status = "failed"
                elif all(status in {"completed", "verified"} for status in expected_statuses):
                    expected_plan_status = "awaiting_verification"
                elif all(status == "planned" for status in expected_statuses):
                    expected_plan_status = "prepared"
                else:
                    expected_plan_status = "in_progress"
                if stored_plan_status != expected_plan_status:
                    raise RecoveryJournalError("recovery plan status differs from verified action history")
            return True

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._connection.close()
            self._closed = True

    def __enter__(self) -> "RecoveryExecutionJournal":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
