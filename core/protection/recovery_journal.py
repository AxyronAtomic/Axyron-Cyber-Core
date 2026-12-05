"""Durable execution journal for ARPS recovery plans.

This module records intent and progress only. It never touches installation
files, downloads artifacts, starts services, or performs rollback itself.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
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


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate identity field")
        result[key] = value
    return result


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
                self._append_event_locked(
                    plan.plan_id, None,
                    "authorization_initial:" + self._authorization_record(authorization),
                    current,
                )
                self.verify()
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return self.snapshot(plan.plan_id)

    @staticmethod
    def _authorization_record(authorization: VerifiedRecoveryAuthorization) -> str:
        """Return canonical, non-secret claims needed to bind later renewals."""
        payload = {
            "key_id": authorization.key_id,
            "device_id": authorization.device_id,
            "installation_id": authorization.installation_id,
            "incident_id": authorization.incident_id,
            "nonce": authorization.nonce,
            "issued_at": authorization.issued_at.astimezone(timezone.utc).isoformat(),
            "expires_at": authorization.expires_at.astimezone(timezone.utc).isoformat(),
            "actions": list(authorization.actions),
            "recovery_sequence": authorization.recovery_sequence,
            "target_release_digest": authorization.target_release_digest,
            "target_plan_digest": authorization.target_plan_digest,
            "payload_sha256": authorization.payload_sha256,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    def authorization_history(
        self, plan_id: str, *, rollback: bool = False,
    ) -> tuple[dict[str, object], ...]:
        """Return the hash-chain-verified authorization history for one scope."""
        if type(rollback) is not bool:
            raise TypeError("rollback must be a boolean")
        prefix = "rollback_authorization" if rollback else "authorization"
        with self._lock:
            self._ensure_open()
            self.verify()
            rows = self._connection.execute(
                "SELECT event FROM recovery_journal_events WHERE plan_id=? AND action_index IS NULL "
                "AND (event LIKE ? OR event LIKE ?) ORDER BY sequence",
                (plan_id, prefix + "_initial:%", prefix + "_renewed:%"),
            ).fetchall()
        records = []
        for (event,) in rows:
            try:
                value = json.loads(event.split(":", 1)[1], object_pairs_hook=_unique_json_object)
            except (ValueError, TypeError):
                raise RecoveryJournalError("authorization history record is malformed") from None
            records.append(value)
        return tuple(records)

    def record_authorization_initial(
        self,
        plan_id: str,
        authorization: VerifiedRecoveryAuthorization,
        *,
        now: datetime | None = None,
        rollback: bool = False,
    ) -> RecoveryJournalSnapshot:
        """Atomically persist the first authorization for a distinct operation scope."""
        if type(rollback) is not bool:
            raise TypeError("rollback must be a boolean")
        if not isinstance(authorization, VerifiedRecoveryAuthorization):
            raise TypeError("authorization must be a verified recovery authorization")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        if current < authorization.issued_at or current >= authorization.expires_at:
            raise RecoveryJournalError("authorization is not currently valid")
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self.verify()
                plan = self._connection.execute(
                    "SELECT plan_digest,state_sequence FROM recovery_plans WHERE plan_id=?",
                    (plan_id,),
                ).fetchone()
                if plan is None or (
                    authorization.target_plan_digest != plan[0]
                    or authorization.recovery_sequence != plan[1]
                ):
                    raise RecoveryJournalError("authorization is not bound to the stored recovery plan")
                if self.authorization_history(plan_id, rollback=rollback):
                    raise RecoveryJournalError("authorization scope already has an initial record")
                prefix = "rollback_authorization" if rollback else "authorization"
                self._append_event_locked(
                    plan_id, None, prefix + "_initial:" + self._authorization_record(authorization), current,
                )
                self.verify()
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return self.snapshot(plan_id)

    def record_authorization_renewal(
        self,
        plan_id: str,
        authorization: VerifiedRecoveryAuthorization,
        *,
        now: datetime | None = None,
        rollback: bool = False,
    ) -> RecoveryJournalSnapshot:
        """Atomically append a new, consumed authorization bound to the original scope."""
        if type(rollback) is not bool:
            raise TypeError("rollback must be a boolean")
        if not isinstance(authorization, VerifiedRecoveryAuthorization):
            raise TypeError("authorization must be a verified recovery authorization")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        if current < authorization.issued_at or current >= authorization.expires_at:
            raise RecoveryJournalError("renewed authorization is not currently valid")
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self.verify()
                history = self.authorization_history(plan_id, rollback=rollback)
                if not history:
                    raise RecoveryJournalError("authorization renewal has no initial journaled authority")
                initial = history[0]
                latest = history[-1]
                candidate = json.loads(self._authorization_record(authorization))
                stable_fields = (
                    "device_id", "installation_id", "incident_id",
                    "recovery_sequence", "target_plan_digest",
                    "target_release_digest", "actions",
                )
                if any(candidate.get(field) != initial.get(field) for field in stable_fields):
                    raise RecoveryJournalError("renewed authorization changes the original recovery scope")
                if candidate.get("nonce") in {entry.get("nonce") for entry in history}:
                    raise RecoveryJournalError("renewed authorization reuses a previous challenge nonce")
                if candidate.get("payload_sha256") in {entry.get("payload_sha256") for entry in history}:
                    raise RecoveryJournalError("renewed authorization reuses a previous signed payload")
                try:
                    previous_issued = datetime.fromisoformat(str(latest["issued_at"]))
                    previous_expires = datetime.fromisoformat(str(latest["expires_at"]))
                except (KeyError, ValueError):
                    raise RecoveryJournalError("previous authorization history is invalid") from None
                if current < previous_expires:
                    raise RecoveryJournalError("authorization renewal is premature; previous authority has not expired")
                if authorization.issued_at < previous_expires:
                    raise RecoveryJournalError("renewed authorization was issued before previous authority expired")
                if authorization.issued_at <= previous_issued:
                    raise RecoveryJournalError("renewed authorization must have a later issue time")
                prefix = "rollback_authorization" if rollback else "authorization"
                self._append_event_locked(
                    plan_id, None, prefix + "_renewed:" + self._authorization_record(authorization), current,
                )
                self.verify()
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return self.snapshot(plan_id)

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

    def record_restored_identity(
        self,
        plan_id: str,
        action_index: int,
        *,
        device: int,
        inode: int,
        size: int,
        mode: int,
        sha256: str,
        now: datetime | None = None,
    ) -> dict[str, int | str]:
        """Persist the staged inode identity before its atomic rename.

        Recording identity before rename makes a crash after rename
        distinguishable from an unrelated same-content file at the destination.
        """
        if not isinstance(plan_id, str) or not plan_id.strip():
            raise ValueError("plan_id is required")
        if type(action_index) is not int or action_index < 0:
            raise ValueError("action_index must be a non-negative integer")
        if any(type(value) is not int for value in (device, inode, size, mode)):
            raise ValueError("restored file identity fields must be integers")
        if device < 0 or inode <= 0 or size < 0 or mode not in {0o644, 0o755}:
            raise ValueError("restored file identity values are outside the allowed range")
        if not isinstance(sha256, str) or len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("restored file identity SHA-256 is invalid")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        identity: dict[str, int | str] = {
            "device": device, "inode": inode, "size": size, "mode": mode, "sha256": sha256,
        }
        encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        with self._lock:
            self._ensure_open()
            self.verify()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT action,status,expected_sha256 FROM recovery_actions WHERE plan_id=? AND action_index=?",
                    (plan_id, action_index),
                ).fetchone()
                if row is None or row[0] != "restore_missing_file" or row[1] != "started" or row[2] != sha256:
                    raise RecoveryJournalError("file identity can only be recorded for a started restore action with the expected hash")
                existing = self._connection.execute(
                    "SELECT event FROM recovery_journal_events WHERE plan_id=? AND action_index=? AND event LIKE 'artifact_identity:%'",
                    (plan_id, action_index),
                ).fetchall()
                event = "artifact_identity:" + encoded
                if existing:
                    if len(existing) != 1 or existing[0][0] != event:
                        raise RecoveryJournalError("restore action already has a different recorded file identity")
                    self._connection.execute("COMMIT")
                    return identity
                self._append_event_locked(plan_id, action_index, event, current)
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return identity

    def restored_identity(self, plan_id: str, action_index: int) -> dict[str, int | str] | None:
        """Return the hash-chain-verified inode identity for a restored action."""
        if not isinstance(plan_id, str) or not plan_id.strip():
            raise ValueError("plan_id is required")
        if type(action_index) is not int or action_index < 0:
            raise ValueError("action_index must be a non-negative integer")
        with self._lock:
            self._ensure_open()
            self.verify()
            rows = self._connection.execute(
                "SELECT event FROM recovery_journal_events WHERE plan_id=? AND action_index=? AND event LIKE 'artifact_identity:%'",
                (plan_id, action_index),
            ).fetchall()
            if not rows:
                return None
            if len(rows) != 1:
                raise RecoveryJournalError("restore action has duplicate file identity records")
            try:
                value = json.loads(rows[0][0].removeprefix("artifact_identity:"), object_pairs_hook=_unique_json_object)
            except (ValueError, TypeError):
                raise RecoveryJournalError("restore action file identity is malformed") from None
            return value

    def rollback_state(self, plan_id: str, action_index: int) -> str:
        """Return the hash-chain-verified rollback state for a restored action."""
        if not isinstance(plan_id, str) or not plan_id.strip():
            raise ValueError("plan_id is required")
        if type(action_index) is not int or action_index < 0:
            raise ValueError("action_index must be a non-negative integer")
        with self._lock:
            self._ensure_open()
            self.verify()
            rows = self._connection.execute(
                "SELECT event FROM recovery_journal_events WHERE plan_id=? AND action_index=? ORDER BY sequence",
                (plan_id, action_index),
            ).fetchall()
        state = "none"
        for (event,) in rows:
            if event == "rollback_intent":
                state = "intent"
            elif event == "rollback_moved":
                state = "moved"
            elif event == "rollback_completed":
                state = "completed"
        return state

    def _record_rollback_event(
        self, plan_id: str, action_index: int, event: str, *, now: datetime | None = None,
    ) -> RecoveryJournalSnapshot:
        if not isinstance(plan_id, str) or not plan_id.strip():
            raise ValueError("plan_id is required")
        if type(action_index) is not int or action_index < 0:
            raise ValueError("action_index must be a non-negative integer")
        if event not in {"rollback_intent", "rollback_moved", "rollback_completed"}:
            raise ValueError("unsupported rollback journal event")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        with self._lock:
            self._ensure_open()
            self.verify()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT action,status FROM recovery_actions WHERE plan_id=? AND action_index=?",
                    (plan_id, action_index),
                ).fetchone()
                if row is None or row[0] != "restore_missing_file" or row[1] != "verified":
                    raise RecoveryJournalError("rollback journal events require a verified restored file")
                events = [
                    value[0] for value in self._connection.execute(
                        "SELECT event FROM recovery_journal_events WHERE plan_id=? AND action_index=? ORDER BY sequence",
                        (plan_id, action_index),
                    ).fetchall()
                ]
                prior = [value for value in events if value in {
                    "rollback_intent", "rollback_moved", "rollback_completed",
                }]
                expected = {
                    0: "rollback_intent",
                    1: "rollback_moved",
                    2: "rollback_completed",
                }.get(len(prior))
                if event != expected:
                    raise RecoveryJournalError("rollback journal event is out of order or duplicated")
                self._append_event_locked(plan_id, action_index, event, current)
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return self.snapshot(plan_id)

    def record_rollback_intent(
        self, plan_id: str, action_index: int, *, now: datetime | None = None,
    ) -> RecoveryJournalSnapshot:
        """Durably record rollback intent before moving the restored inode."""
        return self._record_rollback_event(plan_id, action_index, "rollback_intent", now=now)

    def record_rollback_moved(
        self, plan_id: str, action_index: int, *, now: datetime | None = None,
    ) -> RecoveryJournalSnapshot:
        """Record that the exact journaled inode reached private rollback storage."""
        return self._record_rollback_event(plan_id, action_index, "rollback_moved", now=now)

    def record_rollback_completed(
        self, plan_id: str, action_index: int, *, now: datetime | None = None,
    ) -> RecoveryJournalSnapshot:
        """Record completion after the executor verifies the moved inode and fsyncs."""
        return self._record_rollback_event(plan_id, action_index, "rollback_completed", now=now)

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
            expected_items = {}
            expected_identities: dict[tuple[str, int], dict[str, int | str]] = {}
            expected_rollback: dict[tuple[str, int], str] = {}
            expected_authorizations: dict[tuple[str, str], list[dict[str, object]]] = {}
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
                expected_items[plan_id] = items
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
                elif (
                    event.startswith("authorization_initial:")
                    or event.startswith("authorization_renewed:")
                    or event.startswith("rollback_authorization_initial:")
                    or event.startswith("rollback_authorization_renewed:")
                ):
                    if plan_id not in prepared_plans or action_index is not None:
                        raise RecoveryJournalError("authorization history event has no prepared plan or has an action index")
                    try:
                        record = json.loads(event.split(":", 1)[1], object_pairs_hook=_unique_json_object)
                    except (ValueError, TypeError):
                        raise RecoveryJournalError("authorization history event is malformed") from None
                    required = {
                        "key_id", "device_id", "installation_id", "incident_id", "nonce",
                        "issued_at", "expires_at", "actions", "recovery_sequence",
                        "target_release_digest", "target_plan_digest", "payload_sha256",
                    }
                    if (
                        not isinstance(record, dict) or set(record) != required
                        or any(not isinstance(record.get(name), str) or not record[name] for name in
                               ("key_id", "device_id", "installation_id", "incident_id", "nonce", "issued_at", "expires_at", "payload_sha256"))
                        or not isinstance(record.get("actions"), list) or not record["actions"]
                        or any(not isinstance(action, str) or not action for action in record["actions"])
                        or len(set(record["actions"])) != len(record["actions"])
                        or type(record.get("recovery_sequence")) is not int or record["recovery_sequence"] < 1
                        or not re.fullmatch(r"[0-9a-f]{64}", record["payload_sha256"])
                        or not isinstance(record.get("target_plan_digest"), str)
                        or not re.fullmatch(r"[0-9a-f]{64}", record["target_plan_digest"])
                        or (
                            record.get("target_release_digest") is not None
                            and (
                                not isinstance(record.get("target_release_digest"), str)
                                or not re.fullmatch(r"[0-9a-f]{64}", record["target_release_digest"])
                            )
                        )
                    ):
                        raise RecoveryJournalError("authorization history claims are invalid")
                    try:
                        issued = datetime.fromisoformat(record["issued_at"])
                        expires = datetime.fromisoformat(record["expires_at"])
                    except ValueError:
                        raise RecoveryJournalError("authorization history timestamps are invalid") from None
                    if issued.tzinfo is None or expires.tzinfo is None or expires <= issued:
                        raise RecoveryJournalError("authorization history validity window is invalid")
                    is_rollback_authority = event.startswith("rollback_authorization_")
                    plan_items = expected_items[plan_id]
                    required_scope = set()
                    for plan_item in plan_items:
                        if plan_item.get("action") == "quarantine_mismatched_file":
                            required_scope.add("quarantine_manifest_owned_component")
                        elif plan_item.get("action") == "restore_missing_file":
                            required_scope.add("restore_manifest_owned_component")
                            required_scope.add("restore_signed_release")
                        else:
                            raise RecoveryJournalError("authorization history is attached to an unsupported plan action")
                    if is_rollback_authority:
                        if (
                            any(status != "verified" for status in expected_actions[plan_id])
                            or any(
                                (plan_id, index) not in expected_identities
                                for index in range(len(plan_items))
                            )
                        ):
                            raise RecoveryJournalError(
                                "rollback authority must be appended after every restore is verified and inode-journaled"
                            )
                        if (
                            any(item.get("action") != "restore_missing_file" for item in plan_items)
                            or not {"rollback_restored_component"}.issubset(set(record["actions"]))
                            or not set(record["actions"]).issubset(
                                {"rollback_restored_component", "revalidate_installation"}
                            )
                        ):
                            raise RecoveryJournalError("rollback authorization history has an invalid action scope")
                    elif (
                        not required_scope.issubset(set(record["actions"]))
                        or not set(record["actions"]).issubset(required_scope | {"revalidate_installation"})
                        or (
                            "restore_signed_release" in required_scope
                            and record["target_release_digest"] is None
                        )
                    ):
                        raise RecoveryJournalError("recovery authorization history has an invalid action scope")
                    records = expected_authorizations.setdefault(
                        (plan_id, "rollback" if is_rollback_authority else "recovery"), []
                    )
                    is_initial = (
                        event.startswith("authorization_initial:")
                        or event.startswith("rollback_authorization_initial:")
                    )
                    if is_initial:
                        if records:
                            raise RecoveryJournalError("initial authorization history is duplicated")
                        records.append(record)
                    else:
                        if not records:
                            raise RecoveryJournalError("authorization renewal precedes initial authorization")
                        stable = ("device_id", "installation_id", "incident_id", "recovery_sequence",
                                  "target_plan_digest", "target_release_digest", "actions")
                        if any(record.get(name) != records[0].get(name) for name in stable):
                            raise RecoveryJournalError("authorization renewal changes original recovery scope")
                        if (
                            record["nonce"] in {item["nonce"] for item in records}
                            or record["payload_sha256"] in {item["payload_sha256"] for item in records}
                            or issued <= datetime.fromisoformat(records[-1]["issued_at"])
                            or issued < datetime.fromisoformat(records[-1]["expires_at"])
                        ):
                            raise RecoveryJournalError("authorization renewal reuses identity or moves backwards")
                        records.append(record)
                elif event.startswith("artifact_identity:"):
                    if plan_id not in prepared_plans or type(action_index) is not int:
                        raise RecoveryJournalError("file identity event has no prepared plan or valid action index")
                    statuses = expected_actions[plan_id]
                    items = expected_items[plan_id]
                    if not 0 <= action_index < len(statuses):
                        raise RecoveryJournalError("file identity event references an unknown action")
                    if statuses[action_index] != "started" or items[action_index].get("action") != "restore_missing_file":
                        raise RecoveryJournalError("file identity can only follow a started restore action")
                    try:
                        identity = json.loads(event.removeprefix("artifact_identity:"), object_pairs_hook=_unique_json_object)
                    except (ValueError, TypeError):
                        raise RecoveryJournalError("file identity event payload is malformed") from None
                    if (
                        not isinstance(identity, dict)
                        or set(identity) != {"device", "inode", "size", "mode", "sha256"}
                        or type(identity.get("device")) is not int or identity["device"] < 0
                        or type(identity.get("inode")) is not int or identity["inode"] <= 0
                        or type(identity.get("size")) is not int or identity["size"] < 0
                        or type(identity.get("mode")) is not int or identity["mode"] not in {0o644, 0o755}
                        or identity.get("sha256") != items[action_index].get("expected_sha256")
                    ):
                        raise RecoveryJournalError("file identity event values do not match the signed restore action")
                    key = (plan_id, action_index)
                    if key in expected_identities:
                        raise RecoveryJournalError("restore action has duplicate file identity events")
                    expected_identities[key] = identity
                elif event in {"rollback_intent", "rollback_moved", "rollback_completed"}:
                    if plan_id not in prepared_plans or type(action_index) is not int:
                        raise RecoveryJournalError("rollback event has no prepared plan or valid action index")
                    key = (plan_id, action_index)
                    if not 0 <= action_index < len(expected_actions[plan_id]):
                        raise RecoveryJournalError("rollback event references an unknown action")
                    if (
                        expected_items[plan_id][action_index].get("action") != "restore_missing_file"
                        or expected_actions[plan_id][action_index] != "verified"
                        or key not in expected_identities
                        or not expected_authorizations.get((plan_id, "rollback"))
                    ):
                        raise RecoveryJournalError(
                            "rollback events require a verified restore, recorded inode identity, and prior rollback authority"
                        )
                    previous_rollback = expected_rollback.get(key, "none")
                    allowed = {
                        "none": ("rollback_intent", "intent"),
                        "intent": ("rollback_moved", "moved"),
                        "moved": ("rollback_completed", "completed"),
                    }
                    expected_event = allowed.get(previous_rollback)
                    if expected_event is None or event != expected_event[0]:
                        raise RecoveryJournalError("rollback journal event sequence is invalid or duplicated")
                    expected_rollback[key] = expected_event[1]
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
            for (plan_id, scope), records in expected_authorizations.items():
                stored_digest = next(row[1] for row in plans if row[0] == plan_id)
                stored_authorization = self._connection.execute(
                    "SELECT authorization_digest FROM recovery_plans WHERE plan_id=?",
                    (plan_id,),
                ).fetchone()
                if not records or records[0].get("target_plan_digest") != stored_digest:
                    raise RecoveryJournalError("initial authorization history is not bound to the stored plan")
                if (
                    scope == "recovery"
                    and (
                        stored_authorization is None
                        or records[0].get("payload_sha256") != stored_authorization[0]
                    )
                ):
                    raise RecoveryJournalError("initial recovery authorization differs from the stored authorization digest")
            for plan_id in expected_actions:
                recovery_records = expected_authorizations.get((plan_id, "recovery"), [])
                rollback_records = expected_authorizations.get((plan_id, "rollback"), [])
                if rollback_records:
                    if not recovery_records:
                        raise RecoveryJournalError("rollback authorization has no original recovery authority")
                    if (
                        any(item.get("action") != "restore_missing_file" for item in expected_items[plan_id])
                        or any(status != "verified" for status in expected_actions[plan_id])
                        or any(
                            (plan_id, index) not in expected_identities
                            for index in range(len(expected_items[plan_id]))
                        )
                    ):
                        raise RecoveryJournalError(
                            "rollback authorization requires every signed restore to be verified and inode-journaled"
                        )
                    stable = (
                        "device_id", "installation_id", "incident_id",
                        "recovery_sequence", "target_plan_digest", "target_release_digest",
                    )
                    if any(
                        rollback_records[0].get(field) != recovery_records[0].get(field)
                        for field in stable
                    ):
                        raise RecoveryJournalError(
                            "rollback authorization identity differs from the original recovery authority"
                        )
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
