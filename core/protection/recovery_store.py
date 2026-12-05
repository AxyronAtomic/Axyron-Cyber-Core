"""Durable, atomic one-time recovery challenges and replay prevention.

SQLite provides transactional single-use semantics across processes on one
installation. The database is local integrity state, not a hardware trust anchor.
"""
from __future__ import annotations

import os
import secrets
import sqlite3
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock

from core.protection.recovery_authority import (
    RecoveryAuthorizationError,
    VerifiedRecoveryAuthorization,
)

_MAX_CHALLENGE_TTL_SECONDS = 300


class RecoveryChallengeError(RuntimeError):
    """Raised when a recovery challenge is invalid, expired, or already consumed."""


@dataclass(frozen=True, slots=True)
class RecoveryChallenge:
    nonce: str
    device_id: str
    installation_id: str
    incident_id: str
    recovery_sequence: int
    issued_at: datetime
    expires_at: datetime


class RecoveryChallengeStore:
    """Persist recovery challenges and consume each exactly once transactionally."""

    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ValueError("recovery database path must not be a symbolic link")
        if self.path.exists() and not stat.S_ISREG(self.path.lstat().st_mode):
            raise ValueError("recovery database path must be a regular file")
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
            self._connection.execute("""
                CREATE TABLE IF NOT EXISTS recovery_challenges (
                    nonce TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    recovery_sequence INTEGER NOT NULL CHECK(recovery_sequence > 0),
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    consumed_at TEXT,
                    authorization_digest TEXT UNIQUE
                )
            """)
            self._connection.execute("COMMIT")
        except Exception:
            self._connection.execute("ROLLBACK")
            raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("recovery challenge store is closed")

    @staticmethod
    def _utc_now(now: datetime | None) -> datetime:
        value = now or datetime.now(timezone.utc)
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        return value.astimezone(timezone.utc)

    def issue(
        self,
        *,
        device_id: str,
        installation_id: str,
        incident_id: str,
        recovery_sequence: int,
        ttl_seconds: int = _MAX_CHALLENGE_TTL_SECONDS,
        now: datetime | None = None,
    ) -> RecoveryChallenge:
        for name, value in (
            ("device_id", device_id),
            ("installation_id", installation_id),
            ("incident_id", incident_id),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ValueError(f"{name} must be a non-empty string up to 256 characters")
        if type(recovery_sequence) is not int or recovery_sequence < 1:
            raise ValueError("recovery_sequence must be a positive integer")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= _MAX_CHALLENGE_TTL_SECONDS:
            raise ValueError("ttl_seconds must be between 1 and 300")
        issued_at = self._utc_now(now)
        expires_at = issued_at + timedelta(seconds=ttl_seconds)
        nonce = secrets.token_urlsafe(32)
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.execute("""
                    INSERT INTO recovery_challenges(
                        nonce,device_id,installation_id,incident_id,
                        recovery_sequence,issued_at,expires_at
                    ) VALUES(?,?,?,?,?,?,?)
                """, (
                    nonce, device_id, installation_id, incident_id,
                    recovery_sequence, issued_at.isoformat(), expires_at.isoformat(),
                ))
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return RecoveryChallenge(
            nonce=nonce,
            device_id=device_id,
            installation_id=installation_id,
            incident_id=incident_id,
            recovery_sequence=recovery_sequence,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def consume(
        self,
        authorization: VerifiedRecoveryAuthorization,
        *,
        now: datetime | None = None,
    ) -> None:
        """Atomically mark a verified authorization's matching challenge as used."""
        if not isinstance(authorization, VerifiedRecoveryAuthorization):
            raise TypeError("authorization must be VerifiedRecoveryAuthorization")
        current = self._utc_now(now)
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute("""
                    SELECT device_id,installation_id,incident_id,recovery_sequence,
                           issued_at,expires_at,consumed_at,authorization_digest
                    FROM recovery_challenges WHERE nonce=?
                """, (authorization.nonce,)).fetchone()
                if row is None:
                    raise RecoveryChallengeError("recovery challenge does not exist")
                device_id, installation_id, incident_id, sequence, issued, expires, consumed, digest = row
                if (
                    device_id != authorization.device_id
                    or installation_id != authorization.installation_id
                    or incident_id != authorization.incident_id
                    or sequence != authorization.recovery_sequence
                ):
                    raise RecoveryChallengeError("authorization does not match the issued recovery challenge")
                if consumed is not None or digest is not None:
                    raise RecoveryChallengeError("recovery challenge has already been consumed")
                issued_at = datetime.fromisoformat(issued)
                expires_at = datetime.fromisoformat(expires)
                if current < issued_at or current >= expires_at:
                    raise RecoveryChallengeError("recovery challenge is not currently valid")
                if authorization.issued_at < issued_at or authorization.expires_at > expires_at:
                    raise RecoveryChallengeError("authorization validity exceeds the recovery challenge")
                updated = self._connection.execute("""
                    UPDATE recovery_challenges
                    SET consumed_at=?, authorization_digest=?
                    WHERE nonce=? AND consumed_at IS NULL AND authorization_digest IS NULL
                """, (current.isoformat(), authorization.payload_sha256, authorization.nonce))
                if updated.rowcount != 1:
                    raise RecoveryChallengeError("recovery challenge was concurrently consumed")
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._connection.close()
            self._closed = True

    def __enter__(self) -> "RecoveryChallengeStore":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
