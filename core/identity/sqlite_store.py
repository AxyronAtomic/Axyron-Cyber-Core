"""Durable SQLite identity and bearer-credential registry."""
from __future__ import annotations

import hashlib
import math
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from secrets import token_urlsafe
from threading import RLock

from .models import AuthContext, PrincipalType, SecurityPrincipal

_SCHEMA_VERSION = 1


class SQLiteIdentityStore:
    """Persist principals and hashed bearer credentials across process restarts.

    Credentials are high-entropy opaque tokens. Only their SHA-256 identifiers
    are stored; callers receive the raw token once from issue_credential().
    This store does not encrypt the database or replace OS-level file protection.
    """

    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or not math.isfinite(float(timeout_seconds)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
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
                    """CREATE TABLE IF NOT EXISTS identity_metadata (
                        key TEXT PRIMARY KEY, value TEXT NOT NULL
                    )"""
                )
                row = self._connection.execute(
                    "SELECT value FROM identity_metadata WHERE key='schema_version'"
                ).fetchone()
                version = int(row[0]) if row else 0
                if version not in (0, _SCHEMA_VERSION):
                    raise RuntimeError("unsupported SQLite identity schema version")
                self._connection.execute(
                    """CREATE TABLE IF NOT EXISTS identity_principals (
                        principal_id TEXT PRIMARY KEY,
                        principal_type TEXT NOT NULL CHECK(
                            principal_type IN ('local_user','local_service','agent')
                        ),
                        enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
                    )"""
                )
                self._connection.execute(
                    """CREATE TABLE IF NOT EXISTS identity_credentials (
                        credential_id TEXT PRIMARY KEY,
                        principal_id TEXT NOT NULL REFERENCES identity_principals(principal_id)
                            ON DELETE RESTRICT,
                        created_at TEXT NOT NULL,
                        revoked_at TEXT
                    )"""
                )
                self._connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_identity_credentials_principal "
                    "ON identity_credentials(principal_id, revoked_at)"
                )
                self._connection.execute(
                    "INSERT INTO identity_metadata(key,value) VALUES('schema_version',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (str(_SCHEMA_VERSION),),
                )
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("identity store is closed")

    @staticmethod
    def _credential_id(credential: str) -> str:
        if not isinstance(credential, str) or not credential:
            raise ValueError("credential must be a non-empty string")
        return hashlib.sha256(credential.encode("utf-8")).hexdigest()

    @staticmethod
    def _principal(row) -> SecurityPrincipal:
        try:
            return SecurityPrincipal(
                principal_id=row[0],
                principal_type=PrincipalType(row[1]),
                enabled=bool(row[2]),
            )
        except (TypeError, ValueError) as exc:
            raise RuntimeError("corrupt identity principal record") from exc

    def register(self, principal: SecurityPrincipal) -> None:
        if not isinstance(principal, SecurityPrincipal):
            raise TypeError("principal must be a SecurityPrincipal")
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.execute(
                    "INSERT INTO identity_principals(principal_id,principal_type,enabled) "
                    "VALUES(?,?,?)",
                    (principal.principal_id, principal.principal_type.value, int(principal.enabled)),
                )
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def set_enabled(self, principal_id: str, enabled: bool) -> bool:
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id is required")
        if not isinstance(enabled, bool):
            raise TypeError("enabled must be a boolean")
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = self._connection.execute(
                    "UPDATE identity_principals SET enabled=? WHERE principal_id=?",
                    (int(enabled), principal_id),
                )
                self._connection.execute("COMMIT")
                return cursor.rowcount == 1
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def issue_credential(self, principal_id: str) -> str:
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id is required")
        credential = token_urlsafe(32)
        credential_id = self._credential_id(credential)
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT enabled FROM identity_principals WHERE principal_id=?",
                    (principal_id,),
                ).fetchone()
                if row is None or not row[0]:
                    raise ValueError("principal is unknown or disabled")
                self._connection.execute(
                    "INSERT INTO identity_credentials(credential_id,principal_id,created_at) "
                    "VALUES(?,?,?)",
                    (credential_id, principal_id, datetime.now(timezone.utc).isoformat()),
                )
                self._connection.execute("COMMIT")
                return credential
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def revoke_credential(self, credential: str) -> None:
        credential_id = self._credential_id(credential)
        with self._lock:
            self._ensure_open()
            self._connection.execute(
                "UPDATE identity_credentials SET revoked_at=? "
                "WHERE credential_id=? AND revoked_at IS NULL",
                (datetime.now(timezone.utc).isoformat(), credential_id),
            )

    def authenticate(self, credential: str) -> AuthContext | None:
        if not isinstance(credential, str) or not credential:
            return None
        credential_id = self._credential_id(credential)
        with self._lock:
            self._ensure_open()
            row = self._connection.execute(
                """SELECT p.principal_id,p.principal_type,p.enabled,c.credential_id
                   FROM identity_credentials c
                   JOIN identity_principals p ON p.principal_id=c.principal_id
                   WHERE c.credential_id=? AND c.revoked_at IS NULL""",
                (credential_id,),
            ).fetchone()
        if row is None or not row[2]:
            return None
        return AuthContext.now(self._principal(row[:3]), row[3])

    def validate_context(self, context: AuthContext) -> bool:
        if not isinstance(context, AuthContext) or not context.principal.enabled:
            return False
        try:
            if not isinstance(context.authenticated_at, datetime) or context.authenticated_at.tzinfo is None:
                return False
            if not isinstance(context.credential_id, str) or len(context.credential_id) != 64:
                return False
            with self._lock:
                self._ensure_open()
                row = self._connection.execute(
                    """SELECT p.principal_id,p.principal_type,p.enabled
                       FROM identity_credentials c
                       JOIN identity_principals p ON p.principal_id=c.principal_id
                       WHERE c.credential_id=? AND c.revoked_at IS NULL""",
                    (context.credential_id,),
                ).fetchone()
            return row is not None and self._principal(row) == context.principal
        except (RuntimeError, TypeError, ValueError):
            return False

    def get(self, principal_id: str) -> SecurityPrincipal | None:
        with self._lock:
            self._ensure_open()
            row = self._connection.execute(
                "SELECT principal_id,principal_type,enabled FROM identity_principals "
                "WHERE principal_id=? AND enabled=1",
                (principal_id,),
            ).fetchone()
        return self._principal(row) if row else None

    def integrity_check(self) -> bool:
        with self._lock:
            self._ensure_open()
            result = self._connection.execute("PRAGMA integrity_check").fetchall()
            foreign_keys = self._connection.execute("PRAGMA foreign_key_check").fetchall()
            version = self._connection.execute(
                "SELECT value FROM identity_metadata WHERE key='schema_version'"
            ).fetchone()
        return result == [("ok",)] and not foreign_keys and version == (str(_SCHEMA_VERSION),)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True
