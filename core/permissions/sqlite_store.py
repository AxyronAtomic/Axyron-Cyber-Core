"""Durable SQLite capability grants with exact-scope, fail-closed matching."""
from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path
from threading import RLock

from .capability import Capability

_SCHEMA_VERSION = 1


class SQLiteCapabilityStore:
    """Persist explicit grants and revocations; never creates a default grant."""

    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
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
                    "CREATE TABLE IF NOT EXISTS capability_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                row = self._connection.execute(
                    "SELECT value FROM capability_metadata WHERE key='schema_version'"
                ).fetchone()
                version = int(row[0]) if row else 0
                if version not in (0, _SCHEMA_VERSION):
                    raise RuntimeError("unsupported SQLite capability schema version")
                self._connection.execute(
                    """CREATE TABLE IF NOT EXISTS capability_grants (
                        capability_id TEXT PRIMARY KEY,
                        principal_id TEXT NOT NULL,
                        action TEXT NOT NULL,
                        resource TEXT NOT NULL,
                        agent_id TEXT,
                        expires_at TEXT,
                        revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))
                    )"""
                )
                self._connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_capability_scope "
                    "ON capability_grants(principal_id, action, resource, revoked)"
                )
                self._connection.execute(
                    "INSERT INTO capability_metadata(key,value) VALUES('schema_version',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (str(_SCHEMA_VERSION),),
                )
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("capability store is closed")

    def grant(self, capability: Capability) -> None:
        if not isinstance(capability, Capability):
            raise TypeError("capability must be a Capability")
        if not capability.capability_id.strip() or not capability.principal_id.strip():
            raise ValueError("capability and principal IDs are required")
        if not capability.action.strip() or not capability.resource.strip():
            raise ValueError("capability action and resource are required")
        if capability.expires_at is not None and capability.expires_at.tzinfo is None:
            raise ValueError("capability expiry must be timezone-aware")
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.execute(
                    """INSERT INTO capability_grants
                       (capability_id,principal_id,action,resource,agent_id,expires_at,revoked)
                       VALUES(?,?,?,?,?,?,?)""",
                    (
                        capability.capability_id, capability.principal_id,
                        capability.action, capability.resource, capability.agent_id,
                        capability.expires_at.isoformat() if capability.expires_at else None,
                        int(capability.revoked),
                    ),
                )
                self._connection.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._connection.execute("ROLLBACK")
                raise ValueError("capability_id already exists") from exc
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def get(self, capability_id: str) -> Capability | None:
        if not isinstance(capability_id, str) or not capability_id.strip():
            raise ValueError("capability_id is required")
        with self._lock:
            self._ensure_open()
            row = self._connection.execute(
                """SELECT capability_id,principal_id,action,resource,expires_at,revoked,agent_id
                   FROM capability_grants WHERE capability_id=?""",
                (capability_id,),
            ).fetchone()
        if row is None:
            return None
        return Capability(
            capability_id=row[0], principal_id=row[1], action=row[2],
            resource=row[3],
            expires_at=datetime.fromisoformat(row[4]) if row[4] else None,
            revoked=bool(row[5]), agent_id=row[6],
        )

    def revoke(self, capability_id: str) -> None:
        if not isinstance(capability_id, str) or not capability_id.strip():
            raise ValueError("capability_id is required")
        with self._lock:
            self._ensure_open()
            self._connection.execute(
                "UPDATE capability_grants SET revoked=1 WHERE capability_id=?",
                (capability_id,),
            )

    def allows(
        self, principal_id: str, action: str, resource: str,
        agent_id: str | None = None,
    ) -> bool:
        if not all(isinstance(value, str) and value.strip() for value in (principal_id, action, resource)):
            return False
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute(
                """SELECT capability_id,principal_id,action,resource,expires_at,revoked,agent_id
                   FROM capability_grants
                   WHERE principal_id=? AND action=? AND revoked=0""",
                (principal_id, action),
            ).fetchall()
        now = datetime.now().astimezone()
        for row in rows:
            expires_at = datetime.fromisoformat(row[4]) if row[4] else None
            capability = Capability(
                capability_id=row[0], principal_id=row[1], action=row[2],
                resource=row[3], expires_at=expires_at, revoked=bool(row[5]),
                agent_id=row[6],
            )
            if capability.valid_for(principal_id, action, resource, now=now, agent_id=agent_id):
                return True
        return False

    def integrity_check(self) -> bool:
        with self._lock:
            self._ensure_open()
            result = self._connection.execute("PRAGMA integrity_check").fetchall()
            version = self._connection.execute(
                "SELECT value FROM capability_metadata WHERE key='schema_version'"
            ).fetchone()
            malformed = self._connection.execute(
                "SELECT 1 FROM capability_grants WHERE "
                "capability_id='' OR principal_id='' OR action='' OR resource='' "
                "OR (expires_at IS NOT NULL AND expires_at NOT LIKE '%+%' "
                "AND expires_at NOT LIKE '%Z') LIMIT 1"
            ).fetchone()
        return result == [("ok",)] and version == (str(_SCHEMA_VERSION),) and malformed is None

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True
