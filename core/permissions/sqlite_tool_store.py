"""Durable SQLite tool permissions; fail-closed exact-scope matching."""
from __future__ import annotations
import sqlite3
from pathlib import Path
from threading import RLock
from .tool import ToolPermission

_SCHEMA_VERSION = 1

class SQLiteToolPermissionStore:
    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds,bool) or not isinstance(timeout_seconds,(int,float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.path=Path(path).expanduser(); self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock=RLock(); self._closed=False
        self._connection=sqlite3.connect(self.path, timeout=float(timeout_seconds), isolation_level=None, check_same_thread=False)
        try:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA busy_timeout=5000")
            self._initialize()
            try: self.path.chmod(0o600)
            except OSError: pass
        except Exception:
            self._connection.close(); self._closed=True; raise

    def _initialize(self)->None:
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.execute("CREATE TABLE IF NOT EXISTS tool_permission_metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)")
                row=self._connection.execute("SELECT value FROM tool_permission_metadata WHERE key='schema_version'").fetchone()
                version=int(row[0]) if row else 0
                if version not in (0,_SCHEMA_VERSION): raise RuntimeError("unsupported SQLite tool permission schema version")
                self._connection.execute("""CREATE TABLE IF NOT EXISTS tool_permissions(
                    permission_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, tool_id TEXT NOT NULL, action TEXT NOT NULL,
                    resource TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
                    tool_version TEXT, tool_digest TEXT, expires_at TEXT)""")
                self._connection.execute("CREATE INDEX IF NOT EXISTS idx_tool_perm_scope ON tool_permissions(agent_id,tool_id,action,enabled)")
                self._connection.execute("INSERT INTO tool_permission_metadata(key,value) VALUES('schema_version',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(str(_SCHEMA_VERSION),))
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK"); raise

    def _ensure_open(self)->None:
        if self._closed: raise RuntimeError("tool permission store is closed")

    def grant(self, permission: ToolPermission)->None:
        if not isinstance(permission, ToolPermission): raise TypeError("permission must be ToolPermission")
        with self._lock:
            self._ensure_open(); self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.execute("""INSERT INTO tool_permissions(permission_id,agent_id,tool_id,action,resource,enabled,tool_version,tool_digest,expires_at)
                    VALUES(?,?,?,?,?,?,?,?,?)""", (permission.permission_id,permission.agent_id,permission.tool_id,permission.action,permission.resource,int(permission.enabled),permission.tool_version,permission.tool_digest,getattr(permission,"expires_at",None)))
                self._connection.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._connection.execute("ROLLBACK"); raise ValueError("tool permission already exists") from exc
            except Exception:
                self._connection.execute("ROLLBACK"); raise

    def revoke(self, permission_id: str)->None:
        if not isinstance(permission_id,str) or not permission_id.strip(): raise ValueError("permission_id required")
        with self._lock:
            self._ensure_open()
            self._connection.execute("UPDATE tool_permissions SET enabled=0 WHERE permission_id=?",(permission_id,))

    def allows(self, agent_id:str, tool_id:str, action:str, resource:str, tool_version:str|None=None, tool_digest:str|None=None, now=None)->bool:
        if not all(isinstance(v,str) and v.strip() for v in (agent_id,tool_id,action,resource)): return False
        with self._lock:
            self._ensure_open()
            rows=self._connection.execute("""SELECT permission_id,agent_id,tool_id,action,resource,enabled,tool_version,tool_digest,expires_at
                FROM tool_permissions WHERE agent_id=? AND tool_id=? AND action=? AND enabled=1""",(agent_id,tool_id,action)).fetchall()
        for row in rows:
            p=ToolPermission(*row[:5], bool(row[5]), row[6], row[7], row[8] if len(row)>8 else None)
            if p.allows(agent_id,tool_id,action,resource,tool_version,tool_digest,now=now): return True
        return False

    def integrity_check(self)->bool:
        with self._lock:
            self._ensure_open()
            ok=self._connection.execute("PRAGMA integrity_check").fetchone()==("ok",)
            ver=self._connection.execute("SELECT value FROM tool_permission_metadata WHERE key='schema_version'").fetchone()
        return ok and ver==(str(_SCHEMA_VERSION),)

    def close(self)->None:
        with self._lock:
            if not self._closed:
                self._connection.close(); self._closed=True
