"""Owner-scoped content-addressed evidence storage.

This backend detects content corruption on read. It is not an externally
anchored ledger: an attacker controlling the host and metadata database can
rewrite both the evidence and its metadata.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import NamedTuple


class EvidenceRecord(NamedTuple):
    evidence_id: str
    owner: str
    sha256: str
    size: int
    media_type: str
    created_at: str


def _required_text(value: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    if len(value) > 512:
        raise ValueError(f"{field} is too long")
    return value.strip()


class SQLiteEvidenceStore:
    """Immutable content-addressed blobs with owner-scoped SQLite metadata."""

    def __init__(self, root: str | Path, *, max_blob_bytes: int = 25 * 1024 * 1024) -> None:
        if isinstance(max_blob_bytes, bool) or not isinstance(max_blob_bytes, int) or max_blob_bytes < 1:
            raise ValueError("max_blob_bytes must be a positive integer")
        self.root = Path(root).expanduser().absolute()
        self.max_blob_bytes = max_blob_bytes
        self._lock = RLock()
        self.root.mkdir(parents=True, exist_ok=True)
        self._reject_symlink(self.root)
        self.blob_root = self.root / "sha256"
        self.blob_root.mkdir(mode=0o700, exist_ok=True)
        self._reject_symlink(self.blob_root)
        self.db_path = self.root / "evidence.sqlite3"
        self._reject_existing_symlink(self.db_path)
        self._conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                evidence_id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                digest TEXT NOT NULL,
                size INTEGER NOT NULL CHECK(size >= 0),
                media_type TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(owner, digest, evidence_id)
            )
        """)
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_owner ON evidence(owner, created_at)")
        self._conn.commit()
        if os.name == "posix":
            os.chmod(self.root, 0o700)
            os.chmod(self.blob_root, 0o700)
            os.chmod(self.db_path, 0o600)

    @staticmethod
    def _reject_symlink(path: Path) -> None:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise PermissionError("evidence storage directory must be a real directory")

    @staticmethod
    def _reject_existing_symlink(path: Path) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise PermissionError("evidence database must be a regular file")

    def _blob_path(self, digest: str) -> Path:
        return self.blob_root / digest[:2] / digest[2:]

    def put(self, owner: str, evidence_id: str, content: bytes, *, media_type: str = "application/octet-stream") -> EvidenceRecord:
        owner = _required_text(owner, "owner")
        evidence_id = _required_text(evidence_id, "evidence_id")
        media_type = _required_text(media_type, "media_type")
        if not isinstance(content, bytes):
            raise TypeError("evidence content must be bytes")
        if len(content) > self.max_blob_bytes:
            raise ValueError("evidence exceeds configured size limit")
        digest = hashlib.sha256(content).hexdigest()
        now = datetime.now(timezone.utc).isoformat()
        blob = self._blob_path(digest)
        blob.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._reject_symlink(blob.parent)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
        if os.name == "posix":
            flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(blob, flags, 0o600)
        except FileExistsError:
            self._verify_blob(blob, digest, len(content))
        else:
            try:
                with os.fdopen(fd, "wb", closefd=True) as stream:
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
            except Exception:
                try:
                    blob.unlink()
                except OSError:
                    pass
                raise
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                existing = self._conn.execute(
                    "SELECT owner,digest,size,media_type,created_at FROM evidence WHERE evidence_id=?",
                    (evidence_id,),
                ).fetchone()
                if existing is not None:
                    if existing[0] != owner:
                        raise PermissionError("evidence identifier belongs to another owner")
                    if existing[1] != digest or existing[2] != len(content) or existing[3] != media_type:
                        raise ValueError("evidence identifiers are immutable")
                    self._conn.execute("COMMIT")
                    return EvidenceRecord(evidence_id, owner, existing[1], existing[2], existing[3], existing[4])
                self._conn.execute(
                    "INSERT INTO evidence(evidence_id,owner,digest,size,media_type,created_at) VALUES(?,?,?,?,?,?)",
                    (evidence_id, owner, digest, len(content), media_type, now),
                )
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
        return EvidenceRecord(evidence_id, owner, digest, len(content), media_type, now)

    def _verify_blob(self, path: Path, digest: str, expected_size: int) -> None:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise PermissionError("evidence blob must be a regular file")
        if info.st_size != expected_size:
            raise RuntimeError("evidence blob size mismatch")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        if os.name == "posix":
            flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or opened.st_size != expected_size:
                raise RuntimeError("evidence blob changed during verification")
            hasher = hashlib.sha256()
            chunks = []
            with os.fdopen(fd, "rb", closefd=True) as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    hasher.update(chunk)
                    chunks.append(chunk)
            data = b"".join(chunks)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        if hasher.hexdigest() != digest:
            raise RuntimeError("evidence blob integrity verification failed")
        return data

    def get(self, owner: str, evidence_id: str) -> tuple[EvidenceRecord, bytes] | None:
        owner = _required_text(owner, "owner")
        evidence_id = _required_text(evidence_id, "evidence_id")
        with self._lock:
            row = self._conn.execute(
                "SELECT evidence_id,owner,digest,size,media_type,created_at FROM evidence WHERE evidence_id=? AND owner=?",
                (evidence_id, owner),
            ).fetchone()
        if row is None:
            return None
        record = EvidenceRecord(*row)
        blob = self._blob_path(record.sha256)
        data = self._verify_blob(blob, record.sha256, record.size)
        return record, data

    def list(self, owner: str, *, limit: int = 100) -> tuple[EvidenceRecord, ...]:
        owner = _required_text(owner, "owner")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock:
            rows = self._conn.execute(
                "SELECT evidence_id,owner,digest,size,media_type,created_at FROM evidence WHERE owner=? ORDER BY created_at DESC,evidence_id LIMIT ?",
                (owner, limit),
            ).fetchall()
        return tuple(EvidenceRecord(*row) for row in rows)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class AuthorizedEvidenceStoreTool:
    """Tool adapter deriving ownership from the executor's trusted auth context."""

    def __init__(self, store: SQLiteEvidenceStore, audit_trail) -> None:
        if not isinstance(store, SQLiteEvidenceStore):
            raise TypeError("store must be SQLiteEvidenceStore")
        if not callable(getattr(audit_trail, "append", None)):
            raise TypeError("audit_trail must provide append")
        self.store = store
        self.audit_trail = audit_trail

    def execute_authorized(self, invocation, arguments: dict):
        import base64
        from core.audit.trail import AuditEvent

        if not isinstance(arguments, dict):
            raise TypeError("evidence arguments must be an object")
        context = getattr(invocation, "auth_context", None)
        principal = getattr(context, "principal", None)
        owner = getattr(principal, "principal_id", None)
        if not isinstance(owner, str) or not owner.strip():
            raise PermissionError("authenticated evidence principal required")
        case_id = _required_text(arguments.get("case_id"), "case_id")
        action = _required_text(arguments.get("action"), "action")
        if action not in {"store", "get", "list"}:
            raise PermissionError("unsupported evidence action")
        task_id = getattr(invocation, "task_id", None)
        if not isinstance(task_id, str) or not task_id.strip():
            raise PermissionError("authenticated task_id required")

        evidence_id = arguments.get("evidence_id")
        scoped_id = None
        if action in {"store", "get"}:
            evidence_id = _required_text(evidence_id, "evidence_id")
            scoped_id = f"{case_id}/{evidence_id}"

        # Record the authorized request before touching evidence data. The event
        # contains identifiers only; evidence bytes and caller-supplied secrets
        # are deliberately excluded.
        self.audit_trail.append(AuditEvent.create(
            event_type="evidence.operation.requested",
            principal_id=owner,
            action=f"evidence.{action}",
            resource=f"case:{case_id}" + (f"/evidence:{evidence_id}" if evidence_id else ""),
            allowed=True,
            reason=f"authorized task:{task_id}",
        ))

        if action == "store":
            encoded = arguments.get("content_base64")
            if not isinstance(encoded, str) or len(encoded) > ((self.store.max_blob_bytes + 2) // 3) * 4:
                raise ValueError("content_base64 missing or exceeds configured size limit")
            try:
                content = base64.b64decode(encoded, validate=True)
            except Exception as exc:
                raise ValueError("content_base64 must be valid base64") from exc
            record = self.store.put(
                owner, scoped_id, content,
                media_type=arguments.get("media_type", "application/octet-stream"),
            )
            return {
                "tool_id": "evidence_store", "status": "ok",
                "action": action, "evidence_id": evidence_id,
                "case_id": case_id, "sha256": record.sha256,
                "size": record.size, "created_at": record.created_at,
                "integrity_verified": True,
            }

        if action == "get":
            loaded = self.store.get(owner, scoped_id)
            if loaded is None:
                return {"tool_id": "evidence_store", "status": "not_found", "case_id": case_id, "evidence_id": evidence_id}
            record, content = loaded
            return {
                "tool_id": "evidence_store", "status": "ok",
                "action": action, "case_id": case_id,
                "evidence_id": evidence_id, "sha256": record.sha256,
                "size": record.size,
                "content_base64": base64.b64encode(content).decode("ascii"),
                "integrity_verified": True,
            }

        prefix = f"{case_id}/"
        records = tuple(item for item in self.store.list(owner, limit=1000) if item.evidence_id.startswith(prefix))
        return {
            "tool_id": "evidence_store", "status": "ok",
            "action": action, "case_id": case_id,
            "items": [
                {"evidence_id": item.evidence_id[len(prefix):], "sha256": item.sha256,
                 "size": item.size, "media_type": item.media_type, "created_at": item.created_at}
                for item in records
            ],
        }

    def __call__(self, *args, **kwargs):
        # Calling this adapter without executor-supplied identity is forbidden.
        raise PermissionError("evidence adapter requires AuthorizedToolExecutor context")
