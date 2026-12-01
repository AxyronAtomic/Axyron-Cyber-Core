"""Durable SQLite implementation of the task/principal-scoped evidence store."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from threading import RLock

from .store import (
    MAX_EVIDENCE_BYTES, MAX_EVIDENCE_LIST_ITEMS, EvidenceClassification, EvidenceRecord,
)


class SQLiteEvidenceStore:
    """Append-only evidence journal with per-record digest verification.

    Digests detect accidental or unauthorized content changes relative to the
    stored envelope; they are not externally anchored signatures.
    """

    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive number")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._closed = False
        self._db = sqlite3.connect(
            self.path, timeout=float(timeout_seconds), isolation_level=None,
            check_same_thread=False,
        )
        try:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA busy_timeout=5000")
            self._db.execute("""CREATE TABLE IF NOT EXISTS evidence_records (
                evidence_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                content BLOB NOT NULL,
                digest TEXT NOT NULL,
                created_at TEXT NOT NULL,
                source_label_unverified TEXT NOT NULL,
                classification TEXT NOT NULL,
                media_type TEXT NOT NULL,
                origin_verified INTEGER NOT NULL CHECK(origin_verified = 0)
            )""")
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_evidence_scope "
                "ON evidence_records(task_id, principal_id, created_at, evidence_id)"
            )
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
            raise RuntimeError("evidence store is closed")

    @staticmethod
    def _encode(record: EvidenceRecord) -> tuple:
        if not isinstance(record, EvidenceRecord):
            raise TypeError("record must be an EvidenceRecord")
        if record.origin_verified or record.digest != record.canonical_digest():
            raise ValueError("evidence record trust flag or digest is invalid")
        return (
            record.evidence_id, record.task_id, record.principal_id, record.kind,
            sqlite3.Binary(record.content), record.digest, record.created_at.isoformat(),
            record.source_label_unverified, record.classification.value,
            record.media_type, 0,
        )

    @staticmethod
    def _decode(row: tuple) -> EvidenceRecord:
        (evidence_id, task_id, principal_id, kind, content, digest, created_at,
         source_label, classification, media_type, origin_verified) = row
        try:
            record = EvidenceRecord(
                evidence_id=evidence_id, task_id=task_id, principal_id=principal_id,
                kind=kind, content=bytes(content), digest=digest,
                created_at=datetime.fromisoformat(created_at),
                source_label_unverified=source_label,
                classification=EvidenceClassification(classification),
                media_type=media_type, origin_verified=bool(origin_verified),
            )
            if record.origin_verified or record.digest != record.canonical_digest():
                raise ValueError("evidence digest mismatch")
            return record
        except (TypeError, ValueError) as exc:
            raise RuntimeError("corrupt evidence record; refusing retrieval") from exc

    def append(
        self, task_id: str, principal_id: str, kind: str, content: bytes,
        *, source_label: str = "unspecified",
        classification: EvidenceClassification = EvidenceClassification.UNCLASSIFIED,
        media_type: str = "application/octet-stream", evidence_id: str | None = None,
    ) -> EvidenceRecord:
        for name, value in (("task_id", task_id), ("principal_id", principal_id),
                            ("kind", kind), ("source_label", source_label),
                            ("media_type", media_type)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(content, bytes):
            raise TypeError("evidence content must be bytes")
        if len(content) > MAX_EVIDENCE_BYTES:
            raise ValueError("evidence content exceeds 1 MiB")
        if not isinstance(classification, EvidenceClassification):
            raise TypeError("classification must be an EvidenceClassification")
        if evidence_id is None:
            from uuid import uuid4
            evidence_id = str(uuid4())
        if not isinstance(evidence_id, str) or not evidence_id.strip():
            raise ValueError("evidence_id must be a non-empty string when supplied")
        record = EvidenceRecord(
            evidence_id=evidence_id, task_id=task_id, principal_id=principal_id,
            kind=kind, content=content, digest="", source_label_unverified=source_label,
            classification=classification, media_type=media_type, origin_verified=False,
        )
        record = EvidenceRecord(
            evidence_id=record.evidence_id, task_id=record.task_id,
            principal_id=record.principal_id, kind=record.kind, content=record.content,
            digest=record.canonical_digest(), created_at=record.created_at,
            source_label_unverified=record.source_label_unverified,
            classification=record.classification, media_type=record.media_type,
            origin_verified=False,
        )
        values = self._encode(record)
        with self._lock:
            self._ensure_open()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                existing = self._db.execute(
                    "SELECT evidence_id,task_id,principal_id,kind,content,digest,created_at,"
                    "source_label_unverified,classification,media_type,origin_verified "
                    "FROM evidence_records WHERE evidence_id=?", (record.evidence_id,),
                ).fetchone()
                if existing is not None:
                    stored = self._decode(existing)
                    if (
                        stored.task_id != record.task_id
                        or stored.principal_id != record.principal_id
                        or stored.kind != record.kind
                        or stored.content != record.content
                        or stored.source_label_unverified != record.source_label_unverified
                        or stored.classification != record.classification
                        or stored.media_type != record.media_type
                    ):
                        raise ValueError(
                            "evidence_id already exists with different immutable content"
                        )
                    self._db.execute("COMMIT")
                    return stored
                self._db.execute(
                    "INSERT INTO evidence_records VALUES(?,?,?,?,?,?,?,?,?,?,?)", values
                )
                self._db.execute("COMMIT")
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return record

    def get(self, evidence_id: str, task_id: str, *, principal_id: str) -> EvidenceRecord | None:
        for name, value in (("evidence_id", evidence_id), ("task_id", task_id),
                            ("principal_id", principal_id)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        with self._lock:
            self._ensure_open()
            row = self._db.execute(
                "SELECT evidence_id,task_id,principal_id,kind,content,digest,created_at,"
                "source_label_unverified,classification,media_type,origin_verified "
                "FROM evidence_records WHERE evidence_id=? AND task_id=? AND principal_id=?",
                (evidence_id, task_id, principal_id),
            ).fetchone()
        return self._decode(row) if row is not None else None

    def list_for_task(
        self, task_id: str, *, principal_id: str,
        limit: int = MAX_EVIDENCE_LIST_ITEMS + 1,
        offset: int = 0,
        kind_prefix: str | None = None,
    ) -> tuple[EvidenceRecord, ...]:
        for name, value in (("task_id", task_id), ("principal_id", principal_id)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= 10000000:
            raise ValueError("offset must be between 0 and 10000000")
        if kind_prefix is not None and (not isinstance(kind_prefix, str) or not kind_prefix):
            raise ValueError("kind_prefix must be a non-empty string")
        with self._lock:
            self._ensure_open()
            if kind_prefix is None:
                rows = self._db.execute(
                    "SELECT evidence_id,task_id,principal_id,kind,content,digest,created_at,"
                    "source_label_unverified,classification,media_type,origin_verified "
                    "FROM evidence_records WHERE task_id=? AND principal_id=? "
                    "ORDER BY created_at,evidence_id LIMIT ? OFFSET ?", (task_id, principal_id, limit, offset),
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT evidence_id,task_id,principal_id,kind,content,digest,created_at,"
                    "source_label_unverified,classification,media_type,origin_verified "
                    "FROM evidence_records WHERE task_id=? AND principal_id=? AND substr(kind,1,?)=? "
                    "ORDER BY created_at,evidence_id LIMIT ? OFFSET ?",
                    (task_id, principal_id, len(kind_prefix), kind_prefix, limit, offset),
                ).fetchall()
        return tuple(self._decode(row) for row in rows)

    def verify(self) -> bool:
        with self._lock:
            self._ensure_open()
            integrity = self._db.execute("PRAGMA integrity_check").fetchall()
            rows = self._db.execute(
                "SELECT evidence_id,task_id,principal_id,kind,content,digest,created_at,"
                "source_label_unverified,classification,media_type,origin_verified "
                "FROM evidence_records ORDER BY created_at,evidence_id"
            ).fetchall()
        if integrity != [("ok",)]:
            return False
        try:
            for row in rows:
                self._decode(row)
        except (RuntimeError, TypeError, ValueError):
            return False
        return True

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._db.close()
                self._closed = True
