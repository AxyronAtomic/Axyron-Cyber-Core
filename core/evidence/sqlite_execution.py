"""Durable, principal-scoped SQLite journal for execution receipts.

The journal preserves process-recorded claims; it does not authenticate the caller,
sign receipts, or provide external tamper anchoring.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from threading import RLock

from core.evidence.execution import ToolExecutionReceipt


class SQLiteExecutionReceiptStore:
    """Append-only durable receipt journal with integrity verification."""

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
            self._db.execute("PRAGMA busy_timeout=5000")
            self._db.execute("""CREATE TABLE IF NOT EXISTS execution_receipts (
                receipt_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                digest TEXT NOT NULL,
                appended_at TEXT NOT NULL
            )""")
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_execution_receipts_scope "
                "ON execution_receipts(task_id, principal_id, appended_at, receipt_id)"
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
            raise RuntimeError("execution receipt store is closed")

    @staticmethod
    def _encode(receipt: ToolExecutionReceipt) -> str:
        if not isinstance(receipt, ToolExecutionReceipt):
            raise TypeError("receipt must be a ToolExecutionReceipt")
        if receipt.origin_verified or receipt.outcome != "succeeded":
            raise ValueError("only unverified successful receipts are accepted")
        if receipt.digest != receipt.canonical_digest():
            raise ValueError("execution receipt digest mismatch")
        import json
        from dataclasses import asdict
        payload = asdict(receipt)
        payload["started_at"] = receipt.started_at.isoformat()
        payload["completed_at"] = receipt.completed_at.isoformat()
        return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)

    @staticmethod
    def _decode(payload: str) -> ToolExecutionReceipt:
        import json
        from datetime import datetime
        try:
            value = json.loads(payload)
            value["started_at"] = datetime.fromisoformat(value["started_at"])
            value["completed_at"] = datetime.fromisoformat(value["completed_at"])
            receipt = ToolExecutionReceipt(**value)
            if receipt.origin_verified or receipt.outcome != "succeeded":
                raise ValueError("receipt trust flags are invalid")
            if receipt.digest != receipt.canonical_digest():
                raise ValueError("receipt digest mismatch")
            return receipt
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeError("corrupt execution receipt; refusing retrieval") from exc

    def append(self, receipt: ToolExecutionReceipt) -> ToolExecutionReceipt:
        payload = self._encode(receipt)
        with self._lock:
            self._ensure_open()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "INSERT INTO execution_receipts(receipt_id,task_id,principal_id,payload,digest,appended_at) "
                    "VALUES(?,?,?,?,?,?)",
                    (receipt.receipt_id, receipt.task_id, receipt.principal_id,
                     payload, receipt.digest, receipt.completed_at.isoformat()),
                )
                self._db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._db.execute("ROLLBACK")
                raise ValueError("execution receipt already exists") from exc
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return receipt

    def list_for_task(self, task_id: str, *, principal_id: str) -> tuple[ToolExecutionReceipt, ...]:
        for name, value in (("task_id", task_id), ("principal_id", principal_id)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        with self._lock:
            self._ensure_open()
            rows = self._db.execute(
                "SELECT payload,digest FROM execution_receipts "
                "WHERE task_id=? AND principal_id=? ORDER BY appended_at,receipt_id",
                (task_id, principal_id),
            ).fetchall()
        receipts = []
        for payload, stored_digest in rows:
            receipt = self._decode(payload)
            if receipt.digest != stored_digest:
                raise RuntimeError("execution receipt index digest mismatch")
            receipts.append(receipt)
        return tuple(receipts)

    def verify(self) -> bool:
        with self._lock:
            self._ensure_open()
            integrity = self._db.execute("PRAGMA integrity_check").fetchall()
            rows = self._db.execute(
                "SELECT receipt_id,task_id,principal_id,payload,digest "
                "FROM execution_receipts ORDER BY appended_at,receipt_id"
            ).fetchall()
        if integrity != [("ok",)]:
            return False
        try:
            for receipt_id, task_id, principal_id, payload, digest in rows:
                receipt = self._decode(payload)
                if (receipt.receipt_id != receipt_id or receipt.task_id != task_id
                        or receipt.principal_id != principal_id or receipt.digest != digest):
                    return False
        except (RuntimeError, TypeError, ValueError):
            return False
        return True

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._db.close()
                self._closed = True
