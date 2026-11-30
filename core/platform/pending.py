"""Encrypted, owner-scoped persistence for opaque pending inference references."""
from __future__ import annotations

import json
from hashlib import sha256
from threading import RLock
from typing import Any

from core.secrets.store import EncryptedFileSecretStore
from core.state.paths import default_secret_key_path, default_secrets_db_path

_RECORD_PREFIX = "axyron-core-pending-inference:"
_REQUIRED = ("task_id", "job_id", "conversation_id", "request_id")


class PendingInferenceStore:
    """Persist opaque job references, never prompts, outputs, or bearer tokens.

    Each pending job is an independent AES-256-GCM encrypted record, scoped to
    the local principal. Separate records avoid a shared-index lost-update race.
    """

    def __init__(self, store: EncryptedFileSecretStore | None = None) -> None:
        self._store = store or EncryptedFileSecretStore(
            default_secrets_db_path(), key_path=default_secret_key_path(),
        )
        self._owns_store = store is None
        self._lock = RLock()
        self._closed = False

    @staticmethod
    def _owner(owner: str) -> str:
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("principal owner is required")
        return owner.strip()

    @staticmethod
    def _normalize(record: dict[str, Any]) -> dict[str, str]:
        if not isinstance(record, dict):
            raise TypeError("pending inference record must be an object")
        normalized: dict[str, str] = {}
        for key in _REQUIRED:
            value = record.get(key)
            if not isinstance(value, str) or not value.strip() or len(value) > 512:
                raise ValueError(f"pending inference {key} is invalid")
            normalized[key] = value.strip()
        return normalized

    @staticmethod
    def _secret_id(task_id: str) -> str:
        return _RECORD_PREFIX + sha256(task_id.encode("utf-8")).hexdigest()

    def list(self, owner: str) -> list[dict[str, str]]:
        owner = self._owner(owner)
        with self._lock:
            if self._closed:
                raise RuntimeError("pending inference store is closed")
            rows = self._store.list_named(owner, _RECORD_PREFIX)
            records: list[dict[str, str]] = []
            for secret_id, raw in rows:
                try:
                    record = self._normalize(json.loads(raw))
                except (TypeError, ValueError, json.JSONDecodeError) as exc:
                    raise RuntimeError("pending inference record is corrupt; refusing recovery") from exc
                if self._secret_id(record["task_id"]) != secret_id:
                    raise RuntimeError("pending inference record identity mismatch")
                records.append(record)
                if len(records) > 1000:
                    raise RuntimeError("pending inference count exceeds the recovery limit")
            return sorted(records, key=lambda item: item["task_id"])

    def save(self, owner: str, record: dict[str, Any]) -> None:
        owner = self._owner(owner)
        normalized = self._normalize(record)
        encoded = json.dumps(normalized, separators=(",", ":"), sort_keys=True)
        with self._lock:
            if self._closed:
                raise RuntimeError("pending inference store is closed")
            self._store.put_named(owner, self._secret_id(normalized["task_id"]), encoded)

    def remove(self, owner: str, task_id: str) -> None:
        owner = self._owner(owner)
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id is required")
        with self._lock:
            if self._closed:
                raise RuntimeError("pending inference store is closed")
            self._store.revoke(owner, self._secret_id(task_id.strip()))

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._owns_store:
                self._store.close()
