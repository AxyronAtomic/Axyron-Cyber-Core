"""Encrypted, owner-scoped persistence for opaque pending inference references."""
from __future__ import annotations

import json
from hashlib import sha256
from threading import RLock
from typing import Any

from core.secrets.store import EncryptedFileSecretStore
from core.state.paths import default_secret_key_path, default_secrets_db_path

_INDEX_ID = "axyron-core-pending-inference-v1"
_REQUIRED = ("task_id", "job_id", "conversation_id", "request_id")


class PendingInferenceStore:
    """Persist only opaque provider/task identifiers, never prompts or outputs.

    The index is encrypted by EncryptedFileSecretStore (AES-256-GCM). Its
    encryption key is held in the user's local state directory with the
    permissions enforced by that store. This is not a hardware-backed vault.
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
    def _index_id(owner: str) -> str:
        return _INDEX_ID + ':' + sha256(owner.encode('utf-8')).hexdigest()

    def _read(self, owner: str) -> dict[str, dict[str, str]]:
        raw = self._store.get(owner, self._index_id(owner))
        if raw is None:
            return {}
        try:
            data = json.loads(raw)
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeError("pending inference index is corrupt; refusing recovery") from exc
        if not isinstance(data, dict):
            raise RuntimeError("pending inference index has invalid structure")
        records: dict[str, dict[str, str]] = {}
        for task_id, record in data.items():
            normalized = self._normalize(record)
            if normalized["task_id"] != task_id:
                raise RuntimeError("pending inference index task identity mismatch")
            records[task_id] = normalized
            if len(records) > 1000:
                raise RuntimeError('pending inference index exceeds the recovery limit')
        return records

    def list(self, owner: str) -> list[dict[str, str]]:
        owner = self._owner(owner)
        with self._lock:
            if self._closed:
                raise RuntimeError("pending inference store is closed")
            return sorted(self._read(owner).values(), key=lambda item: item["task_id"])

    def save(self, owner: str, record: dict[str, Any]) -> None:
        owner = self._owner(owner)
        normalized = self._normalize(record)
        with self._lock:
            if self._closed:
                raise RuntimeError("pending inference store is closed")
            records = self._read(owner)
            records[normalized["task_id"]] = normalized
            if len(records) > 1000:
                raise ValueError("too many pending inference jobs")
            encoded = json.dumps(records, separators=(",", ":"), sort_keys=True)
            if len(encoded.encode("utf-8")) > 1_048_576:
                raise ValueError("pending inference index exceeds 1 MiB")
            self._store.put_named(owner, self._index_id(owner), encoded)

    def remove(self, owner: str, task_id: str) -> None:
        owner = self._owner(owner)
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id is required")
        with self._lock:
            if self._closed:
                raise RuntimeError("pending inference store is closed")
            records = self._read(owner)
            records.pop(task_id, None)
            if records:
                encoded = json.dumps(records, separators=(",", ":"), sort_keys=True)
                self._store.put_named(owner, self._index_id(owner), encoded)
            else:
                self._store.revoke(owner, self._index_id(owner))

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._owns_store:
                self._store.close()
