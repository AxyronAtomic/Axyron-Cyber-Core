"""Encrypted, owner-scoped persistence for opaque pending inference references."""
from __future__ import annotations

import json
import time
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
            secret_id = self._secret_id(normalized["task_id"])
            existing_raw = self._store.get(owner, secret_id)
            if existing_raw is not None:
                try:
                    existing = self._normalize(json.loads(existing_raw))
                except (TypeError, ValueError, json.JSONDecodeError) as exc:
                    raise RuntimeError("pending inference record is corrupt; refusing replacement") from exc
                if existing["request_id"] != normalized["request_id"]:
                    raise RuntimeError("pending inference task identity conflict")
            self._store.put_named(owner, secret_id, encoded)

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


_INTENT_PREFIX = "axyron-core-submission-intent:"
_INTENT_REQUIRED = ("task_id", "request_id", "stage")


class SubmissionIntentStore:
    """Encrypted journal written before any remote inference submission."""

    def __init__(self, store: EncryptedFileSecretStore | None = None) -> None:
        self._store = store or EncryptedFileSecretStore(
            default_secrets_db_path(), key_path=default_secret_key_path(),
        )
        self._owns_store = store is None
        self._lock = RLock()
        self._closed = False

    @staticmethod
    def _secret_id(request_id: str) -> str:
        return _INTENT_PREFIX + sha256(request_id.encode("utf-8")).hexdigest()

    @staticmethod
    def _normalize(record: dict[str, Any]) -> dict[str, str]:
        if not isinstance(record, dict):
            raise TypeError("submission intent must be an object")
        normalized: dict[str, str] = {}
        for key in _INTENT_REQUIRED:
            value = record.get(key)
            if not isinstance(value, str) or not value.strip() or len(value) > 512:
                raise ValueError(f"submission intent {key} is invalid")
            normalized[key] = value.strip()
        allowed = {"task_id", "request_id", "stage", "conversation_id", "job_id", "message_id"}
        if set(record) - allowed:
            raise ValueError("submission intent contains unsupported fields")
        for key in allowed - set(_INTENT_REQUIRED):
            value = record.get(key)
            if value is not None:
                if not isinstance(value, str) or not value.strip() or len(value) > 512:
                    raise ValueError(f"submission intent {key} is invalid")
                normalized[key] = value.strip()
        if normalized["stage"] not in {"conversation_requested", "conversation_created", "message_requested", "job_accepted", "terminal"}:
            raise ValueError("submission intent stage is invalid")
        return normalized

    def list(self, owner: str) -> list[dict[str, str]]:
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("principal owner is required")
        with self._lock:
            if self._closed:
                raise RuntimeError("submission intent store is closed")
            rows = self._store.list_named(owner.strip(), _INTENT_PREFIX)
            records = []
            for secret_id, raw in rows:
                try:
                    record = self._normalize(json.loads(raw))
                except (TypeError, ValueError, json.JSONDecodeError) as exc:
                    raise RuntimeError("submission intent is corrupt; refusing recovery") from exc
                if self._secret_id(record["request_id"]) != secret_id:
                    raise RuntimeError("submission intent identity mismatch")
                records.append(record)
                if len(records) > 1000:
                    raise RuntimeError("submission intent count exceeds the recovery limit")
            return sorted(records, key=lambda item: item["request_id"])

    def save(self, owner: str, record: dict[str, Any]) -> None:
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("principal owner is required")
        normalized = self._normalize(record)
        encoded = json.dumps(normalized, separators=(",", ":"), sort_keys=True)
        with self._lock:
            if self._closed:
                raise RuntimeError("submission intent store is closed")
            self._store.put_named(owner.strip(), self._secret_id(normalized["request_id"]), encoded)

    def remove(self, owner: str, request_id: str) -> None:
        if not isinstance(owner, str) or not owner.strip() or not isinstance(request_id, str) or not request_id.strip():
            raise ValueError("principal owner and request_id are required")
        with self._lock:
            if self._closed:
                raise RuntimeError("submission intent store is closed")
            self._store.revoke(owner.strip(), self._secret_id(request_id.strip()))

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._owns_store:
                self._store.close()


_RESULT_PREFIX = "axyron-core-completed-inference:"
_MAX_COMPLETED_RECORDS = 1000


class CompletedInferenceStore:
    """Encrypted persistence for confirmed inference outputs after terminal success.

    Retention is bounded to the newest confirmed outputs. Invalid legacy records
    are ignored during reads/pruning rather than being deleted or allowed to
    break recovery of otherwise valid records.
    """

    def __init__(self, store: EncryptedFileSecretStore | None = None) -> None:
        self._store = store or EncryptedFileSecretStore(
            default_secrets_db_path(), key_path=default_secret_key_path(),
        )
        self._owns_store = store is None
        self._lock = RLock()
        self._closed = False

    @staticmethod
    def _secret_id(task_id: str) -> str:
        return _RESULT_PREFIX + sha256(task_id.encode("utf-8")).hexdigest()

    @staticmethod
    def _normalize(record: dict[str, Any]) -> dict[str, str]:
        if not isinstance(record, dict):
            raise TypeError("completed inference record must be an object")
        required = ("task_id", "request_id", "conversation_id", "content")
        allowed = set(required) | {"job_id", "message_id", "saved_at"}
        if set(record) - allowed:
            raise ValueError("completed inference record contains unsupported fields")
        normalized: dict[str, str] = {}
        for key in required:
            value = record.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"completed inference {key} is invalid")
            if key == "content":
                if len(value) > 262144:
                    raise ValueError("completed inference output exceeds encrypted storage limit")
                normalized[key] = value
            else:
                if len(value) > 512:
                    raise ValueError(f"completed inference {key} is invalid")
                normalized[key] = value.strip()
        for key in ("job_id", "message_id", "saved_at"):
            value = record.get(key)
            if value is not None:
                if not isinstance(value, str) or not value.strip() or len(value) > 512:
                    raise ValueError(f"completed inference {key} is invalid")
                normalized[key] = value.strip()
        saved_at = normalized.get("saved_at")
        if saved_at is not None:
            if not saved_at.isdecimal():
                raise ValueError("completed inference saved_at is invalid")
            timestamp = int(saved_at)
            if timestamp < 0 or timestamp > 253402300799:
                raise ValueError("completed inference saved_at is out of range")
        return normalized

    @classmethod
    def _parse_valid_row(
        cls, secret_id: str, raw: str,
    ) -> dict[str, str] | None:
        try:
            record = cls._normalize(json.loads(raw))
            if cls._secret_id(record["task_id"]) != secret_id:
                return None
            return record
        except (TypeError, ValueError, json.JSONDecodeError):
            return None

    def save(self, owner: str, record: dict[str, Any]) -> None:
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("principal owner is required")
        normalized = self._normalize({**record, "saved_at": str(int(time.time()))})
        encoded = json.dumps(normalized, separators=(",", ":"), sort_keys=True)
        owner = owner.strip()
        with self._lock:
            if self._closed:
                raise RuntimeError("completed inference store is closed")
            secret_id = self._secret_id(normalized["task_id"])
            existing_raw = self._store.get(owner, secret_id)
            if existing_raw is not None:
                try:
                    existing = self._normalize(json.loads(existing_raw))
                except (TypeError, ValueError, json.JSONDecodeError) as exc:
                    raise RuntimeError("completed inference record is corrupt; refusing replacement") from exc
                immutable_fields = ("request_id", "conversation_id", "job_id", "message_id", "content")
                for field in immutable_fields:
                    if existing.get(field) != normalized.get(field):
                        raise RuntimeError(f"completed inference task identity conflict in {field}")
            self._store.put_named(owner, secret_id, encoded)
            rows = self._store.list_named(owner, _RESULT_PREFIX)
            valid: list[tuple[str, dict[str, str]]] = []
            for secret_id, raw in rows:
                parsed = self._parse_valid_row(secret_id, raw)
                if parsed is not None:
                    valid.append((secret_id, parsed))
            if len(valid) <= _MAX_COMPLETED_RECORDS:
                return
            valid.sort(key=lambda item: (int(item[1].get("saved_at", "0")), item[1]["task_id"]))
            for secret_id, _ in valid[:-_MAX_COMPLETED_RECORDS]:
                self._store.revoke(owner, secret_id)

    def list(self, owner: str) -> list[dict[str, str]]:
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("principal owner is required")
        owner = owner.strip()
        with self._lock:
            if self._closed:
                raise RuntimeError("completed inference store is closed")
            rows = self._store.list_named(owner, _RESULT_PREFIX)
            records: list[dict[str, str]] = []
            for secret_id, raw in rows:
                record = self._parse_valid_row(secret_id, raw)
                if record is not None:
                    records.append(record)
            records.sort(key=lambda item: (int(item.get("saved_at", "0")), item["task_id"]))
            return records

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._owns_store:
                self._store.close()
