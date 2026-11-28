"""Encrypted local persistence for CORE license identity and signed lease cache.

This is a persistence primitive only: callers must verify a lease before saving
it and must enforce its status before allowing the engine to start.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from uuid import uuid4

from core.secrets import EncryptedFileSecretStore
from core.state.paths import default_secret_key_path, default_secrets_db_path

_OWNER = "axyron-core:license-state:v1"
_SECRET_ID = "license-state-v1"


@dataclass(frozen=True, slots=True)
class LocalLicenseState:
    device_id: str
    installation_id: str | None
    lease_token: str | None
    last_seen_at: int


class LocalLicenseStateStore:
    """Persist one device identity and its lease using encrypted local secrets.

    The existing EncryptedFileSecretStore uses AES-256-GCM and a separate
    per-user key file with restrictive POSIX permissions. It is not a
    hardware-backed OS keychain; production packaging should migrate the
    master key to the native credential manager before claiming that guarantee.
    """

    def __init__(self, secret_store=None) -> None:
        self._store = secret_store or EncryptedFileSecretStore(
            default_secrets_db_path(), key_path=default_secret_key_path()
        )
        self._owns_store = secret_store is None
        self._lock = threading.RLock()
        self._state = self._read()

    def _read(self) -> LocalLicenseState:
        raw = self._store.get(_OWNER, _SECRET_ID)
        if raw is None:
            return LocalLicenseState(str(uuid4()), None, None, 0)
        try:
            data = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            raise RuntimeError("local license state is corrupt") from None
        if not isinstance(data, dict) or set(data) != {
            "device_id", "installation_id", "lease_token", "last_seen_at"
        }:
            raise RuntimeError("local license state has an unsupported schema")
        device_id = data["device_id"]
        installation_id = data["installation_id"]
        lease_token = data["lease_token"]
        last_seen_at = data["last_seen_at"]
        if (not isinstance(device_id, str) or not device_id
                or (installation_id is not None and (not isinstance(installation_id, str) or not installation_id))
                or (lease_token is not None and (not isinstance(lease_token, str) or not lease_token))
                or isinstance(last_seen_at, bool) or not isinstance(last_seen_at, int)
                or last_seen_at < 0
                or ((installation_id is None) != (lease_token is None))):
            raise RuntimeError("local license state failed validation")
        return LocalLicenseState(device_id, installation_id, lease_token, last_seen_at)

    def _write(self, state: LocalLicenseState) -> None:
        payload = json.dumps({
            "device_id": state.device_id,
            "installation_id": state.installation_id,
            "lease_token": state.lease_token,
            "last_seen_at": state.last_seen_at,
        }, sort_keys=True, separators=(",", ":"))
        # Store implementations issue new IDs; revoke the previous record only
        # after the replacement is durably written.
        new_id = self._store.put(_OWNER, payload)
        if new_id != _SECRET_ID:
            previous = getattr(self, "_secret_id", None)
            self._secret_id = new_id
            if previous is not None:
                self._store.revoke(_OWNER, previous)
        self._state = state

    def _load_persisted(self) -> LocalLicenseState:
        secret_id = getattr(self, "_secret_id", None)
        if secret_id is None:
            # First load has no record; subsequent loads use the generated ID.
            return self._state
        raw = self._store.get(_OWNER, secret_id)
        if raw is None:
            raise RuntimeError("local license state is unavailable")
        data = json.loads(raw)
        return LocalLicenseState(
            data["device_id"], data["installation_id"], data["lease_token"],
            data["last_seen_at"],
        )

    def snapshot(self) -> LocalLicenseState:
        with self._lock:
            return self._state

    def ensure_device_id(self) -> str:
        with self._lock:
            if getattr(self, "_secret_id", None) is None:
                self._write(self._state)
            return self._state.device_id

    def save_lease(self, *, installation_id: str, token: str) -> None:
        if not isinstance(installation_id, str) or not installation_id.strip():
            raise ValueError("installation_id must be a non-empty string")
        if not isinstance(token, str) or not token.strip():
            raise ValueError("lease token must be a non-empty string")
        with self._lock:
            current = self._load_persisted()
            self._write(LocalLicenseState(
                current.device_id, installation_id, token, current.last_seen_at
            ))

    def record_verified_time(self, timestamp: int) -> None:
        if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
            raise ValueError("timestamp must be a non-negative Unix timestamp")
        with self._lock:
            current = self._load_persisted()
            if timestamp < current.last_seen_at:
                raise ValueError("last_seen_at cannot move backwards")
            self._write(LocalLicenseState(
                current.device_id, current.installation_id,
                current.lease_token, timestamp
            ))

    def clear_lease(self) -> None:
        with self._lock:
            current = self._load_persisted()
            self._write(LocalLicenseState(current.device_id, None, None, current.last_seen_at))

    def close(self) -> None:
        if self._owns_store:
            self._store.close()
