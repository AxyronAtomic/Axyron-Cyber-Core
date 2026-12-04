"""Encrypted local persistence for CORE license identity and signed lease cache.

This is a persistence primitive only: callers must verify a lease before saving
it and must enforce its status before allowing the engine to start.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from uuid import uuid4
from typing import Mapping

from core.licensing.lease import VerifiedLicenseLease, verify_signed_lease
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
        self._store.put_named(_OWNER, _SECRET_ID, payload)
        self._state = state

    def _load_persisted(self) -> LocalLicenseState:
        return self._read()

    def snapshot(self) -> LocalLicenseState:
        with self._lock:
            self._state = self._load_persisted()
            return self._state

    def ensure_device_id(self) -> str:
        with self._lock:
            if self._store.get(_OWNER, _SECRET_ID) is None:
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

    def verify_and_store_lease(
        self, *, installation_id: str, token: str,
        trusted_public_keys: Mapping[str, bytes], now: int,
        platform_unreachable: bool = False,
    ) -> VerifiedLicenseLease:
        """Verify a newly received lease before persisting any token material."""
        with self._lock:
            current = self._load_persisted()
            verified = verify_signed_lease(
                token, trusted_public_keys,
                expected_device_id=current.device_id,
                expected_installation_id=installation_id,
                now=now, platform_unreachable=platform_unreachable,
                last_seen_at=current.last_seen_at, allow_expired=allow_expired,
            )
            self._write(LocalLicenseState(
                current.device_id, installation_id, token,
                max(current.last_seen_at, now),
            ))
            return verified

    def verify_cached_lease(
        self, *, trusted_public_keys: Mapping[str, bytes], now: int,
        platform_unreachable: bool = False, allow_expired: bool = False,
    ) -> VerifiedLicenseLease:
        """Re-verify the cached token on each caller-controlled startup/check."""
        with self._lock:
            current = self._load_persisted()
            if current.installation_id is None or current.lease_token is None:
                from core.licensing.lease import LicenseLeaseError
                raise LicenseLeaseError("no activated license lease is stored")
            verified = verify_signed_lease(
                current.lease_token, trusted_public_keys,
                expected_device_id=current.device_id,
                expected_installation_id=current.installation_id,
                now=now, platform_unreachable=platform_unreachable,
                last_seen_at=current.last_seen_at,
            )
            self._write(LocalLicenseState(
                current.device_id, current.installation_id,
                current.lease_token, max(current.last_seen_at, now),
            ))
            return verified

    def clear_lease(self) -> None:
        with self._lock:
            current = self._load_persisted()
            self._write(LocalLicenseState(current.device_id, None, None, current.last_seen_at))

    def close(self) -> None:
        if self._owns_store:
            self._store.close()
