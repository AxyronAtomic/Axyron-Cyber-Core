"""Durable, atomic one-time recovery challenges and replay prevention.

SQLite provides transactional single-use semantics across processes on one
installation. The database is local integrity state, not a hardware trust anchor.
"""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock

from core.protection.recovery_authority import RecoveryAuthorizationVerifier


_MAX_CHALLENGE_TTL_SECONDS = 300


class RecoveryChallengeError(RuntimeError):
    """Raised when a recovery challenge is invalid, expired, or already consumed."""


@dataclass(frozen=True, slots=True)
class RecoveryChallenge:
    nonce: str
    device_id: str
    installation_id: str
    incident_id: str
    recovery_sequence: int
    issued_at: datetime
    expires_at: datetime


class RecoveryChallengeStore:
    """Persist recovery challenges and consume each exactly once transactionally."""

    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ValueError("recovery database path must not be a symbolic link")
        if self.path.exists() and not stat.S_ISREG(self.path.lstat().st_mode):
            raise ValueError("recovery database path must be a regular file")
        self._lock = RLock()
        self._closed = False
        self._connection = sqlite3.connect(
            self.path, timeout=float(timeout_seconds), isolation_level=None,
            check_same_thread=False,
        )
        try:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.execute("PRAGMA busy_timeout=5000")
            self._initialize()
            if os.name == "posix":
                for protected_path in (self.path, Path(str(self.path) + "-wal"), Path(str(self.path) + "-shm")):
                    if protected_path.exists() and not protected_path.is_symlink():
                        protected_path.chmod(0o600)
        except Exception:
            self._connection.close()
            self._closed = True
            raise

    def _initialize(self) -> None:
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            self._connection.execute("""
                CREATE TABLE IF NOT EXISTS recovery_challenges (
                    nonce TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    recovery_sequence INTEGER NOT NULL CHECK(recovery_sequence > 0),
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    consumed_at TEXT,
                    authorization_digest TEXT UNIQUE
                )
            """)
            self._connection.execute("COMMIT")
        except Exception:
            self._connection.execute("ROLLBACK")
            raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("recovery challenge store is closed")

    @staticmethod
    def _utc_now(now: datetime | None) -> datetime:
        value = now or datetime.now(timezone.utc)
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        return value.astimezone(timezone.utc)

    def issue(
        self,
        *,
        device_id: str,
        installation_id: str,
        incident_id: str,
        recovery_sequence: int,
        ttl_seconds: int = _MAX_CHALLENGE_TTL_SECONDS,
        now: datetime | None = None,
    ) -> RecoveryChallenge:
        for name, value in (
            ("device_id", device_id),
            ("installation_id", installation_id),
            ("incident_id", incident_id),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ValueError(f"{name} must be a non-empty string up to 256 characters")
        if type(recovery_sequence) is not int or recovery_sequence < 1:
            raise ValueError("recovery_sequence must be a positive integer")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= _MAX_CHALLENGE_TTL_SECONDS:
            raise ValueError("ttl_seconds must be between 1 and 300")
        issued_at = self._utc_now(now)
        expires_at = issued_at + timedelta(seconds=ttl_seconds)
        nonce = secrets.token_urlsafe(32)
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.execute("""
                    INSERT INTO recovery_challenges(
                        nonce,device_id,installation_id,incident_id,
                        recovery_sequence,issued_at,expires_at
                    ) VALUES(?,?,?,?,?,?,?)
                """, (
                    nonce, device_id, installation_id, incident_id,
                    recovery_sequence, issued_at.isoformat(), expires_at.isoformat(),
                ))
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
        return RecoveryChallenge(
            nonce=nonce,
            device_id=device_id,
            installation_id=installation_id,
            incident_id=incident_id,
            recovery_sequence=recovery_sequence,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def consume(
        self,
        document: str | bytes,
        *,
        verifier: RecoveryAuthorizationVerifier,
        trusted_keyring,
        now: datetime | None = None,
    ):
        """Verify and consume a signed document in one atomic transaction.

        Claims are loaded from the persisted challenge, never trusted from a
        caller-constructed VerifiedRecoveryAuthorization instance.
        """
        if not isinstance(document, (str, bytes)):
            raise TypeError("document must be UTF-8 JSON text or bytes")
        raw_bytes = document.encode("utf-8") if isinstance(document, str) else document
        if not raw_bytes or len(raw_bytes) > 16 * 1024:
            raise RecoveryChallengeError("authorization document is empty or exceeds size limit")
        try:
            untrusted = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RecoveryChallengeError("authorization document is not valid JSON") from None
        if not isinstance(untrusted, dict) or not isinstance(untrusted.get("nonce"), str):
            raise RecoveryChallengeError("authorization document has no valid challenge nonce")
        nonce = untrusted["nonce"]
        current = self._utc_now(now)
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute("""
                    SELECT device_id,installation_id,incident_id,recovery_sequence,
                           issued_at,expires_at,consumed_at,authorization_digest
                    FROM recovery_challenges WHERE nonce=?
                """, (nonce,)).fetchone()
                if row is None:
                    raise RecoveryChallengeError("recovery challenge does not exist")
                device_id, installation_id, incident_id, sequence, issued, expires, consumed, digest = row
                if consumed is not None or digest is not None:
                    raise RecoveryChallengeError("recovery challenge has already been consumed")
                issued_at = datetime.fromisoformat(issued)
                expires_at = datetime.fromisoformat(expires)
                if current < issued_at or current >= expires_at:
                    raise RecoveryChallengeError("recovery challenge is not currently valid")

                try:
                    authorization = verifier.verify(
                        raw_bytes,
                        trusted_keyring=trusted_keyring,
                        expected_device_id=device_id,
                        expected_installation_id=installation_id,
                        expected_incident_id=incident_id,
                        expected_nonce=nonce,
                        minimum_recovery_sequence=sequence,
                        now=current,
                    )
                except (ValueError, TypeError):
                    raise RecoveryChallengeError("recovery authorization failed verification") from None

                if authorization.recovery_sequence != sequence:
                    raise RecoveryChallengeError("authorization recovery sequence does not match challenge")
                if authorization.issued_at < issued_at or authorization.expires_at > expires_at:
                    raise RecoveryChallengeError("authorization validity exceeds the recovery challenge")
                updated = self._connection.execute("""
                    UPDATE recovery_challenges
                    SET consumed_at=?, authorization_digest=?
                    WHERE nonce=? AND consumed_at IS NULL AND authorization_digest IS NULL
                """, (current.isoformat(), authorization.payload_sha256, nonce))
                if updated.rowcount != 1:
                    raise RecoveryChallengeError("recovery challenge was concurrently consumed")
                self._connection.execute("COMMIT")
                return authorization
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def verify_pending_with_keyring(
        self, document: str | bytes, *, verifier: RecoveryAuthorizationVerifier,
        keyring_document: str | bytes, root_public_key: bytes | str,
        version_store, keyring_verifier=None, now: datetime | None = None,
    ):
        """Verify an unconsumed challenge without changing its replay state.

        The subsequent consume call repeats cryptographic validation atomically.
        """
        from core.protection.recovery_keyring import RecoveryKeyringVerifier, RecoveryKeyringVersionStore
        if not isinstance(version_store, RecoveryKeyringVersionStore):
            raise TypeError("version_store must be a RecoveryKeyringVersionStore")
        selected = keyring_verifier or RecoveryKeyringVerifier()
        if not isinstance(selected, RecoveryKeyringVerifier):
            raise TypeError("keyring_verifier must be a RecoveryKeyringVerifier")
        # Preflight must not mutate the anti-rollback cache: malformed or
        # out-of-scope authorization documents must leave both the challenge
        # and trusted-keyring version untouched. The consume path repeats
        # verification and accepts the version only when the nonce is used.
        _, _, trusted = selected.verify(
            keyring_document, root_public_key=root_public_key, now=now,
        )
        if not isinstance(document, (str, bytes)):
            raise TypeError("document must be UTF-8 JSON text or bytes")
        raw_bytes = document.encode("utf-8") if isinstance(document, str) else document
        if not raw_bytes or len(raw_bytes) > 16 * 1024:
            raise RecoveryChallengeError("authorization document is empty or exceeds size limit")
        try:
            untrusted = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RecoveryChallengeError("authorization document is not valid JSON") from None
        if not isinstance(untrusted, dict) or not isinstance(untrusted.get("nonce"), str):
            raise RecoveryChallengeError("authorization document has no valid challenge nonce")
        nonce = untrusted["nonce"]
        current = self._utc_now(now)
        with self._lock:
            self._ensure_open()
            row = self._connection.execute("""
                SELECT device_id,installation_id,incident_id,recovery_sequence,
                       issued_at,expires_at,consumed_at,authorization_digest
                FROM recovery_challenges WHERE nonce=?
            """, (nonce,)).fetchone()
            if row is None:
                raise RecoveryChallengeError("recovery challenge does not exist")
            device_id, installation_id, incident_id, sequence, issued, expires, consumed, digest = row
            if consumed is not None or digest is not None:
                raise RecoveryChallengeError("recovery challenge has already been consumed")
            issued_at, expires_at = datetime.fromisoformat(issued), datetime.fromisoformat(expires)
            if current < issued_at or current >= expires_at:
                raise RecoveryChallengeError("recovery challenge is not currently valid")
            try:
                authorization = verifier.verify(
                    raw_bytes, trusted_keyring=trusted,
                    expected_device_id=device_id, expected_installation_id=installation_id,
                    expected_incident_id=incident_id, expected_nonce=nonce,
                    minimum_recovery_sequence=sequence, now=current,
                )
            except (ValueError, TypeError):
                raise RecoveryChallengeError("recovery authorization failed verification") from None
            if (
                authorization.recovery_sequence != sequence
                or authorization.issued_at < issued_at
                or authorization.expires_at > expires_at
            ):
                raise RecoveryChallengeError("authorization validity or sequence differs from active challenge")
            return authorization

    def consume_with_keyring(
        self,
        document: str | bytes,
        *,
        verifier: RecoveryAuthorizationVerifier,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        version_store,
        keyring_verifier=None,
        now: datetime | None = None,
    ):
        """Consume authorization only after authenticating and anti-rollback-checking its keyring.

        This is the preferred path for production callers. The root public key
        must be provisioned independently of the local database and document.
        """
        from core.protection.recovery_keyring import (
            RecoveryKeyringVerifier,
            RecoveryKeyringVersionStore,
        )

        if not isinstance(version_store, RecoveryKeyringVersionStore):
            raise TypeError("version_store must be a RecoveryKeyringVersionStore")
        selected_verifier = keyring_verifier or RecoveryKeyringVerifier()
        if not isinstance(selected_verifier, RecoveryKeyringVerifier):
            raise TypeError("keyring_verifier must be a RecoveryKeyringVerifier")
        trusted_keys = selected_verifier.verify_and_accept(
            keyring_document,
            root_public_key=root_public_key,
            version_store=version_store,
            now=now,
        )
        return self.consume(
            document,
            verifier=verifier,
            trusted_keyring=trusted_keys,
            now=now,
        )

    def verify_consumed(
        self,
        document: str | bytes,
        *,
        verifier: RecoveryAuthorizationVerifier,
        trusted_keyring,
        now: datetime | None = None,
    ):
        """Re-verify a previously consumed signed authorization without replaying it.

        This is for crash recovery only: the persisted nonce must already be
        consumed and its stored payload digest must match the supplied document.
        """
        if not isinstance(document, (str, bytes)):
            raise TypeError("document must be UTF-8 JSON text or bytes")
        raw_bytes = document.encode("utf-8") if isinstance(document, str) else document
        if not raw_bytes or len(raw_bytes) > 16 * 1024:
            raise RecoveryChallengeError("authorization document is empty or exceeds size limit")
        try:
            untrusted = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RecoveryChallengeError("authorization document is not valid JSON") from None
        if not isinstance(untrusted, dict) or not isinstance(untrusted.get("nonce"), str):
            raise RecoveryChallengeError("authorization document has no valid challenge nonce")
        nonce = untrusted["nonce"]
        current = self._utc_now(now)
        with self._lock:
            self._ensure_open()
            row = self._connection.execute("""
                SELECT device_id,installation_id,incident_id,recovery_sequence,
                       issued_at,expires_at,consumed_at,authorization_digest
                FROM recovery_challenges WHERE nonce=?
            """, (nonce,)).fetchone()
            if row is None:
                raise RecoveryChallengeError("recovery challenge does not exist")
            device_id, installation_id, incident_id, sequence, issued, expires, consumed, digest = row
            if consumed is None or digest is None:
                raise RecoveryChallengeError("recovery challenge has not been consumed")
            issued_at = datetime.fromisoformat(issued)
            expires_at = datetime.fromisoformat(expires)
            if current < issued_at or current >= expires_at:
                raise RecoveryChallengeError("recovery challenge is no longer valid")
            try:
                authorization = verifier.verify(
                    raw_bytes,
                    trusted_keyring=trusted_keyring,
                    expected_device_id=device_id,
                    expected_installation_id=installation_id,
                    expected_incident_id=incident_id,
                    expected_nonce=nonce,
                    minimum_recovery_sequence=sequence,
                    now=current,
                )
            except (ValueError, TypeError):
                raise RecoveryChallengeError("consumed recovery authorization failed verification") from None
            if authorization.payload_sha256 != digest:
                raise RecoveryChallengeError("authorization document differs from the consumed challenge")
            if authorization.recovery_sequence != sequence:
                raise RecoveryChallengeError("authorization recovery sequence does not match challenge")
            if authorization.issued_at < issued_at or authorization.expires_at > expires_at:
                raise RecoveryChallengeError("authorization validity exceeds the recovery challenge")
            return authorization

    def verify_consumed_with_keyring(
        self,
        document: str | bytes,
        *,
        verifier: RecoveryAuthorizationVerifier,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        version_store,
        keyring_verifier=None,
        now: datetime | None = None,
    ):
        """Re-verify consumed authority against the independently rooted keyring."""
        from core.protection.recovery_keyring import (
            RecoveryKeyringVerifier,
            RecoveryKeyringVersionStore,
        )

        if not isinstance(version_store, RecoveryKeyringVersionStore):
            raise TypeError("version_store must be a RecoveryKeyringVersionStore")
        selected_verifier = keyring_verifier or RecoveryKeyringVerifier()
        if not isinstance(selected_verifier, RecoveryKeyringVerifier):
            raise TypeError("keyring_verifier must be a RecoveryKeyringVerifier")
        trusted_keys = selected_verifier.verify_and_accept(
            keyring_document,
            root_public_key=root_public_key,
            version_store=version_store,
            now=now,
        )
        return self.verify_consumed(
            document,
            verifier=verifier,
            trusted_keyring=trusted_keys,
            now=now,
        )

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._connection.close()
            self._closed = True

    def __enter__(self) -> "RecoveryChallengeStore":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
