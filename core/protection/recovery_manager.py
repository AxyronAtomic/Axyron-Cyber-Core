"""Fail-closed authorization gate for ARPS recovery.

This component authenticates administrative authority and binds it to the
persisted RECOVERY_PENDING state. It does not execute cleanup, restore files,
restart services, or mark recovery complete.
"""
from __future__ import annotations

from datetime import datetime
import re

from core.protection.recovery_authority import (
    RecoveryAuthorizationVerifier,
    VerifiedRecoveryAuthorization,
)
from core.protection.recovery_keyring import RecoveryKeyringVersionStore
from core.protection.recovery_store import RecoveryChallengeStore
from core.protection.sqlite_store import ARPSStateStore
from core.protection.state_machine import ARPSState


class RecoveryManagerError(RuntimeError):
    """Raised when the persisted ARPS state cannot authorize recovery."""


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class RecoveryManager:
    """Verify signed recovery authority against current durable ARPS state."""

    def __init__(
        self,
        *,
        state_store: ARPSStateStore,
        challenge_store: RecoveryChallengeStore,
        keyring_version_store: RecoveryKeyringVersionStore,
        authorization_verifier: RecoveryAuthorizationVerifier | None = None,
    ) -> None:
        if not isinstance(state_store, ARPSStateStore):
            raise TypeError("state_store must be an ARPSStateStore")
        if not isinstance(challenge_store, RecoveryChallengeStore):
            raise TypeError("challenge_store must be a RecoveryChallengeStore")
        if not isinstance(keyring_version_store, RecoveryKeyringVersionStore):
            raise TypeError("keyring_version_store must be a RecoveryKeyringVersionStore")
        selected = authorization_verifier or RecoveryAuthorizationVerifier()
        if not isinstance(selected, RecoveryAuthorizationVerifier):
            raise TypeError("authorization_verifier must be a RecoveryAuthorizationVerifier")
        self._state_store = state_store
        self._challenge_store = challenge_store
        self._keyring_version_store = keyring_version_store
        self._authorization_verifier = selected

    def authorize(
        self,
        authorization_document: str | bytes,
        *,
        keyring_document: str | bytes,
        root_public_key: bytes | str,
        expected_plan_digest: str,
        now: datetime | None = None,
    ) -> VerifiedRecoveryAuthorization:
        """Consume one signed challenge only while the same ARPS state snapshot remains pending.

        The authorization's recovery_sequence and target_plan_digest must
        equal the durable ARPS event sequence and supplied plan digest. A state
        change during verification consumes the nonce
        but fails closed, requiring a fresh challenge after state reconciliation.
        """
        if not isinstance(expected_plan_digest, str) or not _SHA256_RE.fullmatch(expected_plan_digest):
            raise RecoveryManagerError("expected_plan_digest must be a lowercase SHA-256 digest")
        try:
            before = self._state_store.snapshot()
        except Exception:
            raise RecoveryManagerError("persisted ARPS state could not be verified") from None
        state, sequence, digest = before
        if state is not ARPSState.RECOVERY_PENDING:
            raise RecoveryManagerError("ARPS is not in RECOVERY_PENDING")
        try:
            authorization = self._challenge_store.consume_with_keyring(
                authorization_document,
                verifier=self._authorization_verifier,
                keyring_document=keyring_document,
                root_public_key=root_public_key,
                version_store=self._keyring_version_store,
                now=now,
            )
        except Exception:
            raise RecoveryManagerError("signed recovery authorization was rejected") from None
        if authorization.recovery_sequence != sequence:
            raise RecoveryManagerError("authorization is not bound to the current ARPS sequence")
        if authorization.target_plan_digest != expected_plan_digest:
            raise RecoveryManagerError("authorization is not bound to the exact recovery plan")
        try:
            after = self._state_store.snapshot()
        except Exception:
            raise RecoveryManagerError("ARPS state became unverifiable during authorization") from None
        if after != before:
            raise RecoveryManagerError("ARPS state changed during recovery authorization")
        return authorization
