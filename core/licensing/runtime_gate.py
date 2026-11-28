"""Fail-closed local runtime gate for cached signed CORE license leases."""
from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Callable

from core.licensing.lease import LicenseLeaseError, VerifiedLicenseLease
from core.licensing.state import LocalLicenseStateStore


class LocalLicenseRuntimeGate:
    """Verify a cached lease at service startup and before each protected action.

    This gate deliberately treats Platform reachability as false unless a future,
    authenticated health probe can positively classify an outage. Therefore an
    expired lease never receives offline grace merely because a request failed.
    """

    def __init__(
        self,
        state: LocalLicenseStateStore,
        *,
        trusted_public_keys: Mapping[str, bytes],
        clock: Callable[[], int] | None = None,
    ) -> None:
        if not isinstance(state, LocalLicenseStateStore):
            raise TypeError("state must be a LocalLicenseStateStore")
        if not isinstance(trusted_public_keys, Mapping) or not trusted_public_keys:
            raise ValueError("trusted public keys are required")
        for key_id, public_key in trusted_public_keys.items():
            if (not isinstance(key_id, str) or not key_id
                    or not isinstance(public_key, bytes) or len(public_key) != 32):
                raise ValueError("trusted public keys must map key IDs to raw 32-byte Ed25519 keys")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable")
        self._state = state
        self._keys = dict(trusted_public_keys)
        self._clock = clock or (lambda: int(time.time()))

    def verify(self) -> VerifiedLicenseLease:
        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, int) or now < 0:
            raise LicenseLeaseError("local clock is invalid")
        # Do not enable offline grace without a positively authenticated outage signal.
        return self._state.verify_cached_lease(
            trusted_public_keys=self._keys,
            now=now,
            platform_unreachable=False,
        )

    def verify_startup(self) -> VerifiedLicenseLease:
        """Raise before the local HTTP service starts if no valid lease is cached."""
        return self.verify()
