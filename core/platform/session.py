"""Short-lived, process-memory Platform session credentials for local Core.

The desktop application supplies an access token after an explicit user sign-in.
Tokens are never written to disk, logged, returned by this module, or included in
repr output. The application must clear the session on logout/account switch.
"""
from __future__ import annotations

import threading
import time

from core.platform.client import PlatformAPIError


class EphemeralPlatformSession:
    """Thread-safe bearer-token callback with an explicit expiration timestamp."""

    __slots__ = ("__token", "__expires_at", "__lock")

    def __init__(self) -> None:
        self.__token: str | None = None
        self.__expires_at: float = 0.0
        self.__lock = threading.RLock()

    def activate(self, access_token: str, *, expires_at: float) -> None:
        """Install a bearer token in memory after the user has authenticated."""
        if (not isinstance(access_token, str) or not access_token
                or len(access_token) > 16_384
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in access_token)):
            raise ValueError("access_token must be a bounded printable token")
        if (isinstance(expires_at, bool) or not isinstance(expires_at, (int, float))
                or expires_at <= time.time()):
            raise ValueError("expires_at must be a future Unix timestamp")
        with self.__lock:
            self.__token = access_token
            self.__expires_at = float(expires_at)

    def clear(self) -> None:
        """Immediately invalidate the in-memory session (logout/account switch)."""
        with self.__lock:
            self.__token = None
            self.__expires_at = 0.0

    def __call__(self) -> str:
        """Return the current bearer token or fail closed when absent/expired."""
        with self.__lock:
            if self.__token is None or time.time() >= self.__expires_at:
                self.__token = None
                self.__expires_at = 0.0
                raise PlatformAPIError("Axyron Platform session is not active")
            return self.__token

    @property
    def seconds_remaining(self) -> int:
        """Return remaining session lifetime without exposing the bearer token."""
        with self.__lock:
            if self.__token is None:
                return 0
            remaining = self.__expires_at - time.time()
            if remaining <= 0:
                self.__token = None
                self.__expires_at = 0.0
                return 0
            return max(0, int(remaining))

    @property
    def active(self) -> bool:
        return self.seconds_remaining > 0
