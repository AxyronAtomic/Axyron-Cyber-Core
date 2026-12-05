""""Rotating Platform service credentials stored only in the OS credential vault."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from uuid import UUID, uuid4

from core.platform.client import PlatformAPIClient, PlatformAPIError
from core.service.credential_store import OSKeyringCredentialStore
from core.platform.refresh_lock import InstallationRefreshLock


class CoreServiceAuthError(RuntimeError):
    """Safe failure while acquiring or rotating daemon credentials."""

    def __init__(self, message: str, *, reauthentication_required: bool = False) -> None:
        super().__init__(message)
        self.reauthentication_required = reauthentication_required


@dataclass(frozen=True, slots=True)
class CoreServiceAccess:
    access_token: str = field(repr=False)
    expires_in: int


class CoreServiceAuth:
    """Own one installation-bound refresh-token family and rotate it serially."""

    _REF_PREFIX = "core-service-refresh:"
    _REQUEST_PREFIX = "core-service-refresh-request:"

    def __init__(self, api: PlatformAPIClient, *, credential_store=None) -> None:
        if not callable(getattr(api, "post_json_public", None)):
            raise TypeError("api must provide post_json_public")
        self._api = api
        self._store = credential_store if credential_store is not None else OSKeyringCredentialStore()
        if not all(callable(getattr(self._store, name, None)) for name in ("get", "put", "delete")):
            raise TypeError("credential_store must implement get, put and delete")
        self._lock = asyncio.Lock()

    @classmethod
    def _ref(cls, installation_id: str) -> str:
        try:
            parsed = UUID(installation_id)
        except (TypeError, ValueError, AttributeError):
            raise ValueError("installation_id must be a UUID") from None
        return cls._REF_PREFIX + str(parsed)

    @staticmethod
    def _validate_token(value: str, field: str) -> str:
        if (not isinstance(value, str) or not 32 <= len(value) <= 256
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in value)):
            raise ValueError(f"{field} must be a bounded printable token")
        return value

    async def bootstrap(self, *, refresh_token: str, installation_id: str) -> CoreServiceAccess:
        """Store the PKCE-issued refresh token, bind it to the registered installation, and rotate."""
        token = self._validate_token(refresh_token, "refresh_token")
        ref = self._ref(installation_id)
        async with self._lock:
            try:
                async with InstallationRefreshLock(installation_id):
                    self._store.put(ref, token)
                    return await self._rotate_locked(ref, installation_id)
            except CoreServiceAuthError:
                raise
            except Exception:
                raise CoreServiceAuthError("OS credential vault or installation refresh lock failed") from None

    async def refresh_access_token(self, *, installation_id: str) -> CoreServiceAccess:
        """Rotate the saved refresh token and return a short-lived access token."""
        ref = self._ref(installation_id)
        async with self._lock:
            try:
                async with InstallationRefreshLock(installation_id):
                    return await self._rotate_locked(ref, installation_id)
            except CoreServiceAuthError:
                raise
            except Exception:
                raise CoreServiceAuthError("installation refresh lock could not be acquired safely") from None

    async def _rotate_locked(self, ref: str, installation_id: str) -> CoreServiceAccess:
        try:
            current = self._store.get(ref)
        except Exception:
            raise CoreServiceAuthError("OS credential vault read failed") from None
        if current is None:
            raise CoreServiceAuthError("no saved Core service credential; browser sign-in is required", reauthentication_required=True)
        current = self._validate_token(current, "stored_refresh_token")
        request_ref = self._REQUEST_PREFIX + str(UUID(installation_id))
        try:
            request_id = self._store.get(request_ref)
            if request_id is None:
                request_id = str(uuid4())
                self._store.put(request_ref, request_id)
            request_id = str(UUID(request_id))
        except Exception:
            raise CoreServiceAuthError("refresh recovery request ID could not be persisted in the OS vault") from None
        try:
            response = await self._api.post_json_public(
                "api/core/oauth/refresh",
                {"refreshToken": current, "installationId": installation_id, "requestId": request_id},
            )
        except PlatformAPIError as exc:
            if exc.status_code in (401, 403):
                try:
                    self._store.delete(ref)
                    self._store.delete(request_ref)
                except Exception:
                    raise CoreServiceAuthError("rejected service credential could not be cleared from the OS vault") from None
                raise CoreServiceAuthError(
                    "service credential is expired, revoked, or its Core entitlement is inactive",
                    reauthentication_required=True,
                ) from None
            raise CoreServiceAuthError("Platform service credential refresh failed") from None
        if not isinstance(response, dict):
            raise CoreServiceAuthError("Platform returned an invalid service-token response; the same rotation request can be retried safely")
        access = response.get("token")
        refresh = response.get("refreshToken")
        expires = response.get("expiresIn")
        refresh_expires = response.get("refreshExpiresIn")
        if (response.get("ok") is not True or response.get("tokenType") != "Bearer"
                or response.get("tokenScope") != "core_service"
                or not isinstance(access, str) or not 32 <= len(access) <= 256
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in access)
                or not isinstance(expires, int) or isinstance(expires, bool)
                or not 1 <= expires <= 900
                or not isinstance(refresh_expires, int) or isinstance(refresh_expires, bool)
                or not 60 <= refresh_expires <= 2_592_000):
            raise CoreServiceAuthError("Platform returned invalid service token metadata; the same rotation request can be retried safely")
        try:
            refresh = self._validate_token(refresh, "refresh_token")
        except ValueError:
            raise CoreServiceAuthError("Platform returned an invalid refresh token; the same rotation request can be retried safely") from None
        try:
            self._store.put(ref, refresh)
            self._store.put(request_ref, str(uuid4()))
        except Exception:
            # Keep the previous request ID. If the server committed the rotation,
            # retrying the old token with that same ID recovers the encrypted response.
            raise CoreServiceAuthError("rotated credential could not be committed to the OS vault; retry the same rotation request") from None
        return CoreServiceAccess(access, expires)

    def clear(self, *, installation_id: str) -> None:
        ref = self._ref(installation_id)
        try:
            self._store.delete(ref)
            self._store.delete(self._REQUEST_PREFIX + str(UUID(installation_id)))
        except Exception:
            raise CoreServiceAuthError("service credential could not be cleared from the OS vault") from None
