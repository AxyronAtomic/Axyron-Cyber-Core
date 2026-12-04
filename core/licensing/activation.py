"""Authenticated activation and renewal against the Axyron Platform API.

The caller supplies a short-lived Platform bearer token and a pinned key set.
Bearer credentials are used only for the request and are never persisted here.
"""
from __future__ import annotations

import re
import sys
import time
from dataclasses import dataclass
from typing import Mapping
from uuid import UUID

from core.licensing.lease import VerifiedLicenseLease, LicenseLeaseError, verify_signed_lease
from core.licensing.state import LocalLicenseStateStore
# Import the platform client module directly instead of through the
# core.platform package __init__: that __init__ re-exports connection, which
# imports this module, creating a circular import when licensing is loaded
# first. The submodule import keeps the dependency one-directional.
from core.platform.client import PlatformAPIClient, PlatformAPIError

_CORE_VERSION = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:[-+][0-9A-Za-z.-]+)?$"
)


class CoreLicenseActivationError(RuntimeError):
    """Safe activation failure without credentials or response-body leakage."""


@dataclass(frozen=True, slots=True)
class LicenseActivationResult:
    installation_id: str
    device_id: str
    lease: VerifiedLicenseLease


def current_platform_name() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    raise CoreLicenseActivationError("unsupported operating system")


class CoreLicenseActivationClient:
    """Register this device and obtain a signed, locally verified license lease."""

    def __init__(
        self,
        api: PlatformAPIClient,
        state: LocalLicenseStateStore,
        *,
        trusted_public_keys: Mapping[str, bytes],
    ) -> None:
        if not callable(getattr(api, "post_json", None)):
            raise TypeError("api must provide an async post_json method")
        if not isinstance(state, LocalLicenseStateStore):
            raise TypeError("state must be a LocalLicenseStateStore")
        if not isinstance(trusted_public_keys, Mapping) or not trusted_public_keys:
            raise ValueError("a non-empty pinned trusted public-key mapping is required")
        self._api = api
        self._state = state
        self._keys = dict(trusted_public_keys)

    @staticmethod
    def _validate_inputs(
        bearer_token: str, device_name: str, platform: str, core_version: str
    ) -> None:
        if (not isinstance(bearer_token, str) or not bearer_token.strip()
                or any(ch in bearer_token for ch in "\r\n")):
            raise ValueError("a valid Platform bearer token is required")
        if (not isinstance(device_name, str) or not device_name.strip()
                or len(device_name.strip()) > 120
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in device_name)):
            raise ValueError("device_name must be 1-120 printable characters")
        if not isinstance(platform, str) or platform not in {"windows", "linux", "macos"}:
            raise ValueError("platform must be windows, linux, or macos")
        if not isinstance(core_version, str) or not _CORE_VERSION.fullmatch(core_version):
            raise ValueError("core_version must be a valid semantic version")

    async def session_info(self, *, bearer_token: str) -> dict:
        """Validate the caller's Platform session without persisting the bearer token."""
        if (not isinstance(bearer_token, str) or not bearer_token.strip()
                or any(ch in bearer_token for ch in "\r\n")):
            raise ValueError("a valid Platform bearer token is required")
        try:
            response = await self._api.get_json(
                "api/core/session", bearer_token=bearer_token,
            )
        except PlatformAPIError:
            raise CoreLicenseActivationError("Platform session validation failed") from None
        if response.get("ok") is not True or not isinstance(response.get("user"), dict):
            raise CoreLicenseActivationError("Platform session is not authenticated")
        return response

    async def activate_via_browser(
        self, *, device_name: str, platform: str, core_version: str,
        web_base_url: str = "https://axyronatomic.com", now: int | None = None,
    ) -> LicenseActivationResult:
        """Authenticate in the system browser, then activate this device."""
        from core.licensing.oauth import CoreOAuthError, authorize_in_browser
        try:
            oauth = await authorize_in_browser(self._api, web_base_url=web_base_url)
            return await self.activate(
                bearer_token=oauth.access_token,
                device_name=device_name,
                platform=platform,
                core_version=core_version,
                now=now,
            )
        except CoreOAuthError:
            raise CoreLicenseActivationError(
                "CORE browser authentication failed"
            ) from None

    async def activate(
        self, *, bearer_token: str, device_name: str, platform: str,
        core_version: str, now: int | None = None,
    ) -> LicenseActivationResult:
        """Register or refresh this device, fetch a lease, verify it, then cache it."""
        self._validate_inputs(bearer_token, device_name, platform, core_version)
        device_id = self._state.ensure_device_id()
        try:
            response = await self._api.post_json(
                "api/core/installations",
                {
                    "deviceId": device_id,
                    "deviceName": device_name.strip(),
                    "platform": platform,
                    "coreVersion": core_version,
                },
                bearer_token=bearer_token,
            )
            installation = response.get("installation")
            if response.get("ok") is not True or not isinstance(installation, dict):
                raise CoreLicenseActivationError("Platform did not register this device")
            installation_id = installation.get("id")
            if not isinstance(installation_id, str):
                raise CoreLicenseActivationError("Platform returned an invalid installation")
            UUID(installation_id)
            return await self._obtain_lease(
                bearer_token=bearer_token, device_id=device_id,
                installation_id=installation_id, now=now,
            )
        except (PlatformAPIError, LicenseLeaseError, ValueError, TypeError):
            raise CoreLicenseActivationError(
                "CORE activation failed; no unverified license was stored"
            ) from None

    async def check_remote_status(self, *, bearer_token: str) -> dict:
        """Check the exact cached lease against the Platform registry.

        A confirmed revocation/inactive entitlement clears local authority.
        Transport failures do not erase a still-unexpired cached token, but
        callers must not interpret a transport failure as a positive status.
        """
        if (not isinstance(bearer_token, str) or not bearer_token.strip()
                or any(ch in bearer_token for ch in "\\r\\n")):
            raise ValueError("a valid Platform bearer token is required")
        snapshot = self._state.snapshot()
        if not snapshot.installation_id or not snapshot.lease_token:
            raise CoreLicenseActivationError("this device has no cached license lease")
        try:
            verified = self._state.verify_cached_lease(
                trusted_public_keys=self._keys, now=int(time.time()),
                platform_unreachable=False, allow_expired=True,
            )
            lease_id = verified.jti
            response = await self._api.get_json(
                f"api/core/installations/{snapshot.installation_id}/lease/status",
                bearer_token=bearer_token,
            )
        except PlatformAPIError as exc:
            if exc.status_code in (401, 403, 404):
                self._state.clear_lease()
            raise CoreLicenseActivationError("Platform could not confirm the current license status") from None
        except (ValueError, TypeError, KeyError):
            self._state.clear_lease()
            raise CoreLicenseActivationError("cached license lease failed local validation") from None
        leases = response.get("leases")
        match = next((item for item in leases if isinstance(item, dict) and item.get("id") == lease_id), None) if isinstance(leases, list) else None
        if (response.get("ok") is not True or response.get("installationStatus") != "active"
                or response.get("entitlementActive") is not True
                or not isinstance(match, dict) or match.get("status") not in ("active", "expired")):
            self._state.clear_lease()
            raise CoreLicenseActivationError("Platform reports this license lease is revoked or its entitlement is inactive")
        return {"ok": True, "installationId": snapshot.installation_id, "leaseId": lease_id, "status": match["status"]}

    async def renew(
        self, *, bearer_token: str, now: int | None = None,
    ) -> LicenseActivationResult:
        """Renew the current installation lease without creating another device."""
        if (not isinstance(bearer_token, str) or not bearer_token.strip()
                or any(ch in bearer_token for ch in "\r\n")):
            raise ValueError("a valid Platform bearer token is required")
        snapshot = self._state.snapshot()
        if not snapshot.installation_id:
            raise CoreLicenseActivationError("this device has not been activated")
        try:
            await self.check_remote_status(bearer_token=bearer_token)
            return await self._obtain_lease(
                bearer_token=bearer_token, device_id=snapshot.device_id,
                installation_id=snapshot.installation_id, now=now,
            )
        except (PlatformAPIError, LicenseLeaseError, ValueError, TypeError):
            raise CoreLicenseActivationError(
                "CORE license renewal failed; the previous cached lease was preserved"
            ) from None

    async def _obtain_lease(
        self, *, bearer_token: str, device_id: str,
        installation_id: str, now: int | None,
    ) -> LicenseActivationResult:
        response = await self._api.post_json(
            f"api/core/installations/{installation_id}/lease",
            {},
            bearer_token=bearer_token,
        )
        token = response.get("token")
        key_id = response.get("keyId")
        lease_id = response.get("leaseId")
        if (response.get("ok") is not True or response.get("product") != "axyron-core"
                or not isinstance(token, str) or not isinstance(key_id, str)
                or not isinstance(lease_id, str) or key_id not in self._keys):
            raise CoreLicenseActivationError("Platform returned an untrusted or invalid license lease")
        verified_at = int(time.time()) if now is None else now
        try:
            UUID(lease_id)
            verified = verify_signed_lease(
                token, self._keys, expected_device_id=device_id,
                expected_installation_id=installation_id, now=verified_at,
                platform_unreachable=False,
            )
            if verified.jti != lease_id:
                raise CoreLicenseActivationError("signed lease ID does not match Platform registry")
            status = await self._api.get_json(
                f"api/core/installations/{installation_id}/lease/status",
                bearer_token=bearer_token,
            )
        except (ValueError, PlatformAPIError):
            raise CoreLicenseActivationError("Platform could not confirm the issued lease") from None
        registered = next((item for item in status.get("leases", [])
                           if isinstance(item, dict) and item.get("id") == lease_id), None)
        if (status.get("ok") is not True or status.get("installationStatus") != "active"
                or status.get("entitlementActive") is not True
                or not isinstance(registered, dict) or registered.get("status") != "active"):
            raise CoreLicenseActivationError("Platform did not confirm the issued lease as active")
        lease = self._state.verify_and_store_lease(
            installation_id=installation_id,
            token=token,
            trusted_public_keys=self._keys,
            now=verified_at,
            platform_unreachable=False,
        )
        return LicenseActivationResult(installation_id, device_id, lease)
