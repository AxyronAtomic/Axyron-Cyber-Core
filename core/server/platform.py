"""Bounded server-to-server client for the AXYRON ATOMIC Platform."""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from core.server.config import ServerConfigError


class PlatformError(RuntimeError):
    """A safe Platform transport or contract failure."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class PlatformServiceClient:
    def __init__(
        self,
        base_url: str,
        *,
        service_token: str | None = None,
        entitlement_url: str | None = None,
        timeout_seconds: float = 15.0,
        max_response_bytes: int = 1_048_576,
    ) -> None:
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ServerConfigError("Platform base URL must be HTTPS without credentials")
        self._base = base_url.rstrip("/")
        self._service_token = service_token
        self._entitlement_url = entitlement_url
        self._timeout = float(timeout_seconds)
        self._max = int(max_response_bytes)
        context = ssl.create_default_context()
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context), _NoRedirect()
        )

    def _request(self, method: str, url: str, *, bearer: str | None = None,
                 body: dict[str, Any] | None = None) -> dict[str, Any]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise PlatformError("Platform URL is not HTTPS")
        data = None
        headers = {"Accept": "application/json", "User-Agent": "axyron-core-server/0.1"}
        if body is not None:
            data = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
            if len(data) > 65_536:
                raise PlatformError("Platform request body is too large")
            headers["Content-Type"] = "application/json"
        if bearer:
            if any(ch in bearer for ch in "\r\n"):
                raise PlatformError("invalid Platform bearer token")
            headers["Authorization"] = f"Bearer {bearer}"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                if response.status < 200 or response.status >= 300:
                    raise PlatformError(f"Platform returned HTTP {response.status}")
                raw = response.read(self._max + 1)
        except urllib.error.HTTPError as exc:
            raise PlatformError(f"Platform returned HTTP {exc.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise PlatformError("Platform is unreachable") from None
        if len(raw) > self._max:
            raise PlatformError("Platform response exceeds the size limit")
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise PlatformError("Platform returned invalid JSON") from None
        if not isinstance(value, dict):
            raise PlatformError("Platform returned a non-object response")
        return value

    def validate_session(self, platform_token: str) -> dict[str, Any]:
        """Validate an end-user Platform token; never persist it in Core."""
        response = self._request(
            "GET", f"{self._base}/api/core/session", bearer=platform_token
        )
        if response.get("ok") is not True or not isinstance(response.get("user"), dict):
            raise PlatformError("Platform session is not authenticated")
        user = response["user"]
        account_id = user.get("tenantId") or user.get("accountId")
        if not isinstance(account_id, str) or not account_id.strip():
            raise PlatformError("Platform session lacks an account or tenant id")
        if not isinstance(user.get("id"), str) or not user["id"].strip():
            raise PlatformError("Platform session lacks a user id")
        return response

    def fetch_entitlement_token(self, tenant_id: str) -> str:
        if self._entitlement_url is None or self._service_token is None:
            raise PlatformError("Platform entitlement integration is not configured")
        response = self._request(
            "POST", self._entitlement_url, bearer=self._service_token,
            body={"tenantId": tenant_id, "product": "axyron-core"},
        )
        entitlement = response.get("entitlement")
        token = entitlement.get("token") if isinstance(entitlement, dict) else response.get("token")
        if response.get("ok") is not True or not isinstance(token, str) or not token:
            raise PlatformError("Platform did not return an entitlement snapshot")
        return token
