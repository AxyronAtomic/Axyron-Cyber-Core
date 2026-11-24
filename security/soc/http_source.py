"""Provider-neutral authenticated HTTPS SOC telemetry connector.

The connector deliberately stops at a bounded JSON transport boundary. Vendor
authentication, endpoint selection, and response mapping are injected so this
module does not contain credentials or vendor-specific assumptions.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import ssl
from typing import Any, Mapping, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from .source import SOCSourceAlert, SOCSourceBatch


class SOCConnectorError(RuntimeError):
    """Base error for fail-closed connector failures."""


class SOCConnectorProtocolError(SOCConnectorError):
    """Raised when a remote response violates the connector contract."""


class SOCConnectorTransportError(SOCConnectorError):
    """Raised when the HTTPS transport cannot complete the request."""


class SOCConnectorCredentials(Protocol):
    def authorization_value(self) -> str:
        """Return an authorization header value without exposing the secret."""


@dataclass(frozen=True, slots=True)
class BearerTokenCredentials:
    """In-memory bearer credential; callers own secret lifecycle."""

    token: str

    def __post_init__(self) -> None:
        if not isinstance(self.token, str) or not self.token.strip():
            raise ValueError("token must be non-empty")

    def authorization_value(self) -> str:
        return "Bearer " + self.token


class SOCHTTPSClient:
    """Bounded HTTPS JSON client with explicit timeout and redirect refusal."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 1_048_576,
        user_agent: str = "Axyron-SOC-Connector/1",
    ) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
            raise ValueError("timeout_seconds must be numeric")
        if not 0 < float(timeout_seconds) <= 60:
            raise ValueError("timeout_seconds must be between 0 and 60")
        if not isinstance(max_response_bytes, int) or isinstance(max_response_bytes, bool):
            raise ValueError("max_response_bytes must be an integer")
        if not 1 <= max_response_bytes <= 16 * 1024 * 1024:
            raise ValueError("max_response_bytes must be between 1 and 16777216")
        self.timeout_seconds = float(timeout_seconds)
        self.max_response_bytes = max_response_bytes
        self.user_agent = user_agent

    @staticmethod
    def _validate_url(url: str) -> None:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise SOCConnectorProtocolError("SOC connector URLs must use HTTPS")
        if parts.username or parts.password:
            raise SOCConnectorProtocolError("credentials must not appear in URLs")
        if parts.fragment:
            raise SOCConnectorProtocolError("URL fragments are not allowed")

    def get_json(
        self,
        *,
        url: str,
        credentials: SOCConnectorCredentials,
        query: Mapping[str, str],
    ) -> Mapping[str, Any]:
        self._validate_url(url)
        auth = credentials.authorization_value()
        if not isinstance(auth, str) or not auth.strip():
            raise SOCConnectorProtocolError("credential provider returned an empty authorization value")

        parts = urlsplit(url)
        query_string = urlencode(sorted(query.items()))
        target = urlunsplit((parts.scheme, parts.netloc, parts.path, query_string, ""))
        request = Request(
            target,
            headers={
                "Accept": "application/json",
                "Authorization": auth,
                "User-Agent": self.user_agent,
            },
            method="GET",
        )
        opener = build_opener(_NoRedirectHandler())
        context = ssl.create_default_context()
        try:
            with opener.open(request, timeout=self.timeout_seconds, context=context) as response:
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        declared = int(content_length)
                    except ValueError as exc:
                        raise SOCConnectorProtocolError("invalid Content-Length") from exc
                    if declared > self.max_response_bytes:
                        raise SOCConnectorProtocolError("response exceeds configured byte limit")
                payload = response.read(self.max_response_bytes + 1)
                if len(payload) > self.max_response_bytes:
                    raise SOCConnectorProtocolError("response exceeds configured byte limit")
                content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if content_type and content_type != "application/json":
                    raise SOCConnectorProtocolError("remote response is not JSON")
        except HTTPError as exc:
            raise SOCConnectorTransportError(f"HTTPS request returned HTTP {exc.code}") from exc
        except URLError as exc:
            raise SOCConnectorTransportError("HTTPS request failed") from exc
        except TimeoutError as exc:
            raise SOCConnectorTransportError("HTTPS request timed out") from exc

        try:
            decoded = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SOCConnectorProtocolError("remote response is not valid UTF-8 JSON") from exc
        if not isinstance(decoded, Mapping):
            raise SOCConnectorProtocolError("remote JSON root must be an object")
        return decoded


class _NoRedirectHandler:
    def http_error_302(self, req, fp, code, msg, headers):
        raise SOCConnectorProtocolError("redirects are not permitted")

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


@dataclass(frozen=True, slots=True)
class JSONSOCAlertConnector:
    """Map a bounded provider JSON envelope into the SOC source contract.

    Expected response shape:
      {"alerts": [{"id": "...", "cursor": "...", "finding": {...}}],
       "next_cursor": "..."}
    """

    source_id: str
    endpoint: str
    credentials: SOCConnectorCredentials
    client: SOCHTTPSClient

    def __post_init__(self) -> None:
        if not isinstance(self.source_id, str) or not self.source_id.strip() or len(self.source_id) > 128:
            raise ValueError("source_id must be a non-empty bounded string")
        self.client._validate_url(self.endpoint)

    def health_check(self) -> None:
        """Perform a bounded authenticated request; any failure is fail-closed."""
        self.client.get_json(
            url=self.endpoint,
            credentials=self.credentials,
            query={"limit": "1", "health_check": "1"},
        )

    def poll(self, *, cursor: str | None, limit: int) -> SOCSourceBatch:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        query = {"limit": str(limit)}
        if cursor is not None:
            if not isinstance(cursor, str) or not cursor.strip() or len(cursor) > 512:
                raise ValueError("cursor must be a bounded non-empty string")
            query["cursor"] = cursor

        payload = self.client.get_json(
            url=self.endpoint,
            credentials=self.credentials,
            query=query,
        )
        raw_alerts = payload.get("alerts")
        next_cursor = payload.get("next_cursor")
        if not isinstance(raw_alerts, list) or not raw_alerts:
            raise SOCConnectorProtocolError("response alerts must be a non-empty array")
        if len(raw_alerts) > limit:
            raise SOCConnectorProtocolError("response contains more alerts than requested")
        if not isinstance(next_cursor, str) or not next_cursor.strip() or len(next_cursor) > 512:
            raise SOCConnectorProtocolError("response next_cursor is invalid")

        alerts: list[SOCSourceAlert] = []
        seen: set[str] = set()
        for raw in raw_alerts:
            if not isinstance(raw, Mapping):
                raise SOCConnectorProtocolError("each alert must be an object")
            event_id = raw.get("id")
            event_cursor = raw.get("cursor", next_cursor)
            finding = raw.get("finding")
            if not isinstance(event_id, str) or not event_id.strip() or len(event_id) > 256:
                raise SOCConnectorProtocolError("alert id is invalid")
            if event_id in seen:
                raise SOCConnectorProtocolError("duplicate alert IDs in response")
            if not isinstance(event_cursor, str) or not event_cursor.strip() or len(event_cursor) > 512:
                raise SOCConnectorProtocolError("alert cursor is invalid")
            if not isinstance(finding, Mapping):
                raise SOCConnectorProtocolError("alert finding must be an object")
            seen.add(event_id)
            alerts.append(SOCSourceAlert(
                source_id=self.source_id,
                event_id=event_id,
                cursor=event_cursor,
                finding=dict(finding),
            ))

        return SOCSourceBatch(
            source_id=self.source_id,
            next_cursor=next_cursor,
            alerts=tuple(alerts),
            fetched_at=datetime.now(timezone.utc),
        )
