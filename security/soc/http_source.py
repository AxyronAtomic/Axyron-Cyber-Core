"""Provider-neutral authenticated HTTPS SOC telemetry connector.

This module is deliberately vendor-neutral: credentials, endpoint selection,
and response mapping remain explicit boundaries. The connector is at-least-once;
the caller persists the returned cursor only after successful SOC ingestion.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import ssl
from typing import Any, Mapping, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from .source import SOCSourceAlert, SOCSourceBatch


class SOCConnectorError(RuntimeError):
    """Base error for fail-closed connector failures."""


class SOCConnectorProtocolError(SOCConnectorError):
    """Remote response or connector contract violation."""


class SOCConnectorTransportError(SOCConnectorError):
    """Bounded HTTPS transport failure with advisory retry metadata."""

    def __init__(self, message: str, *, retry_after_seconds: float | None = None) -> None:
        super().__init__(message)
        if retry_after_seconds is not None and not 0 <= retry_after_seconds <= 3600:
            raise ValueError("retry_after_seconds must be between 0 and 3600")
        self.retry_after_seconds = retry_after_seconds


class SOCConnectorCredentials(Protocol):
    def authorization_value(self) -> str:
        """Return an Authorization header value without logging the secret."""


@dataclass(frozen=True, slots=True)
class BearerTokenCredentials:
    """In-memory bearer credential; lifecycle remains the caller's responsibility."""

    token: str

    def __post_init__(self) -> None:
        if not isinstance(self.token, str) or not self.token.strip():
            raise ValueError("token must be non-empty")

    def authorization_value(self) -> str:
        return "Bearer " + self.token


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SOCConnectorProtocolError("redirects are not permitted")


@dataclass(frozen=True, slots=True)
class SOCHTTPSClient:
    """Bounded HTTPS JSON client with explicit timeout and no implicit retries."""

    timeout_seconds: float = 10.0
    max_response_bytes: int = 1_048_576
    user_agent: str = "Axyron-SOC-Connector/1"
    opener: Any = None

    def __post_init__(self) -> None:
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, (int, float)
        ) or not 0 < float(self.timeout_seconds) <= 60:
            raise ValueError("timeout_seconds must be between 0 and 60")
        if (
            isinstance(self.max_response_bytes, bool)
            or not isinstance(self.max_response_bytes, int)
            or not 1 <= self.max_response_bytes <= 16 * 1024 * 1024
        ):
            raise ValueError("max_response_bytes must be between 1 and 16777216")
        if not isinstance(self.user_agent, str) or not self.user_agent.strip():
            raise ValueError("user_agent must be non-empty")
        if self.opener is None:
            object.__setattr__(
                self,
                "opener",
                build_opener(
                    _NoRedirectHandler(),
                    HTTPSHandler(context=ssl.create_default_context()),
                ),
            )

    @staticmethod
    def _validate_url(url: str) -> None:
        parts = urlsplit(url)
        if (
            not isinstance(url, str)
            or parts.scheme != "https"
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.fragment
        ):
            raise SOCConnectorProtocolError(
                "SOC connector URLs must use HTTPS without embedded credentials or fragments"
            )

    def get_json(
        self,
        *,
        url: str,
        credentials: SOCConnectorCredentials,
        query: Mapping[str, str],
    ) -> Mapping[str, Any]:
        self._validate_url(url)
        auth = credentials.authorization_value()
        if (
            not isinstance(auth, str)
            or not auth.strip()
            or "\r" in auth
            or "\n" in auth
        ):
            raise SOCConnectorProtocolError("credential provider returned an invalid authorization value")

        parts = urlsplit(url)
        merged_query = dict(parse_qsl(parts.query, keep_blank_values=True))
        for key, value in query.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise SOCConnectorProtocolError("query parameters must be strings")
            merged_query[key] = value
        target = urlunsplit(
            (
                parts.scheme,
                parts.netloc,
                parts.path,
                urlencode(sorted(merged_query.items())),
                "",
            )
        )
        request = Request(
            target,
            headers={
                "Accept": "application/json",
                "Authorization": auth,
                "User-Agent": self.user_agent,
            },
            method="GET",
        )

        try:
            with self.opener.open(request, timeout=float(self.timeout_seconds)) as response:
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
                content_type = response.headers.get("Content-Type", "")
                content_type = content_type.split(";", 1)[0].strip().lower()
                if content_type and content_type != "application/json":
                    raise SOCConnectorProtocolError("remote response is not JSON")
        except HTTPError as exc:
            if exc.code == 429:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                retry_after_seconds = None
                if retry_after is not None:
                    try:
                        retry_after_seconds = float(retry_after)
                    except (TypeError, ValueError):
                        retry_after_seconds = None
                raise SOCConnectorTransportError(
                    "HTTPS request rate limited",
                    retry_after_seconds=retry_after_seconds,
                ) from None
            raise SOCConnectorTransportError(
                f"HTTPS request returned HTTP {exc.code}"
            ) from None
        except URLError as exc:
            raise SOCConnectorTransportError("HTTPS request failed") from None
        except TimeoutError as exc:
            raise SOCConnectorTransportError("HTTPS request timed out") from None

        try:
            decoded = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SOCConnectorProtocolError(
                "remote response is not valid UTF-8 JSON"
            ) from exc
        if not isinstance(decoded, Mapping):
            raise SOCConnectorProtocolError("remote JSON root must be an object")
        return decoded


@dataclass(frozen=True, slots=True)
class JSONSOCAlertConnector:
    """Map a bounded provider envelope into the durable SOC source contract.

    Expected response:
    {"alerts": [{"id": "...", "cursor": "...", "finding": {...}}],
     "next_cursor": "..."}
    """

    source_id: str
    endpoint: str
    credentials: SOCConnectorCredentials
    client: SOCHTTPSClient

    def __post_init__(self) -> None:
        if (
            not isinstance(self.source_id, str)
            or not self.source_id.strip()
            or len(self.source_id) > 128
        ):
            raise ValueError("source_id must be a non-empty bounded string")
        self.client._validate_url(self.endpoint)

    def health_check(self) -> None:
        """Perform one bounded authenticated request; failures remain fail-closed."""
        self.client.get_json(
            url=self.endpoint,
            credentials=self.credentials,
            query={"limit": "1", "health_check": "1"},
        )

    def poll(self, *, cursor: str | None, limit: int) -> SOCSourceBatch:
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 500
        ):
            raise ValueError("limit must be between 1 and 500")
        query = {"limit": str(limit)}
        if cursor is not None:
            if (
                not isinstance(cursor, str)
                or not cursor.strip()
                or len(cursor) > 512
            ):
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
            raise SOCConnectorProtocolError(
                "response alerts must be a non-empty array"
            )
        if len(raw_alerts) > limit:
            raise SOCConnectorProtocolError(
                "response contains more alerts than requested"
            )
        if (
            not isinstance(next_cursor, str)
            or not next_cursor.strip()
            or len(next_cursor) > 512
        ):
            raise SOCConnectorProtocolError("response next_cursor is invalid")

        alerts: list[SOCSourceAlert] = []
        seen: set[str] = set()
        for raw in raw_alerts:
            if not isinstance(raw, Mapping):
                raise SOCConnectorProtocolError("each alert must be an object")
            event_id = raw.get("id")
            event_cursor = raw.get("cursor", next_cursor)
            finding = raw.get("finding")
            if (
                not isinstance(event_id, str)
                or not event_id.strip()
                or len(event_id) > 256
            ):
                raise SOCConnectorProtocolError("alert id is invalid")
            if event_id in seen:
                raise SOCConnectorProtocolError("duplicate alert IDs in response")
            if (
                not isinstance(event_cursor, str)
                or not event_cursor.strip()
                or len(event_cursor) > 512
            ):
                raise SOCConnectorProtocolError("alert cursor is invalid")
            if not isinstance(finding, Mapping):
                raise SOCConnectorProtocolError("alert finding must be an object")
            seen.add(event_id)
            alerts.append(
                SOCSourceAlert(
                    source_id=self.source_id,
                    event_id=event_id,
                    cursor=event_cursor,
                    finding=dict(finding),
                )
            )

        return SOCSourceBatch(
            source_id=self.source_id,
            next_cursor=next_cursor,
            alerts=tuple(alerts),
            fetched_at=datetime.now(timezone.utc),
        )
