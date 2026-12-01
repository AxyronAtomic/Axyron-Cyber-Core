"""Provider-neutral, bounded HTTPS transport for Axyron Platform APIs.

The caller supplies the versioned endpoint and short-lived bearer token. This
module deliberately does not guess Platform routes, persist credentials,
retry requests, or interpret model output as permission to execute tools.
"""
from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from typing import Callable
import math
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class PlatformAPIError(RuntimeError):
    """A safe, non-sensitive Platform transport or response failure."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant: {value}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


@dataclass(frozen=True, slots=True)
class PlatformRequestEvent:
    """Payload-free request telemetry; never contains tokens or request bodies."""

    request_id: str | None
    endpoint: str
    outcome: str
    duration_seconds: float
    request_bytes: int
    response_bytes: int
    status_code: int | None


class PlatformAPIClient:

    """Small async HTTPS client; endpoint contracts remain owned by Platform."""

    def __init__(self, base_url: str, *, timeout_seconds: float = 20.0,
                 max_request_bytes: int = 1_048_576,
                 max_response_bytes: int = 2_097_152,
                 observer: Callable[[PlatformRequestEvent], None] | None = None) -> None:
        if not isinstance(base_url, str):
            raise TypeError("base_url must be a string")
        if (not base_url or base_url != base_url.strip()
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in base_url)):
            raise ValueError("Platform base_url contains invalid whitespace or control characters")
        parsed = urllib.parse.urlsplit(base_url)
        try:
            hostname = parsed.hostname
            port = parsed.port
        except ValueError:
            raise ValueError("Platform base_url contains an invalid host or port") from None
        path_segments = [urllib.parse.unquote(part) for part in parsed.path.split("/") if part]
        if (parsed.scheme != "https" or not hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment
                or (port is not None and not 1 <= port <= 65535)
                or any(part in (".", "..") or "/" in part or "\\" in part
                       or any(ord(ch) < 32 or ord(ch) == 127 for ch in part)
                       for part in path_segments)
                or "\\" in parsed.netloc):
            raise ValueError("Platform base_url must be a safe HTTPS URL without credentials, query, or fragment")
        if (not isinstance(timeout_seconds, (int, float))
                or isinstance(timeout_seconds, bool)
                or not math.isfinite(timeout_seconds) or timeout_seconds <= 0):
            raise ValueError("timeout_seconds must be a finite positive number")
        for name, value in (("max_request_bytes", max_request_bytes),
                            ("max_response_bytes", max_response_bytes)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        self._base_url = base_url.rstrip("/")
        self._timeout = float(timeout_seconds)
        self._max_request_bytes = max_request_bytes
        self._max_response_bytes = max_response_bytes
        if observer is not None and not callable(observer):
            raise TypeError("observer must be callable or None")
        self._observer = observer
        # Injectable opener retained for deterministic transport tests; production
        # always uses the same no-redirect policy.
        self._opener = urllib.request.build_opener(_NoRedirect())

    @staticmethod
    def _endpoint_url(base_url: str, endpoint: str) -> str:
        if not isinstance(endpoint, str) or not endpoint or endpoint.startswith("/"):
            raise ValueError("endpoint must be a non-empty relative path")
        parsed = urllib.parse.urlsplit(endpoint)
        decoded_segments = [urllib.parse.unquote(part) for part in parsed.path.split("/")]
        if (parsed.scheme or parsed.netloc or parsed.query or parsed.fragment
                or any(part in ("", ".", "..") for part in decoded_segments)
                or any("/" in part or "\\" in part
                       or any(ord(ch) < 32 or ord(ch) == 127 for ch in part)
                       for part in decoded_segments)):
            raise ValueError("endpoint must contain only safe relative path segments")
        return f"{base_url}/{endpoint}"

    async def get_json(self, endpoint: str, *, bearer_token: str, request_id: str | None = None) -> dict[str, Any]:
        """GET JSON from an explicitly supplied Platform endpoint over HTTPS."""
        url = self._endpoint_url(self._base_url, endpoint)
        if request_id is not None and (not isinstance(request_id, str)
                or not request_id or len(request_id) > 128
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in request_id)):
            raise ValueError("request_id must be a printable identifier of at most 128 characters")
        if (not isinstance(bearer_token, str) or not bearer_token
                or any(c in bearer_token for c in "\r\n")):
            raise ValueError("bearer_token must be a non-empty single-line string")
        return await asyncio.to_thread(
            self._get_sync, url, endpoint, bearer_token, request_id
        )

    async def post_json_public(self, endpoint: str, payload: dict[str, Any], *, request_id: str | None = None) -> dict[str, Any]:
        """POST JSON to an explicitly public Platform endpoint without credentials."""
        url = self._endpoint_url(self._base_url, endpoint)
        if request_id is not None and (not isinstance(request_id, str)
                or not request_id or len(request_id) > 128
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in request_id)):
            raise ValueError("request_id must be a printable identifier of at most 128 characters")
        if not isinstance(payload, dict):
            raise TypeError("payload must be a JSON object")
        try:
            body = json.dumps(payload, ensure_ascii=False, allow_nan=False,
                              separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError):
            raise ValueError("payload must contain finite JSON-compatible values") from None
        if len(body) > self._max_request_bytes:
            raise ValueError("Platform request exceeds configured size limit")
        return await asyncio.to_thread(
            self._post_public_sync, url, endpoint, body, request_id
        )

    def _post_public_sync(self, url: str, endpoint: str, body: bytes,
                          request_id: str | None) -> dict[str, Any]:
        started = time.monotonic()
        status: int | None = None
        response_bytes = 0
        outcome = "transport_error"
        try:
            result, status, response_bytes = self._perform_public_request(url, body)
            outcome = "success"
            return result
        except PlatformAPIError as exc:
            status = exc.status_code
            if str(exc) in ("Axyron Platform rejected the request",
                            "Axyron Platform returned an unsuccessful status"):
                outcome = "http_error"
            elif str(exc) == "Axyron Platform request failed":
                outcome = "transport_error"
            else:
                outcome = "invalid_response"
            raise
        finally:
            self._emit(PlatformRequestEvent(
                request_id=request_id, endpoint=endpoint, outcome=outcome,
                duration_seconds=max(0.0, time.monotonic() - started),
                request_bytes=len(body), response_bytes=response_bytes,
                status_code=status,
            ))

    async def post_json(self, endpoint: str, payload: dict[str, Any], *,
                        bearer_token: str, request_id: str | None = None,
                        idempotency_key: str | None = None) -> dict[str, Any]:
        """POST JSON to an explicitly supplied Platform endpoint over HTTPS."""
        url = self._endpoint_url(self._base_url, endpoint)
        if request_id is not None and (not isinstance(request_id, str)
                or not request_id or len(request_id) > 128
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in request_id)):
            raise ValueError("request_id must be a printable identifier of at most 128 characters")
        if idempotency_key is not None and (
                not isinstance(idempotency_key, str) or not 8 <= len(idempotency_key) <= 128
                or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-" for ch in idempotency_key)):
            raise ValueError("idempotency_key must be a safe identifier between 8 and 128 characters")
        if not isinstance(payload, dict):
            raise TypeError("payload must be a JSON object")
        if (not isinstance(bearer_token, str) or not bearer_token
                or any(c in bearer_token for c in "\r\n")):
            raise ValueError("bearer_token must be a non-empty single-line string")
        try:
            body = json.dumps(payload, ensure_ascii=False, allow_nan=False,
                              separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError):
            raise ValueError("payload must contain finite JSON-compatible values") from None
        if len(body) > self._max_request_bytes:
            raise ValueError("Platform request exceeds configured size limit")
        return await asyncio.to_thread(
            self._post_sync, url, endpoint, body, bearer_token, request_id, idempotency_key
        )

    def _emit(self, event: PlatformRequestEvent) -> None:
        if self._observer is None:
            return
        try:
            self._observer(event)
        except Exception:
            return

    def _post_sync(self, url: str, endpoint: str, body: bytes, bearer_token: str,
                   request_id: str | None, idempotency_key: str | None) -> dict[str, Any]:
        started = time.monotonic()
        status: int | None = None
        response_bytes = 0
        outcome = "transport_error"
        try:
            result, status, response_bytes = self._perform_request(url, body, bearer_token, idempotency_key)
            outcome = "success"
            return result
        except PlatformAPIError as exc:
            status = exc.status_code
            if str(exc) in ("Axyron Platform rejected the request",
                            "Axyron Platform returned an unsuccessful status"):
                outcome = "http_error"
            elif str(exc) == "Axyron Platform request failed":
                outcome = "transport_error"
            else:
                outcome = "invalid_response"
            raise
        finally:
            self._emit(PlatformRequestEvent(
                request_id=request_id, endpoint=endpoint, outcome=outcome,
                duration_seconds=max(0.0, time.monotonic() - started),
                request_bytes=len(body), response_bytes=response_bytes,
                status_code=status,
            ))

    def _get_sync(self, url: str, endpoint: str, bearer_token: str,
                  request_id: str | None) -> dict[str, Any]:
        started = time.monotonic()
        status: int | None = None
        response_bytes = 0
        outcome = "transport_error"
        try:
            result, status, response_bytes = self._perform_get(url, bearer_token)
            outcome = "success"
            return result
        except PlatformAPIError as exc:
            status = exc.status_code
            if str(exc) in ("Axyron Platform rejected the request",
                            "Axyron Platform returned an unsuccessful status"):
                outcome = "http_error"
            elif str(exc) == "Axyron Platform request failed":
                outcome = "transport_error"
            else:
                outcome = "invalid_response"
            raise
        finally:
            self._emit(PlatformRequestEvent(
                request_id=request_id, endpoint=endpoint, outcome=outcome,
                duration_seconds=max(0.0, time.monotonic() - started),
                request_bytes=0, response_bytes=response_bytes,
                status_code=status,
            ))

    def _perform_get(self, url: str, bearer_token: str
                     ) -> tuple[dict[str, Any], int, int]:
        request = urllib.request.Request(
            url, method="GET",
            headers={"Authorization": f"Bearer {bearer_token}",
                     "Accept": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                status = response.status
                content_type = response.headers.get_content_type()
                raw = response.read(self._max_response_bytes + 1)
        except urllib.error.HTTPError as exc:
            raise PlatformAPIError("Axyron Platform rejected the request", status_code=exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise PlatformAPIError("Axyron Platform request failed") from None
        except Exception:
            raise PlatformAPIError("Axyron Platform request failed") from None
        if not 200 <= status < 300:
            raise PlatformAPIError("Axyron Platform returned an unsuccessful status", status_code=status)
        if len(raw) > self._max_response_bytes:
            raise PlatformAPIError("Axyron Platform response exceeds configured size limit", status_code=status)
        if content_type != "application/json":
            raise PlatformAPIError("Axyron Platform response was not JSON", status_code=status)
        try:
            decoded = json.loads(
                raw.decode("utf-8"),
                parse_constant=_reject_json_constant,
                object_pairs_hook=_unique_object,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            raise PlatformAPIError("Axyron Platform returned invalid JSON", status_code=status) from None
        if not isinstance(decoded, dict):
            raise PlatformAPIError("Axyron Platform response must be a JSON object", status_code=status)
        return decoded, status, len(raw)

    def _perform_public_request(self, url: str, body: bytes
                                 ) -> tuple[dict[str, Any], int, int]:
        request = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with urllib.request.build_opener(_NoRedirect()).open(request, timeout=self._timeout) as response:
                status = response.status
                content_type = response.headers.get_content_type()
                raw = response.read(self._max_response_bytes + 1)
        except urllib.error.HTTPError as exc:
            raise PlatformAPIError("Axyron Platform rejected the request", status_code=exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise PlatformAPIError("Axyron Platform request failed") from None
        except Exception:
            raise PlatformAPIError("Axyron Platform request failed") from None
        if not 200 <= status < 300:
            raise PlatformAPIError("Axyron Platform returned an unsuccessful status", status_code=status)
        if len(raw) > self._max_response_bytes:
            raise PlatformAPIError("Axyron Platform response exceeds configured size limit", status_code=status)
        if content_type != "application/json":
            raise PlatformAPIError("Axyron Platform response was not JSON", status_code=status)
        try:
            decoded = json.loads(
                raw.decode("utf-8"),
                parse_constant=_reject_json_constant,
                object_pairs_hook=_unique_object,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            raise PlatformAPIError("Axyron Platform returned invalid JSON", status_code=status) from None
        if not isinstance(decoded, dict):
            raise PlatformAPIError("Axyron Platform response must be a JSON object", status_code=status)
        return decoded, status, len(raw)

    def _perform_request(self, url: str, body: bytes, bearer_token: str,
                         idempotency_key: str | None = None) -> tuple[dict[str, Any], int, int]:
        request = urllib.request.Request(
            url, data=body, method="POST",
            headers={
                "Authorization": f"Bearer {bearer_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                **({"Idempotency-Key": idempotency_key} if idempotency_key is not None else {}),
            },
        )
        try:
            with urllib.request.build_opener(_NoRedirect()).open(request, timeout=self._timeout) as response:
                status = response.status
                content_type = response.headers.get_content_type()
                raw = response.read(self._max_response_bytes + 1)
        except urllib.error.HTTPError as exc:
            raise PlatformAPIError("Axyron Platform rejected the request", status_code=exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise PlatformAPIError("Axyron Platform request failed") from None
        except Exception:
            # Do not leak implementation details from custom openers or response streams.
            raise PlatformAPIError("Axyron Platform request failed") from None
        if not 200 <= status < 300:
            raise PlatformAPIError("Axyron Platform returned an unsuccessful status", status_code=status)
        if len(raw) > self._max_response_bytes:
            raise PlatformAPIError("Axyron Platform response exceeds configured size limit", status_code=status)
        if content_type != "application/json":
            raise PlatformAPIError("Axyron Platform response was not JSON", status_code=status)
        try:
            decoded = json.loads(
                raw.decode("utf-8"),
                parse_constant=_reject_json_constant,
                object_pairs_hook=_unique_object,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            raise PlatformAPIError("Axyron Platform returned invalid JSON", status_code=status) from None
        if not isinstance(decoded, dict):
            raise PlatformAPIError("Axyron Platform response must be a JSON object", status_code=status)
        return decoded, status, len(raw)
