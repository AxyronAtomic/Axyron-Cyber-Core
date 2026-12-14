"""Minimal dependency-free HTTP primitives for the server application."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Pattern
from urllib.parse import parse_qs, unquote, urlsplit


class HTTPError(Exception):
    """A safe, client-visible error response."""

    def __init__(self, status: int, code: str, message: str | None = None,
                 details: Any = None) -> None:
        super().__init__(code)
        self.status = int(status)
        self.code = code
        self.message = message or code
        self.details = details


def parse_cookies(header: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in (header or "").split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if name and name not in cookies:
            cookies[name] = value.strip().strip('"')
    return cookies


@dataclass(slots=True)
class Request:
    method: str
    path: str
    raw_query: str
    headers: Mapping[str, str]
    body: bytes
    remote_ip: str
    scheme: str
    params: dict[str, str] = field(default_factory=dict)
    principal: Any = None
    request_id: str = ""
    cookies: dict[str, str] = field(default_factory=dict)

    @property
    def query(self) -> dict[str, list[str]]:
        return parse_qs(self.raw_query, keep_blank_values=True, strict_parsing=False)

    def query_str(self, name: str, default: str | None = None,
                  *, max_length: int = 400) -> str | None:
        values = self.query.get(name)
        if not values:
            return default
        value = values[0]
        if len(value) > max_length:
            raise HTTPError(400, "query-parameter-too-long", f"{name} is too long")
        return value

    def query_int(self, name: str, default: int, *, low: int = 0,
                  high: int = 100_000) -> int:
        raw = self.query_str(name)
        if raw is None or raw == "":
            return default
        try:
            value = int(raw)
        except ValueError:
            raise HTTPError(400, "invalid-query-parameter", f"{name} must be an integer") from None
        if not low <= value <= high:
            raise HTTPError(400, "invalid-query-parameter", f"{name} is out of range")
        return value

    def json_object(self, *, allowed: set[str], required: set[str] = frozenset(),
                    max_bytes: int = 2 * 1024 * 1024) -> dict[str, Any]:
        if not self.body:
            raise HTTPError(400, "request-body-required", "a JSON object body is required")
        if len(self.body) > max_bytes:
            raise HTTPError(413, "request-body-too-large")
        content_type = self.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise HTTPError(415, "unsupported-media-type", "Content-Type must be application/json")
        try:
            value = json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPError(400, "invalid-json", "request body is not valid JSON") from None
        if not isinstance(value, dict):
            raise HTTPError(400, "invalid-json", "request body must be a JSON object")
        unknown = sorted(set(value) - set(allowed))
        if unknown:
            raise HTTPError(400, "unknown-field", f"unknown field: {unknown[0]}")
        missing = sorted(set(required) - set(value))
        if missing:
            raise HTTPError(400, "missing-field", f"missing field: {missing[0]}")
        return value


@dataclass(slots=True)
class Response:
    status: int = 200
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    media_type: str = "application/json"
    cookies: list[str] = field(default_factory=list)

    @classmethod
    def json(cls, value: Any, *, status: int = 200,
             headers: Mapping[str, str] | None = None) -> "Response":
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        return cls(status=status, body=encoded, headers=dict(headers or {}),
                   media_type="application/json; charset=utf-8")

    @classmethod
    def empty(cls, *, status: int = 204) -> "Response":
        return cls(status=status, body=b"", media_type="text/plain; charset=utf-8")

    @classmethod
    def raw(cls, data: bytes, *, media_type: str, status: int = 200,
            headers: Mapping[str, str] | None = None) -> "Response":
        return cls(status=status, body=data, headers=dict(headers or {}), media_type=media_type)


Handler = Callable[["Any", Request], Response]


@dataclass(frozen=True, slots=True)
class Route:
    method: str
    pattern: Pattern[str]
    handler: Handler
    auth: bool
    name: str


class Router:
    def __init__(self) -> None:
        self._routes: list[Route] = []

    def add(self, method: str, path: str, handler: Handler, *,
            auth: bool = True) -> None:
        regex = re.sub(
            r"\{([a-z_][a-z0-9_]*)\}",
            lambda match: f"(?P<{match.group(1)}>[^/]{{1,200}})",
            path,
        )
        self._routes.append(Route(
            method=method.upper(), pattern=re.compile(f"^{regex}$"),
            handler=handler, auth=auth, name=f"{method.upper()} {path}",
        ))

    def resolve(self, method: str, path: str) -> tuple[Route, dict[str, str]]:
        allowed: set[str] = set()
        for route in self._routes:
            match = route.pattern.match(path)
            if match is None:
                continue
            if route.method != method.upper():
                allowed.add(route.method)
                continue
            params = {key: unquote(value) for key, value in match.groupdict().items()}
            return route, params
        if allowed:
            raise HTTPError(405, "method-not-allowed", details={"allowed": sorted(allowed)})
        raise HTTPError(404, "not-found")


def split_target(target: str) -> tuple[str, str]:
    split = urlsplit(target)
    if split.scheme or split.netloc or not split.path.startswith("/"):
        raise HTTPError(400, "invalid-request-target")
    return split.path, split.query
