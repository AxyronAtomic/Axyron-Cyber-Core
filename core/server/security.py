"""Cryptographic and request-safety primitives for the server application.

No signing private key is ever accepted from a client or stored in the CLI.
Access tokens are HMAC-signed with the server runtime secret and are always
revalidated against the durable session record so revocation is immediate.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass
from threading import Lock
from typing import Any, Mapping

_PASSWORD_PREFIX = "scrypt"
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_TOKEN_TTL_SKEW = 60

_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(authorization)\s*[:=]\s*(bearer\s+)?[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
        r"session[_-]?token|token|password|passwd|secret|client[_-]?secret|"
        r"private[_-]?key)\b\s*[:=]\s*[\"']?([^\s\"',;]{6,})"
    ),
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"),
)


class TokenError(ValueError):
    """A token is malformed, forged, or expired."""


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        raise TokenError("malformed token encoding")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        if b64url_encode(raw) != value:
            raise ValueError("non-canonical encoding")
        return raw
    except (ValueError, TypeError):
        raise TokenError("malformed token encoding") from None


def _json_object(raw: bytes) -> dict[str, Any]:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("token payload is not an object")
    return value


# -- passwords ---------------------------------------------------------

def hash_password(password: str) -> str:
    if not isinstance(password, str) or not 12 <= len(password) <= 1024:
        raise ValueError("password must contain between 12 and 1024 characters")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R,
        p=_SCRYPT_P, dklen=_SCRYPT_DKLEN, maxmem=64 * 1024 * 1024,
    )
    return "$".join((
        _PASSWORD_PREFIX, str(_SCRYPT_N), str(_SCRYPT_R), str(_SCRYPT_P),
        b64url_encode(salt), b64url_encode(derived),
    ))


def verify_password(password: str, encoded: str) -> bool:
    if not isinstance(password, str) or not isinstance(encoded, str):
        return False
    try:
        prefix, n, r, p, salt, digest = encoded.split("$")
        if prefix != _PASSWORD_PREFIX:
            return False
        params = (int(n), int(r), int(p))
        if params != (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P):
            return False
        expected = b64url_decode(digest)
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=b64url_decode(salt),
            n=params[0], r=params[1], p=params[2], dklen=len(expected),
            maxmem=64 * 1024 * 1024,
        )
    except (ValueError, TypeError, TokenError):
        return False
    return hmac.compare_digest(actual, expected)


# -- access tokens -----------------------------------------------------

@dataclass(frozen=True, slots=True)
class AccessClaims:
    user_id: str
    tenant_id: str
    session_id: str
    role: str
    issued_at: int
    expires_at: int
    token_id: str


class TokenSigner:
    def __init__(self, secret: bytes) -> None:
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("token signing secret must be at least 32 bytes")
        self._secret = secret

    def issue_access(self, *, user_id: str, tenant_id: str, session_id: str,
                     role: str, ttl_seconds: int, now: int | None = None) -> tuple[str, AccessClaims]:
        current = int(time.time()) if now is None else int(now)
        if not 60 <= ttl_seconds <= 3600:
            raise ValueError("access token TTL must be between 60 and 3600 seconds")
        claims = AccessClaims(
            user_id=user_id, tenant_id=tenant_id, session_id=session_id,
            role=role, issued_at=current, expires_at=current + ttl_seconds,
            token_id=secrets.token_urlsafe(16),
        )
        payload = {
            "v": 1, "typ": "access", "sub": claims.user_id, "tid": claims.tenant_id,
            "sid": claims.session_id, "role": claims.role, "iat": claims.issued_at,
            "exp": claims.expires_at, "jti": claims.token_id,
        }
        encoded = b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        signature = b64url_encode(hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).digest())
        return f"ac1.{encoded}.{signature}", claims

    def verify_access(self, token: str, *, now: int | None = None) -> AccessClaims:
        if not isinstance(token, str) or not token.startswith("ac1."):
            raise TokenError("unsupported access token")
        parts = token.split(".")
        if len(parts) != 3 or not parts[1] or not parts[2]:
            raise TokenError("malformed access token")
        expected = hmac.new(self._secret, parts[1].encode("ascii"), hashlib.sha256).digest()
        try:
            supplied = b64url_decode(parts[2])
        except TokenError:
            raise TokenError("malformed access token") from None
        if not hmac.compare_digest(supplied, expected):
            raise TokenError("access token signature failed")
        try:
            payload = _json_object(b64url_decode(parts[1]))
        except (TokenError, ValueError, UnicodeDecodeError):
            raise TokenError("malformed access token") from None
        current = int(time.time()) if now is None else int(now)
        try:
            if payload.get("v") != 1 or payload.get("typ") != "access":
                raise ValueError
            user_id = payload["sub"]; tenant_id = payload["tid"]
            session_id = payload["sid"]; role = payload["role"]
            issued = payload["iat"]; expires = payload["exp"]; token_id = payload["jti"]
            if not all(isinstance(v, str) and v for v in (user_id, tenant_id, session_id, role, token_id)):
                raise ValueError
            if not all(isinstance(v, int) and not isinstance(v, bool) for v in (issued, expires)):
                raise ValueError
        except (KeyError, ValueError, TypeError):
            raise TokenError("invalid access token claims") from None
        if issued > current + _TOKEN_TTL_SKEW:
            raise TokenError("access token is not yet valid")
        if current >= expires:
            raise TokenError("access token expired")
        if expires - issued > 3600:
            raise TokenError("access token lifetime exceeds policy")
        return AccessClaims(user_id, tenant_id, session_id, role, issued, expires, token_id)


# -- refresh / csrf ----------------------------------------------------

def new_refresh_token() -> str:
    return "rf1." + secrets.token_urlsafe(48)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    if not isinstance(token, str) or not token:
        raise ValueError("token is required")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equal(left: str, right: str) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


# -- redaction ---------------------------------------------------------

def redact_text(value: str) -> str:
    if not isinstance(value, str):
        return value
    result = value
    for pattern in _SECRET_PATTERNS:
        result = pattern.sub(lambda m: m.group(1) + (" [REDACTED]" if m.lastindex == 1 else "=[REDACTED]"), result)
    return result


def redact_mapping(value: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively redact secret-looking values before logging or persisting."""
    blocked = {"password", "token", "secret", "authorization", "api_key", "apikey",
               "access_token", "refresh_token", "private_key"}
    result: dict[str, Any] = {}
    for key, item in value.items():
        lowered = str(key).lower()
        if lowered in blocked or any(part in lowered for part in ("password", "secret", "token")):
            result[str(key)] = "[REDACTED]"
        elif isinstance(item, Mapping):
            result[str(key)] = redact_mapping(item)
        elif isinstance(item, list):
            result[str(key)] = [redact_mapping(x) if isinstance(x, Mapping) else x for x in item]
        elif isinstance(item, str):
            result[str(key)] = redact_text(item)
        else:
            result[str(key)] = item
    return result


# -- rate limiting -----------------------------------------------------

class SlidingWindowLimiter:
    """Single-process admission limiter; the edge proxy must also rate limit."""

    def __init__(self, *, default_limit: int, window_seconds: float = 60.0) -> None:
        if default_limit < 1 or window_seconds <= 0:
            raise ValueError("limit and window must be positive")
        self._default = int(default_limit)
        self._window = float(window_seconds)
        self._events: dict[str, list[float]] = {}
        self._lock = Lock()

    def allow(self, key: str, *, limit: int | None = None, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else float(now)
        capacity = self._default if limit is None else int(limit)
        with self._lock:
            bucket = self._events.setdefault(key, [])
            cutoff = current - self._window
            bucket[:] = [stamp for stamp in bucket if stamp > cutoff]
            if len(bucket) >= capacity:
                return False
            bucket.append(current)
            if len(self._events) > 100_000:
                self._events.clear()
            return True


def security_headers(*, production: bool) -> dict[str, str]:
    headers = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'"
        ),
    }
    if production:
        headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return headers
