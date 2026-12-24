"""Strict environment-backed configuration for the server application.

Every value comes from the process environment. There are no implicit
production defaults: an unsafe or incomplete production configuration raises
``ServerConfigError`` at startup instead of falling back to permissive values.
"""
from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import parse_qs, urlsplit

from core.server.plans import PAID_PLAN_IDS

_EMAIL_RE = re.compile(r"^[^@\s]{1,128}@[^@\s]{1,253}$")
_ENV_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_PRICE_ID_RE = re.compile(r"^price_[A-Za-z0-9_]{4,200}$")
_DB_SCHEMES = {"sqlite", "postgresql"}


class ServerConfigError(ValueError):
    """The server configuration is incomplete, unsafe, or malformed."""


def _bool(value: str | None, name: str, default: bool) -> bool:
    if value is None:
        return default
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ServerConfigError(f"{name} must be a boolean")


def _int(value: str | None, name: str, default: int, *, low: int, high: int) -> int:
    if value is None or not value.strip():
        return default
    try:
        parsed = int(value)
    except ValueError:
        raise ServerConfigError(f"{name} must be an integer") from None
    if not low <= parsed <= high:
        raise ServerConfigError(f"{name} must be between {low} and {high}")
    return parsed


def _float(value: str | None, name: str, default: float, *, low: float, high: float) -> float:
    if value is None or not value.strip():
        return default
    try:
        parsed = float(value)
    except ValueError:
        raise ServerConfigError(f"{name} must be a number") from None
    if not low <= parsed <= high:
        raise ServerConfigError(f"{name} must be between {low} and {high}")
    return parsed


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ServerConfigError(f"{name} is required")
    return value


def _https_url(value: str, name: str, *, allow_http_localhost: bool = False) -> str:
    parsed = urlsplit(value)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ServerConfigError(f"{name} must not contain credentials, query, or fragment")
    if parsed.scheme == "https" and parsed.hostname:
        return value.rstrip("/")
    if (
        allow_http_localhost
        and parsed.scheme == "http"
        and parsed.hostname in {"127.0.0.1", "::1", "localhost"}
    ):
        return value.rstrip("/")
    raise ServerConfigError(f"{name} must be an HTTPS URL")


def _secret_key(value: str) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError):
        raise ServerConfigError(
            "AXYRON_SERVER_SECRET_KEY must be base64url encoded"
        ) from None
    if len(raw) < 32:
        raise ServerConfigError(
            "AXYRON_SERVER_SECRET_KEY must decode to at least 32 bytes"
        )
    return raw


@dataclass(frozen=True, slots=True)
class StripePlanConfig:
    plan_id: str
    price_id: str
    label: str


def _stripe_plan_configs(raw: str) -> tuple[StripePlanConfig, ...]:
    try:
        value = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        raise ServerConfigError("AXYRON_STRIPE_PLANS_JSON must be valid JSON") from None
    if not isinstance(value, dict) or not value:
        raise ServerConfigError("AXYRON_STRIPE_PLANS_JSON must be a non-empty JSON object")
    parsed: list[StripePlanConfig] = []
    for plan_id, config in value.items():
        if not isinstance(plan_id, str) or plan_id not in PAID_PLAN_IDS:
            raise ServerConfigError("AXYRON_STRIPE_PLANS_JSON contains an unknown plan")
        if not isinstance(config, dict):
            raise ServerConfigError("AXYRON_STRIPE_PLANS_JSON plan value must be an object")
        price_id = config.get("price_id")
        label = config.get("label")
        if not isinstance(price_id, str) or not _PRICE_ID_RE.fullmatch(price_id):
            raise ServerConfigError("AXYRON_STRIPE_PLANS_JSON price_id is invalid")
        if (not isinstance(label, str) or not 1 <= len(label.strip()) <= 80
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in label)):
            raise ServerConfigError("AXYRON_STRIPE_PLANS_JSON label is invalid")
        parsed.append(StripePlanConfig(plan_id, price_id, label.strip()))
    return tuple(parsed)


@dataclass(frozen=True, slots=True)
class ServerSettings:
    environment: str
    auth_mode: str
    database_url: str
    secret_key: bytes
    public_base_url: str
    bind_host: str
    bind_port: int
    trusted_proxies: tuple[str, ...]
    allowed_origins: tuple[str, ...]
    artifact_root: Path
    artifact_backend: str
    access_token_ttl_seconds: int
    refresh_token_ttl_seconds: int
    job_lease_seconds: int
    job_timeout_seconds: int
    upload_max_bytes: int
    artifact_max_bytes: int
    request_body_max_bytes: int
    rate_limit_per_minute: int
    auth_rate_limit_per_minute: int
    platform_base_url: str | None
    platform_service_token: str | None
    entitlement_public_keys_path: str | None
    entitlement_url: str | None
    entitlement_cache_seconds: int
    require_nonroot_worker: bool
    worker_poll_seconds: float
    worker_concurrency: int
    worker_memory_mb: int
    isolation_backend: str
    max_agent_output_bytes: int
    log_level: str
    cookie_secure: bool
    db_pool_size: int = 10
    public_signup: bool = False
    billing_mode: str = "disabled"
    stripe_secret_key: str | None = None
    stripe_webhook_secret: str | None = None
    stripe_plans: tuple[StripePlanConfig, ...] = ()

    @property
    def production(self) -> bool:
        return self.environment == "production"

    @property
    def local_auth(self) -> bool:
        return self.auth_mode in {"local", "self_hosted"}

    @property
    def self_hosted(self) -> bool:
        return self.auth_mode == "self_hosted"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "ServerSettings":
        env = dict(os.environ if env is None else env)
        environment = env.get("AXYRON_SERVER_ENV", "development").strip().lower()
        if environment not in {"development", "test", "staging", "production"}:
            raise ServerConfigError("AXYRON_SERVER_ENV must be development, test, staging, or production")
        is_prod_like = environment in {"staging", "production"}

        auth_mode = env.get("AXYRON_SERVER_AUTH_MODE", "local" if not is_prod_like else "platform").strip().lower()
        if auth_mode == "self-hosted":
            auth_mode = "self_hosted"
        if auth_mode not in {"local", "platform", "self_hosted"}:
            raise ServerConfigError(
                "AXYRON_SERVER_AUTH_MODE must be local, platform, or self_hosted"
            )
        if auth_mode == "local" and is_prod_like:
            raise ServerConfigError("local authentication is forbidden outside development/test")

        database_url = _required(env, "AXYRON_SERVER_DATABASE_URL")
        scheme = database_url.split(":", 1)[0].lower()
        if scheme not in _DB_SCHEMES:
            raise ServerConfigError("AXYRON_SERVER_DATABASE_URL must use sqlite: or postgresql:")
        if scheme == "sqlite" and is_prod_like:
            raise ServerConfigError("SQLite is not allowed for staging/production; use PostgreSQL")
        if scheme == "postgresql" and is_prod_like:
            sslmode = parse_qs(urlsplit(database_url).query).get("sslmode", [])
            if len(sslmode) != 1 or sslmode[0].strip().lower() not in {
                "require", "verify-ca", "verify-full",
            }:
                raise ServerConfigError(
                    "production PostgreSQL URL must set sslmode=require or stronger"
                )

        secret_key = _secret_key(_required(env, "AXYRON_SERVER_SECRET_KEY"))

        public_base_url = _https_url(
            _required(env, "AXYRON_SERVER_PUBLIC_BASE_URL"),
            "AXYRON_SERVER_PUBLIC_BASE_URL",
            allow_http_localhost=not is_prod_like,
        )

        bind_host = env.get("AXYRON_SERVER_BIND_HOST", "127.0.0.1").strip()
        if not bind_host or any(ch.isspace() for ch in bind_host):
            raise ServerConfigError("AXYRON_SERVER_BIND_HOST is invalid")
        if is_prod_like and bind_host not in {"127.0.0.1", "::1"}:
            raise ServerConfigError(
                "the server must bind a loopback address behind the reverse proxy"
            )
        bind_port = _int(env.get("AXYRON_SERVER_PORT"), "AXYRON_SERVER_PORT", 8080, low=1, high=65535)

        trusted = tuple(
            item.strip()
            for item in env.get("AXYRON_SERVER_TRUSTED_PROXIES", "").split(",")
            if item.strip()
        )
        origins = tuple(
            item.strip()
            for item in env.get(
                "AXYRON_SERVER_ALLOWED_ORIGINS", public_base_url
            ).split(",")
            if item.strip()
        )
        for origin in origins:
            _https_url(origin, "AXYRON_SERVER_ALLOWED_ORIGINS", allow_http_localhost=not is_prod_like)
            if origin == "*" or "*" in origin:
                raise ServerConfigError("wildcard CORS origins are forbidden")

        artifact_root = Path(
            env.get("AXYRON_SERVER_ARTIFACT_ROOT", str(Path.home() / ".local/share/axyron-core-server/artifacts"))
        ).expanduser()
        if not artifact_root.is_absolute():
            raise ServerConfigError("AXYRON_SERVER_ARTIFACT_ROOT must be absolute")
        artifact_backend = env.get("AXYRON_SERVER_ARTIFACT_BACKEND", "filesystem").strip().lower()
        if artifact_backend not in {"filesystem", "database"}:
            raise ServerConfigError(
                "AXYRON_SERVER_ARTIFACT_BACKEND must be filesystem or database"
            )

        access_ttl = _int(env.get("AXYRON_SERVER_ACCESS_TOKEN_TTL"), "AXYRON_SERVER_ACCESS_TOKEN_TTL", 900, low=60, high=3600)
        refresh_ttl = _int(env.get("AXYRON_SERVER_REFRESH_TOKEN_TTL"), "AXYRON_SERVER_REFRESH_TOKEN_TTL", 30 * 24 * 3600, low=3600, high=90 * 24 * 3600)
        job_lease = _int(env.get("AXYRON_SERVER_JOB_LEASE_SECONDS"), "AXYRON_SERVER_JOB_LEASE_SECONDS", 120, low=30, high=3600)
        job_timeout = _int(env.get("AXYRON_SERVER_JOB_TIMEOUT_SECONDS"), "AXYRON_SERVER_JOB_TIMEOUT_SECONDS", 180, low=10, high=3600)
        upload_max = _int(env.get("AXYRON_SERVER_UPLOAD_MAX_BYTES"), "AXYRON_SERVER_UPLOAD_MAX_BYTES", 50 * 1024 * 1024, low=1024, high=512 * 1024 * 1024)
        artifact_max = _int(env.get("AXYRON_SERVER_ARTIFACT_MAX_BYTES"), "AXYRON_SERVER_ARTIFACT_MAX_BYTES", 64 * 1024 * 1024, low=1024, high=1024 * 1024 * 1024)
        body_max = _int(env.get("AXYRON_SERVER_REQUEST_BODY_MAX_BYTES"), "AXYRON_SERVER_REQUEST_BODY_MAX_BYTES", 2 * 1024 * 1024, low=1024, high=64 * 1024 * 1024)
        rate = _int(env.get("AXYRON_SERVER_RATE_LIMIT"), "AXYRON_SERVER_RATE_LIMIT", 300, low=1, high=100000)
        auth_rate = _int(env.get("AXYRON_SERVER_AUTH_RATE_LIMIT"), "AXYRON_SERVER_AUTH_RATE_LIMIT", 20, low=1, high=10000)
        db_pool_size = _int(env.get("AXYRON_SERVER_DB_POOL_SIZE"), "AXYRON_SERVER_DB_POOL_SIZE", 10, low=1, high=100)
        entitlement_cache = _int(env.get("AXYRON_SERVER_ENTITLEMENT_CACHE_SECONDS"), "AXYRON_SERVER_ENTITLEMENT_CACHE_SECONDS", 300, low=0, high=86400)
        worker_poll = _float(env.get("AXYRON_SERVER_WORKER_POLL_SECONDS"), "AXYRON_SERVER_WORKER_POLL_SECONDS", 1.0, low=0.05, high=60.0)
        worker_concurrency = _int(env.get("AXYRON_SERVER_WORKER_CONCURRENCY"), "AXYRON_SERVER_WORKER_CONCURRENCY", 1, low=1, high=16)
        worker_memory = _int(env.get("AXYRON_SERVER_WORKER_MEMORY_MB"), "AXYRON_SERVER_WORKER_MEMORY_MB", 1024, low=128, high=32768)
        output_max = _int(env.get("AXYRON_SERVER_MAX_AGENT_OUTPUT_BYTES"), "AXYRON_SERVER_MAX_AGENT_OUTPUT_BYTES", 4 * 1024 * 1024, low=1024, high=64 * 1024 * 1024)

        isolation = env.get("AXYRON_SERVER_ISOLATION_BACKEND", "restricted-process").strip().lower()
        if isolation not in {"restricted-process", "bwrap"}:
            raise ServerConfigError("AXYRON_SERVER_ISOLATION_BACKEND must be restricted-process or bwrap")
        if is_prod_like and isolation != "bwrap":
            raise ServerConfigError(
                "staging/production require a verified sandbox; set "
                "AXYRON_SERVER_ISOLATION_BACKEND=bwrap (bubblewrap must be installed)"
            )

        platform_base_url = env.get("AXYRON_PLATFORM_BASE_URL", "").strip() or None
        platform_token = env.get("AXYRON_PLATFORM_SERVICE_TOKEN", "").strip() or None
        keys_path = env.get("AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS", "").strip() or None
        entitlement_url = env.get("AXYRON_PLATFORM_ENTITLEMENT_URL", "").strip() or None
        if auth_mode == "platform":
            platform_base_url = _https_url(
                platform_base_url or "", "AXYRON_PLATFORM_BASE_URL"
            )
            entitlement_url = _https_url(
                entitlement_url or "", "AXYRON_PLATFORM_ENTITLEMENT_URL"
            )
            if keys_path is None:
                raise ServerConfigError(
                    "AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS is required in platform mode"
                )
        if platform_base_url is not None:
            _https_url(platform_base_url, "AXYRON_PLATFORM_BASE_URL")

        log_level = env.get("AXYRON_SERVER_LOG_LEVEL", "INFO").strip().upper()
        if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ServerConfigError("AXYRON_SERVER_LOG_LEVEL is invalid")

        public_signup = _bool(
            env.get("AXYRON_SERVER_PUBLIC_SIGNUP"),
            "AXYRON_SERVER_PUBLIC_SIGNUP",
            False,
        )
        if public_signup and auth_mode == "platform":
            raise ServerConfigError(
                "AXYRON_SERVER_PUBLIC_SIGNUP is not available in platform auth mode"
            )
        billing_mode = env.get("AXYRON_SERVER_BILLING_MODE", "disabled").strip().lower()
        if billing_mode not in {"disabled", "stripe"}:
            raise ServerConfigError("AXYRON_SERVER_BILLING_MODE must be disabled or stripe")
        stripe_secret_key: str | None = None
        stripe_webhook_secret: str | None = None
        stripe_plans: tuple[StripePlanConfig, ...] = ()
        if billing_mode == "stripe":
            if auth_mode != "self_hosted":
                raise ServerConfigError(
                    "AXYRON_SERVER_BILLING_MODE=stripe requires AXYRON_SERVER_AUTH_MODE=self_hosted"
                )
            stripe_secret_key = _required(env, "AXYRON_STRIPE_SECRET_KEY")
            stripe_webhook_secret = _required(env, "AXYRON_STRIPE_WEBHOOK_SECRET")
            if len(stripe_webhook_secret) < 8:
                raise ServerConfigError("AXYRON_STRIPE_WEBHOOK_SECRET is too short")
            stripe_plans = _stripe_plan_configs(_required(env, "AXYRON_STRIPE_PLANS_JSON"))

        return cls(
            environment=environment,
            auth_mode=auth_mode,
            database_url=database_url,
            secret_key=secret_key,
            public_base_url=public_base_url,
            bind_host=bind_host,
            bind_port=bind_port,
            trusted_proxies=trusted,
            allowed_origins=origins,
            artifact_root=artifact_root,
            artifact_backend=artifact_backend,
            access_token_ttl_seconds=access_ttl,
            refresh_token_ttl_seconds=refresh_ttl,
            job_lease_seconds=job_lease,
            job_timeout_seconds=job_timeout,
            upload_max_bytes=upload_max,
            artifact_max_bytes=artifact_max,
            request_body_max_bytes=body_max,
            rate_limit_per_minute=rate,
            auth_rate_limit_per_minute=auth_rate,
            platform_base_url=platform_base_url,
            platform_service_token=platform_token,
            entitlement_public_keys_path=keys_path,
            entitlement_url=entitlement_url,
            entitlement_cache_seconds=entitlement_cache,
            require_nonroot_worker=_bool(
                env.get("AXYRON_SERVER_REQUIRE_NONROOT_WORKER"),
                "AXYRON_SERVER_REQUIRE_NONROOT_WORKER",
                is_prod_like,
            ),
            worker_poll_seconds=worker_poll,
            worker_concurrency=worker_concurrency,
            worker_memory_mb=worker_memory,
            isolation_backend=isolation,
            max_agent_output_bytes=output_max,
            log_level=log_level,
            cookie_secure=_bool(
                env.get("AXYRON_SERVER_COOKIE_SECURE"),
                "AXYRON_SERVER_COOKIE_SECURE",
                True,
            ),
            db_pool_size=db_pool_size,
            public_signup=public_signup,
            billing_mode=billing_mode,
            stripe_secret_key=stripe_secret_key,
            stripe_webhook_secret=stripe_webhook_secret,
            stripe_plans=stripe_plans,
        )


def is_valid_email(value: str) -> bool:
    return isinstance(value, str) and bool(_EMAIL_RE.fullmatch(value.strip()))


def valid_environment_name(value: str) -> bool:
    return isinstance(value, str) and bool(_ENV_RE.fullmatch(value))
