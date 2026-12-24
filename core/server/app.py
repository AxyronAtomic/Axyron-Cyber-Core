"""Versioned HTTP API for the Cyber Core server control plane.

The API process never executes a tool. It authenticates requests, resolves an
immutable tenant context, validates entitlements and quotas, and persists a
durable job for a separate worker.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any

from core.server import __version__
from core.server.audit import AuditService
from core.server.auth import AuthError, AuthService, Principal, SessionTokens
from core.server.billing import BillingError, BillingService
from core.server.catalog import (
    CatalogError,
    list_agents,
    list_tools,
    resolve_execution,
    show_agent,
)
from core.server.config import ServerSettings
from core.server.db import Database, DatabaseUnavailable
from core.server.entitlements import (
    Entitlement,
    EntitlementError,
    EntitlementService,
    SubscriptionRequired,
)
from core.server.http import HTTPError, Request, Response, Router, parse_cookies
from core.server.logging import configure_logging, log_event
from core.server.plans import PlanError, describe_plan
from core.server.platform import PlatformError, PlatformServiceClient
from core.server.security import (
    SlidingWindowLimiter,
    constant_time_equal,
    security_headers,
    token_digest,
)
from core.server.storage import DownloadCapability, StorageError, artifact_store_for, safe_filename
from core.server.store import QuotaExceeded, Store, StoreError
from core.server.web import render_asset, render_index

ACCESS_COOKIE = "axyron_access"
REFRESH_COOKIE = "axyron_refresh"
CSRF_COOKIE = "axyron_csrf"
CSRF_HEADER = "x-csrf-token"
_IDEMPOTENCY_RE = None  # validated inline
_MAX_PARAMS_BYTES = 32 * 1024


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _require_str(value: Any, name: str, *, low: int = 1, high: int = 300) -> str:
    if not isinstance(value, str) or not (low <= len(value.strip()) <= high):
        raise HTTPError(400, "invalid-field", f"{name} must be a string of {low}-{high} characters")
    return value.strip()


def _safe_target(value: Any) -> str:
    text = _require_str(value, "target", low=1, high=300)
    from pathlib import PurePosixPath

    pure = PurePosixPath(text.replace("\\", "/"))
    if pure.is_absolute() or any(part == ".." for part in pure.parts):
        raise HTTPError(400, "invalid-target", "target must stay inside the uploaded project")
    if any(part.startswith(".") and part not in {".", ".."} for part in pure.parts):
        raise HTTPError(400, "invalid-target", "target must not reference hidden control paths")
    return str(pure)


def _public_artifact(row: dict[str, Any]) -> dict[str, Any]:
    item = dict(row)
    item.pop("storage_key", None)
    return item


def _public_job(job: dict[str, Any]) -> dict[str, Any]:
    item = dict(job)
    item.pop("params_json", None)
    return item


def _cookie(name: str, value: str, *, path: str, http_only: bool,
            max_age: int | None, secure: bool) -> str:
    parts = [f"{name}={value}", f"Path={path}", "SameSite=Strict"]
    if http_only:
        parts.append("HttpOnly")
    if secure:
        parts.append("Secure")
    if max_age is not None:
        parts.append(f"Max-Age={max_age}")
    return "; ".join(parts)


def _session_cookies(tokens: SessionTokens, settings: ServerSettings) -> list[str]:
    return [
        _cookie(ACCESS_COOKIE, tokens.access_token, path="/api/v1", http_only=True,
                max_age=tokens.expires_in, secure=settings.cookie_secure),
        _cookie(REFRESH_COOKIE, tokens.refresh_token, path="/api/v1/auth", http_only=True,
                max_age=settings.refresh_token_ttl_seconds, secure=settings.cookie_secure),
        # Path "/" is required so the single-page panel can read the double-submit
        # token. The cookie is not a credential: access/refresh stay HttpOnly.
        _cookie(CSRF_COOKIE, tokens.csrf_token, path="/", http_only=False,
                max_age=settings.refresh_token_ttl_seconds, secure=settings.cookie_secure),
    ]


def _clear_cookies(settings: ServerSettings) -> list[str]:
    return [
        _cookie(name, "", path=path, http_only=http_only, max_age=0, secure=settings.cookie_secure)
        for name, path, http_only in (
            (ACCESS_COOKIE, "/api/v1", True),
            (REFRESH_COOKIE, "/api/v1/auth", True),
            (CSRF_COOKIE, "/", False),
        )
    ]


def _token_payload(tokens: SessionTokens, account: dict[str, Any]) -> dict[str, Any]:
    return {
        "account": account,
        "access_token": tokens.access_token,
        "refresh_token": tokens.refresh_token,
        "csrf_token": tokens.csrf_token,
        "token_type": "Bearer",
        "expires_in": tokens.expires_in,
        "session_id": tokens.session_id,
        "device_id": tokens.device_id,
    }


def _request_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class ServerApp:
    """Application container plus request handlers.

    ``database`` may be injected by tests; production always uses the URL from
    the strict environment configuration.
    """

    def __init__(self, settings: ServerSettings, *, database: Database | None = None,
                 platform: PlatformServiceClient | None = None,
                 clock=None) -> None:
        self.settings = settings
        self.logger = configure_logging(settings.log_level)
        self.db = database or Database(
            settings.database_url, pool_size=settings.db_pool_size
        )
        if database is None:
            self.db.migrate()
        self.platform = platform
        if (self.platform is None and settings.auth_mode == "platform"
                and settings.platform_base_url):
            self.platform = PlatformServiceClient(
                settings.platform_base_url,
                service_token=settings.platform_service_token,
                entitlement_url=settings.entitlement_url,
            )
        if settings.auth_mode == "self_hosted" and self.platform is not None:
            raise EntitlementError("self-hosted mode cannot use a platform client")
        self.auth = AuthService(self.db, settings, platform=self.platform)
        self.entitlements = EntitlementService(
            self.db,
            keys_path=settings.entitlement_public_keys_path,
            platform_client=self.platform,
            clock=clock,
            self_hosted=settings.auth_mode == "self_hosted",
        )
        self.store = Store(self.db)
        self.audit = AuditService(self.db)
        self.artifacts = artifact_store_for(settings, self.db)
        self.downloads = DownloadCapability(settings.secret_key)
        self.billing = BillingService(settings, self.db, self.entitlements)
        self.limiter = SlidingWindowLimiter(default_limit=settings.rate_limit_per_minute)
        self.auth_limiter = SlidingWindowLimiter(default_limit=settings.auth_rate_limit_per_minute)
        from core.server.mcp_api import McpApi

        self.mcp = McpApi(self)
        self.router = Router()
        self._register_routes()

    def _register_routes(self) -> None:
        add = self.router.add
        add("GET", "/", self.web_index, auth=False)
        add("GET", "/index.html", self.web_index, auth=False)
        add("GET", "/assets/{name}", self.web_asset, auth=False)
        add("GET", "/api/v1/health/live", self.health_live, auth=False)
        add("GET", "/api/v1/health/ready", self.health_ready, auth=False)
        add("GET", "/api/v1/public/info", self.public_info, auth=False)
        add("GET", "/api/v1/auth/methods", self.auth_methods, auth=False)
        add("POST", "/api/v1/auth/register", self.auth_register, auth=False)
        add("POST", "/api/v1/auth/login", self.auth_login, auth=False)
        add("POST", "/api/v1/auth/platform", self.auth_platform, auth=False)
        add("POST", "/api/v1/auth/refresh", self.auth_refresh, auth=False)
        add("POST", "/api/v1/auth/logout", self.auth_logout, auth=False)
        add("POST", "/api/v1/billing/checkout", self.billing_checkout, auth=True)
        add("POST", "/api/v1/billing/webhook", self.billing_webhook, auth=False)
        add("GET", "/api/v1/downloads/{token}", self.download_with_token, auth=False)
        add("GET", "/api/v1/me", self.me)
        add("GET", "/api/v1/usage", self.usage)
        add("GET", "/api/v1/plans", self.plans)
        add("GET", "/api/v1/agents", self.agents)
        add("GET", "/api/v1/agents/{agent_id}", self.agent_show)
        add("GET", "/api/v1/tools", self.tools)
        add("POST", "/api/v1/jobs", self.job_create)
        add("GET", "/api/v1/jobs", self.job_list)
        add("GET", "/api/v1/jobs/{job_id}", self.job_show)
        add("GET", "/api/v1/jobs/{job_id}/events", self.job_events)
        add("POST", "/api/v1/jobs/{job_id}/cancel", self.job_cancel)
        add("GET", "/api/v1/jobs/{job_id}/artifacts", self.job_artifacts)
        add("GET", "/api/v1/approvals", self.approval_list)
        add("GET", "/api/v1/approvals/{approval_id}", self.approval_show)
        add("POST", "/api/v1/approvals/{approval_id}/decision", self.approval_decide)
        add("POST", "/api/v1/artifacts", self.artifact_upload)
        add("GET", "/api/v1/artifacts", self.artifact_list)
        add("GET", "/api/v1/artifacts/{artifact_id}", self.artifact_show)
        add("GET", "/api/v1/artifacts/{artifact_id}/download", self.artifact_download)
        add("POST", "/api/v1/artifacts/{artifact_id}/download-token", self.artifact_download_token)
        add("GET", "/api/v1/devices", self.device_list)
        add("DELETE", "/api/v1/devices/{device_id}", self.device_revoke)
        add("GET", "/api/v1/sessions", self.session_list)
        add("DELETE", "/api/v1/sessions/{session_id}", self.session_revoke)
        add("GET", "/api/v1/audit", self.audit_list)
        add("POST", "/mcp", self.mcp_post, auth=True)


    # -- dispatch -------------------------------------------------------
    def handle(self, request: Request) -> Response:
        started = time.monotonic()
        request.cookies = parse_cookies(request.headers.get("cookie", ""))
        if not request.request_id:
            request.request_id = secrets.token_hex(8)
        try:
            route, params = self.router.resolve(request.method, request.path)
            request.params = params
            if route.auth:
                request.principal = self._authenticate(request)
                self._enforce_csrf(request)
            if not self._rate_limit_allowed(request, route):
                raise HTTPError(429, "rate-limit-exceeded")
            response = route.handler(request)
        except Exception as exc:  # noqa: BLE001 - mapped to a safe response
            response = self._error_response(exc, request)
        self._finalise(request, response, started)
        return response

    def preflight(self, request: Request) -> Response:
        origin = request.headers.get("origin", "")
        if origin not in self.settings.allowed_origins:
            response = Response.json({"error": {"code": "origin-not-allowed"}}, status=403)
            self._finalise(request, response, time.monotonic())
            return response
        response = Response.empty(status=204)
        self._finalise(request, response, time.monotonic())
        return response

    def _authenticate(self, request: Request) -> Principal:
        header = request.headers.get("authorization", "")
        if header:
            scheme, _, token = header.partition(" ")
            if scheme.lower() != "bearer" or not token.strip():
                raise HTTPError(401, "authentication-required")
            try:
                return self.auth.authenticate_access(token.strip())
            except AuthError as exc:
                raise HTTPError(exc.status, exc.code) from None
        cookie = request.cookies.get(ACCESS_COOKIE)
        if cookie:
            try:
                principal = self.auth.authenticate_access(cookie)
            except AuthError as exc:
                raise HTTPError(exc.status, exc.code) from None
            return replace(principal, auth_source="cookie")
        raise HTTPError(401, "authentication-required")

    def _enforce_csrf(self, request: Request) -> None:
        principal = request.principal
        if principal is None or principal.auth_source != "cookie":
            return
        if request.method in {"GET", "HEAD", "OPTIONS"}:
            return
        header = request.headers.get(CSRF_HEADER, "")
        cookie = request.cookies.get(CSRF_COOKIE, "")
        if (not header or not cookie or not constant_time_equal(header, cookie)
                or not constant_time_equal(token_digest(header), principal.csrf_hash)):
            raise HTTPError(403, "csrf-token-invalid")

    def _rate_limit_allowed(self, request: Request, route: Any) -> bool:
        ip = self._client_ip(request)
        if route.name in {
            "POST /api/v1/auth/login", "POST /api/v1/auth/platform",
            "POST /api/v1/auth/register", "POST /api/v1/auth/refresh",
        }:
            return self.auth_limiter.allow(f"ip:{ip}")
        if route.name in {"GET /api/v1/health/live", "GET /api/v1/health/ready"}:
            return True
        if request.principal is not None:
            principal = request.principal
            return self.limiter.allow(f"principal:{principal.tenant_id}:{principal.user_id}")
        return self.limiter.allow(f"ip:{ip}")

    def _client_ip(self, request: Request) -> str:
        remote = request.remote_ip or "unknown"
        if remote in self.settings.trusted_proxies:
            forwarded = request.headers.get("x-forwarded-for", "")
            candidate = forwarded.split(",", 1)[0].strip()
            if candidate and len(candidate) <= 64:
                return candidate
        return remote[:64]

    def _error_response(self, exc: Exception, request: Request) -> Response:
        if isinstance(exc, HTTPError):
            payload: dict[str, Any] = {"code": exc.code, "message": exc.message}
            if exc.details is not None:
                payload["details"] = exc.details
            return Response.json({"error": payload}, status=exc.status)
        if isinstance(exc, AuthError):
            return Response.json({"error": {"code": exc.code}}, status=exc.status)
        if isinstance(exc, QuotaExceeded):
            return Response.json({"error": {
                "code": exc.code, "details": {"reset_at": exc.reset_at},
            }}, status=429)
        if isinstance(exc, StoreError):
            return Response.json({"error": {
                "code": exc.code, "details": exc.detail,
            }}, status=exc.status)
        if isinstance(exc, CatalogError):
            return Response.json({"error": {"code": exc.code}}, status=exc.status)
        if isinstance(exc, SubscriptionRequired):
            return Response.json({"error": {
                "code": "active-paid-subscription-required",
            }}, status=402)
        if isinstance(exc, BillingError):
            return Response.json({"error": {"code": exc.code}}, status=exc.status)
        if isinstance(exc, EntitlementError):
            return Response.json({"error": {"code": "entitlement-unavailable"}}, status=503)
        if isinstance(exc, PlatformError):
            return Response.json({"error": {"code": "platform-unavailable"}}, status=503)
        if isinstance(exc, PlanError):
            return Response.json({"error": {"code": "plan-not-allowed"}}, status=403)
        if isinstance(exc, StorageError):
            return Response.json({"error": {
                "code": "storage-policy-violation", "message": str(exc),
            }}, status=400)
        if isinstance(exc, DatabaseUnavailable):
            log_event(self.logger, 40, "database-unavailable",
                      request_id=request.request_id, method=request.method,
                      path=request.path,
                      error_type=type(exc.__cause__).__name__ if exc.__cause__ else type(exc).__name__)
            return Response.json({"error": {"code": "service-unavailable"}}, status=503)
        if isinstance(exc, ValueError):
            return Response.json({"error": {
                "code": "invalid-request", "message": str(exc)[:200],
            }}, status=400)
        log_event(self.logger, 40, "unhandled-request-error", request_id=request.request_id,
                  method=request.method, path=request.path, error_type=type(exc).__name__)
        return Response.json({"error": {"code": "internal-error"}}, status=500)

    def _finalise(self, request: Request, response: Response, started: float) -> None:
        for name, value in security_headers(production=self.settings.production).items():
            response.headers.setdefault(name, value)
        response.headers.setdefault("X-Request-Id", request.request_id)
        response.headers.setdefault("Cache-Control", "no-store")
        origin = request.headers.get("origin", "")
        if origin and origin in self.settings.allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Vary"] = "Origin"
            if request.method == "OPTIONS":
                response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
                response.headers["Access-Control-Allow-Headers"] = (
                    "Authorization, Content-Type, X-CSRF-Token, X-Idempotency-Key, X-File-Name"
                )
                response.headers["Access-Control-Max-Age"] = "600"
        principal = request.principal
        log_event(
            self.logger, 20, "request",
            request_id=request.request_id, method=request.method, path=request.path,
            status=response.status, duration_ms=round((time.monotonic() - started) * 1000, 2),
            tenant_id=getattr(principal, "tenant_id", None),
            user_id=getattr(principal, "user_id", None),
        )


    # -- health ---------------------------------------------------------
    def web_index(self, request: Request) -> Response:
        return render_index()

    def web_asset(self, request: Request) -> Response:
        return render_asset(request.params["name"])

    def health_live(self, request: Request) -> Response:
        return Response.json({"status": "live", "version": __version__})

    def health_ready(self, request: Request) -> Response:
        reasons: list[str] = []
        try:
            if self.db.schema_version() is None:
                reasons.append("migrations-not-applied")
        except Exception:  # noqa: BLE001 - readiness must never raise
            reasons.append("database-unavailable")
        artifact_reason = self.artifacts.check_ready()
        if artifact_reason:
            reasons.append(artifact_reason)
        if self.settings.auth_mode == "platform" and not self.entitlements.has_trust_anchors:
            reasons.append("entitlement-trust-anchors-missing")
        status = 200 if not reasons else 503
        return Response.json({
            "status": "ready" if not reasons else "not_ready",
            "version": __version__, "reasons": reasons,
        }, status=status)

    # -- guards and helpers ---------------------------------------------
    def _entitlement(self, principal: Principal) -> Entitlement:
        try:
            return self.entitlements.get(principal.tenant_id)
        except SubscriptionRequired:
            raise HTTPError(402, "active-paid-subscription-required") from None
        except PlatformError:
            raise HTTPError(503, "platform-unavailable") from None
        except EntitlementError:
            raise HTTPError(503, "entitlement-unavailable") from None

    def _audit(self, principal: Principal, *, action: str, resource: str,
               decision: str, reason: str, job_id: str | None = None,
               request: Request | None = None) -> None:
        self.audit.append(
            tenant_id=principal.tenant_id, actor_user_id=principal.user_id,
            actor_type="user", action=action, resource=resource, decision=decision,
            reason=reason, job_id=job_id,
            correlation_id=(request.request_id if request else None),
            ip=(self._client_ip(request) if request else None),
        )

    def _session_response(self, tokens: SessionTokens, account: dict[str, Any],
                          *, status: int = 200) -> Response:
        response = Response.json(_token_payload(tokens, account), status=status)
        response.cookies = _session_cookies(tokens, self.settings)
        return response

    @staticmethod
    def _plan_summary(entitlement: Entitlement) -> dict[str, Any]:
        return {
            "plan_id": entitlement.plan_id,
            "status": entitlement.status,
            "period_start": datetime.fromtimestamp(entitlement.period_start, tz=timezone.utc).isoformat(),
            "period_end": datetime.fromtimestamp(entitlement.period_end, tz=timezone.utc).isoformat(),
            "limits": entitlement.limits,
            "tool_access": entitlement.tool_access,
            "agents": list(entitlement.agents),
        }

    # -- authentication -------------------------------------------------
    def auth_methods(self, request: Request) -> Response:
        methods = self.auth.methods
        return Response.json({
            "local": methods["local"],
            "platform": methods["platform"],
            "signup": self.settings.public_signup,
        })

    def public_info(self, request: Request) -> Response:
        methods = self.auth.methods
        return Response.json({
            "product": "Cyber Core",
            "version": __version__,
            "auth": {
                "local": methods["local"],
                "platform": methods["platform"],
                "signup": self.settings.public_signup,
            },
            "billing": {
                "enabled": self.billing.enabled,
                "provider": "stripe" if self.billing.enabled else None,
            },
            "plans": self.billing.public_plans(),
        })

    def auth_register(self, request: Request) -> Response:
        body = request.json_object(
            allowed={"email", "password", "display_name", "organization_name"},
            required={"email", "password", "display_name", "organization_name"},
        )
        email = _require_str(body["email"], "email", high=254)
        display_name = _require_str(body["display_name"], "display_name", high=120)
        organization_name = _require_str(body["organization_name"], "organization_name", low=2, high=120)
        password = body["password"]
        if not isinstance(password, str):
            raise HTTPError(400, "invalid-field", "password must be a string")
        tokens, account = self.auth.register_public(
            email=email, password=password, display_name=display_name,
            organization_name=organization_name,
            device_name="Panel web de Cyber Core", platform="other",
            ip=self._client_ip(request), user_agent=request.headers.get("user-agent"),
        )
        self.audit.append(
            tenant_id=account["tenant_id"], actor_user_id=account["user_id"],
            actor_type="user", action="auth.register",
            resource=f"tenant:{account['tenant_id']}", decision="allow",
            reason="public-signup", correlation_id=request.request_id,
            ip=self._client_ip(request),
        )
        return self._session_response(tokens, account, status=201)

    def auth_login(self, request: Request) -> Response:
        body = request.json_object(
            allowed={"email", "password", "device_name", "platform", "device_id"},
            required={"email", "password", "device_name", "platform"},
        )
        tokens, account = self.auth.login(
            email=body["email"], password=body["password"],
            device_name=body["device_name"], platform=body["platform"],
            ip=self._client_ip(request), user_agent=request.headers.get("user-agent"),
            device_id=body.get("device_id"),
        )
        self.audit.append(
            tenant_id=account["tenant_id"], actor_user_id=account["user_id"],
            actor_type="user", action="auth.login",
            resource=f"device:{account['device_id']}", decision="allow",
            reason="local-credentials", correlation_id=request.request_id,
            ip=self._client_ip(request),
        )
        return self._session_response(tokens, account)

    def auth_platform(self, request: Request) -> Response:
        body = request.json_object(
            allowed={"platform_token", "device_name", "platform", "device_id"},
            required={"platform_token", "device_name", "platform"},
        )
        tokens, account = self.auth.login_platform(
            platform_token=body["platform_token"], device_name=body["device_name"],
            platform=body["platform"], ip=self._client_ip(request),
            user_agent=request.headers.get("user-agent"), device_id=body.get("device_id"),
        )
        self.audit.append(
            tenant_id=account["tenant_id"], actor_user_id=account["user_id"],
            actor_type="user", action="auth.login",
            resource=f"device:{account['device_id']}", decision="allow",
            reason="platform-session", correlation_id=request.request_id,
            ip=self._client_ip(request),
        )
        return self._session_response(tokens, account)

    def auth_refresh(self, request: Request) -> Response:
        body: dict[str, Any] = {}
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if request.body:
            body = request.json_object(allowed={"refresh_token"})
        else:
            if content_type not in {"", "application/json"}:
                raise HTTPError(415, "unsupported-media-type")
        if body.get("refresh_token"):
            tokens, account = self.auth.refresh(_require_str(body["refresh_token"], "refresh_token", high=200))
        else:
            cookie_token = request.cookies.get(REFRESH_COOKIE)
            if not cookie_token:
                raise HTTPError(401, "refresh-token-required")
            csrf_cookie = request.cookies.get(CSRF_COOKIE, "")
            csrf_header = request.headers.get(CSRF_HEADER, "")
            if (not csrf_cookie or not csrf_header
                    or not constant_time_equal(csrf_cookie, csrf_header)):
                raise HTTPError(403, "csrf-token-invalid")
            tokens, account = self.auth.refresh(cookie_token, csrf_token=csrf_header)
        return self._session_response(tokens, account)

    def auth_logout(self, request: Request) -> Response:
        revoked = False
        principal: Principal | None = None
        try:
            principal = self._authenticate(request)
        except HTTPError:
            principal = None
        if principal is not None:
            if principal.auth_source == "cookie":
                csrf_cookie = request.cookies.get(CSRF_COOKIE, "")
                csrf_header = request.headers.get(CSRF_HEADER, "")
                if (not csrf_cookie or not csrf_header
                        or not constant_time_equal(csrf_cookie, csrf_header)):
                    raise HTTPError(403, "csrf-token-invalid")
            revoked = self.auth.logout(session_id=principal.session_id,
                                       tenant_id=principal.tenant_id)
        else:
            body_token = None
            if request.body:
                body_token = request.json_object(allowed={"refresh_token"}).get("refresh_token")
            refresh = body_token or request.cookies.get(REFRESH_COOKIE)
            if refresh:
                revoked = self.auth.logout(refresh_token=refresh)
        if principal is not None:
            self._audit(principal, action="auth.logout",
                        resource=f"session:{principal.session_id}", decision="allow",
                        reason="user-request", request=request)
        response = Response.json({"ok": True, "revoked": revoked})
        response.cookies = _clear_cookies(self.settings)
        return response


    def billing_checkout(self, request: Request) -> Response:
        principal: Principal = request.principal
        body = request.json_object(allowed={"plan_id"}, required={"plan_id"})
        plan_id = _require_str(body["plan_id"], "plan_id", high=64)
        checkout = self.billing.create_checkout(
            tenant_id=principal.tenant_id, email=principal.email, plan_id=plan_id,
        )
        self._audit(principal, action="billing.checkout",
                    resource=f"plan:{plan_id}", decision="allow",
                    reason="checkout-session-created", request=request)
        return Response.json(checkout)

    def billing_webhook(self, request: Request) -> Response:
        result = self.billing.handle_webhook(
            request.body, request.headers.get("stripe-signature", ""),
        )
        return Response.json(result)

    # -- account, plan and catalog --------------------------------------
    def me(self, request: Request) -> Response:
        principal: Principal = request.principal
        tenant = self.db.query_one(
            "SELECT id,name,status,created_at FROM tenants WHERE id=?", (principal.tenant_id,))
        entitlement: Entitlement | None = None
        try:
            entitlement = self.entitlements.get(principal.tenant_id)
        except (SubscriptionRequired, EntitlementError, PlatformError):
            entitlement = None
        payload: dict[str, Any] = {
            "account": self.auth.account(principal),
            "tenant": dict(tenant) if tenant else {"id": principal.tenant_id},
            "subscription": None,
            "subscription_required": entitlement is None,
            "quota": None,
        }
        if entitlement is not None:
            payload["subscription"] = self._plan_summary(entitlement)
            payload["quota"] = self.store.usage_snapshot(principal.tenant_id, entitlement)
        return Response.json(payload)

    def usage(self, request: Request) -> Response:
        principal: Principal = request.principal
        entitlement = self._entitlement(principal)
        snapshot = self.store.usage_snapshot(principal.tenant_id, entitlement)
        snapshot["subscription"] = self._plan_summary(entitlement)
        return Response.json(snapshot)

    def plans(self, request: Request) -> Response:
        from core.server.plans import PAID_PLAN_IDS

        return Response.json({
            "plans": [describe_plan(plan_id) for plan_id in PAID_PLAN_IDS],
            "note": "initial implementation defaults; Platform remains authoritative",
        })

    def agents(self, request: Request) -> Response:
        principal: Principal = request.principal
        entitlement = self._entitlement(principal)
        domain = request.query_str("domain", None, max_length=64)
        return Response.json({
            "plan_id": entitlement.plan_id,
            "agents": list_agents(entitlement, domain=domain),
        })

    def agent_show(self, request: Request) -> Response:
        principal: Principal = request.principal
        entitlement = self._entitlement(principal)
        return Response.json(show_agent(entitlement, request.params["agent_id"]))

    def tools(self, request: Request) -> Response:
        principal: Principal = request.principal
        entitlement = self._entitlement(principal)
        return Response.json({
            "plan_id": entitlement.plan_id,
            "tool_access": entitlement.tool_access,
            "tools": list_tools(entitlement),
        })


    # -- jobs -----------------------------------------------------------
    def job_create(self, request: Request) -> Response:
        principal: Principal = request.principal
        body = request.json_object(
            allowed={"agent_id", "skill_id", "mode", "target", "params",
                     "input_artifact_id", "idempotency_key"},
            required={"agent_id", "mode", "target", "idempotency_key", "input_artifact_id"},
        )
        job, created, execution = self._admit_job(
            principal,
            agent_id=body["agent_id"], skill_id=body.get("skill_id"), mode=body["mode"],
            target=body["target"], params=body.get("params", {}),
            input_artifact_id=body["input_artifact_id"],
            idempotency_key=body["idempotency_key"], request=request,
        )
        return Response.json({
            "job": _public_job(job),
            "created": created,
            "execution": {
                "agent_id": execution.agent_id, "skill_id": execution.skill_id,
                "tools": list(execution.tools),
                "timeout_seconds": execution.timeout_seconds,
            },
        }, status=201 if created else 200)

    def _admit_job(self, principal: Principal, *, agent_id: Any, skill_id: Any,
                   mode: Any, target: Any, params: Any, input_artifact_id: Any,
                   idempotency_key: Any, request: Request | None = None
                   ) -> tuple[dict[str, Any], bool, Any]:
        """Shared admission path for the REST handler and the MCP endpoint."""
        entitlement = self._entitlement(principal)
        agent_id = _require_str(agent_id, "agent_id", high=120)
        mode = _require_str(mode, "mode", high=32)
        target = _safe_target(target)
        idempotency_key = _require_str(idempotency_key, "idempotency_key", low=8, high=200)
        if skill_id is not None:
            skill_id = _require_str(skill_id, "skill_id", high=160)
        if not isinstance(params, dict):
            raise HTTPError(400, "invalid-field", "params must be an object")
        if len(json.dumps(params, default=str)) > _MAX_PARAMS_BYTES:
            raise HTTPError(400, "params-too-large")
        input_artifact_id = _require_str(input_artifact_id, "input_artifact_id", high=80)
        artifact = self.store.get_artifact(principal.tenant_id, input_artifact_id)
        if artifact is None or artifact["kind"] != "project":
            raise HTTPError(404, "project-artifact-not-found")
        execution = resolve_execution(
            entitlement, agent_id=agent_id, skill_id=skill_id, mode=mode)
        from core.catalog.tool_policy import tool_risk

        approval_required = any(tool_risk(tool) != "read_only" for tool in execution.tools)
        request_hash = _request_hash({
            "agent_id": agent_id, "skill_id": execution.skill_id, "mode": mode,
            "target": target, "params": params, "input_artifact_id": input_artifact_id,
        })
        job, created = self.store.admit_job(
            tenant_id=principal.tenant_id, user_id=principal.user_id,
            entitlement=entitlement, agent_id=agent_id, skill_id=execution.skill_id,
            mode=mode, target=target, params=params,
            input_artifact_id=input_artifact_id, idempotency_key=idempotency_key,
            request_hash=request_hash, approval_required=approval_required,
        )
        if created:
            self._audit(principal, action="job.submit",
                        resource=f"agent:{agent_id}:{target}", decision="allow",
                        reason="entitlement-and-policy-admitted", job_id=job["id"],
                        request=request)
        return job, created, execution

    def job_list(self, request: Request) -> Response:
        principal: Principal = request.principal
        status = request.query_str("status")
        if status is not None and status not in {
            "pending_approval", "queued", "running", "succeeded", "failed", "cancelled",
        }:
            raise HTTPError(400, "invalid-status")
        jobs = self.store.list_jobs(
            principal.tenant_id,
            user_id=None if principal.is_admin else principal.user_id,
            limit=request.query_int("limit", 50, low=1, high=200),
            offset=request.query_int("offset", 0, low=0, high=1_000_000),
            status=status,
        )
        return Response.json({"jobs": [_public_job(job) for job in jobs]})

    def _job_or_404(self, principal: Principal, job_id: str) -> dict[str, Any]:
        job = self.store.get_job(principal.tenant_id, job_id)
        if job is None:
            raise HTTPError(404, "job-not-found")
        if not principal.is_admin and job["user_id"] != principal.user_id:
            raise HTTPError(404, "job-not-found")
        return job

    def job_show(self, request: Request) -> Response:
        principal: Principal = request.principal
        job = self._job_or_404(principal, request.params["job_id"])
        return Response.json({
            "job": _public_job(job),
            "events": self.store.job_events(principal.tenant_id, job["id"]),
            "artifacts": [_public_artifact(item) for item in
                          self.store.list_artifacts(principal.tenant_id, job_id=job["id"])],
        })

    def job_events(self, request: Request) -> Response:
        principal: Principal = request.principal
        job = self._job_or_404(principal, request.params["job_id"])
        return Response.json({"events": self.store.job_events(principal.tenant_id, job["id"])})

    def job_cancel(self, request: Request) -> Response:
        principal: Principal = request.principal
        job = self._job_or_404(principal, request.params["job_id"])
        updated = self.store.request_cancel(
            principal.tenant_id, "*" if principal.is_admin else principal.user_id, job["id"])
        self._audit(principal, action="job.cancel", resource=f"job:{job['id']}",
                    decision="allow", reason=f"state:{updated['status']}",
                    job_id=job["id"], request=request)
        return Response.json({"job": _public_job(updated)})

    def job_artifacts(self, request: Request) -> Response:
        principal: Principal = request.principal
        job = self._job_or_404(principal, request.params["job_id"])
        return Response.json({"artifacts": [
            _public_artifact(item)
            for item in self.store.list_artifacts(principal.tenant_id, job_id=job["id"])
        ]})


    # -- approvals ------------------------------------------------------
    def approval_list(self, request: Request) -> Response:
        principal: Principal = request.principal
        status = request.query_str("status")
        if status is not None and status not in {
            "pending", "approved", "rejected", "expired", "consumed",
        }:
            raise HTTPError(400, "invalid-status")
        return Response.json({"approvals": self.store.list_approvals(
            principal.tenant_id, status=status,
            limit=request.query_int("limit", 50, low=1, high=200),
            offset=request.query_int("offset", 0, low=0, high=1_000_000),
        )})

    def approval_show(self, request: Request) -> Response:
        principal: Principal = request.principal
        approval = self.store.get_approval(principal.tenant_id, request.params["approval_id"])
        if approval is None:
            raise HTTPError(404, "approval-not-found")
        return Response.json({"approval": approval})

    def approval_decide(self, request: Request) -> Response:
        principal: Principal = request.principal
        body = request.json_object(
            allowed={"approved", "reason"}, required={"approved", "reason"})
        if not isinstance(body["approved"], bool):
            raise HTTPError(400, "invalid-field", "approved must be a boolean")
        approval = self.store.decide_approval(
            tenant_id=principal.tenant_id, approver_id=principal.user_id,
            approval_id=request.params["approval_id"], approved=body["approved"],
            reason=body["reason"],
        )
        self._audit(principal, action="approval.decide",
                    resource=f"approval:{approval['id']}",
                    decision="allow" if body["approved"] else "deny",
                    reason=str(approval.get("reason") or "")[:200],
                    job_id=approval.get("job_id"), request=request)
        return Response.json({"approval": approval})

    # -- artifacts ------------------------------------------------------
    def artifact_upload(self, request: Request) -> Response:
        principal: Principal = request.principal
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type not in {"application/octet-stream", "application/zip",
                                "application/gzip", "application/x-tar", ""}:
            raise HTTPError(415, "unsupported-media-type", "upload a zip or tar.gz archive")
        filename = safe_filename(request.headers.get("x-file-name", ""), fallback="project.zip")
        artifact = self._store_project_artifact(
            principal, data=request.body, filename=filename,
            media_type=content_type or "application/octet-stream", request=request)
        return Response.json({"artifact": _public_artifact(artifact or {})}, status=201)

    def _store_project_artifact(self, principal: Principal, *, data: bytes,
                                filename: str, media_type: str,
                                request: Request | None = None) -> dict[str, Any]:
        """Shared project-artifact ingest path for REST and MCP uploads."""
        if not data:
            raise HTTPError(400, "empty-upload")
        if len(data) > self.settings.upload_max_bytes:
            raise HTTPError(413, "upload-too-large")
        entitlement = self._entitlement(principal)
        used = self.store.storage_used(principal.tenant_id)
        if used + len(data) > entitlement.limits["artifact_storage_bytes"]:
            raise HTTPError(429, "artifact-storage-quota-exceeded")
        stored = self.artifacts.save_bytes(
            principal.tenant_id, data, max_bytes=self.settings.upload_max_bytes)
        workspace = self.artifacts.create_workspace(f"upload-{secrets.token_hex(12)}")
        try:
            self.artifacts.extract_archive(
                principal.tenant_id, stored.storage_key, workspace,
                max_bytes=self.settings.upload_max_bytes)
        except StorageError as exc:
            self.artifacts.delete(principal.tenant_id, stored.storage_key)
            raise HTTPError(400, "invalid-project-archive", str(exc)[:200]) from None
        finally:
            self.artifacts.remove_workspace(workspace)
        artifact_id = self.store.register_artifact(
            tenant_id=principal.tenant_id, job_id=None, kind="project",
            storage_key=stored.storage_key, filename=filename,
            size_bytes=stored.size_bytes, sha256=stored.sha256,
            media_type=media_type,
        )
        self._audit(principal, action="artifact.upload",
                    resource=f"artifact:{artifact_id}", decision="allow",
                    reason=f"bytes:{stored.size_bytes}", request=request)
        artifact = self.store.get_artifact(principal.tenant_id, artifact_id)
        return artifact or {}

    def artifact_list(self, request: Request) -> Response:
        principal: Principal = request.principal
        return Response.json({"artifacts": [
            _public_artifact(item) for item in self.store.list_artifacts(
                principal.tenant_id,
                limit=request.query_int("limit", 50, low=1, high=200))
        ]})

    def artifact_show(self, request: Request) -> Response:
        principal: Principal = request.principal
        artifact = self.store.get_artifact(principal.tenant_id, request.params["artifact_id"])
        if artifact is None:
            raise HTTPError(404, "artifact-not-found")
        return Response.json({"artifact": _public_artifact(artifact)})

    def _artifact_bytes(self, principal: Principal, artifact_id: str) -> tuple[dict[str, Any], bytes]:
        artifact = self.store.get_artifact(principal.tenant_id, artifact_id)
        if artifact is None:
            raise HTTPError(404, "artifact-not-found")
        try:
            data = self.artifacts.read_bytes(
                principal.tenant_id, str(artifact["storage_key"]),
                max_bytes=self.settings.artifact_max_bytes,
            )
        except StorageError as exc:
            raise HTTPError(410, "artifact-unavailable", str(exc)[:200]) from None
        return artifact, data

    def _artifact_response(self, artifact: dict[str, Any], data: bytes) -> Response:
        filename = safe_filename(str(artifact.get("filename", "")), fallback="artifact.bin")
        return Response.raw(
            data, media_type=str(artifact.get("media_type") or "application/octet-stream"),
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )


    def artifact_download(self, request: Request) -> Response:
        principal: Principal = request.principal
        artifact, data = self._artifact_bytes(principal, request.params["artifact_id"])
        self._audit(principal, action="artifact.download",
                    resource=f"artifact:{artifact['id']}", decision="allow",
                    reason=f"bytes:{len(data)}", request=request)
        return self._artifact_response(artifact, data)

    def artifact_download_token(self, request: Request) -> Response:
        principal: Principal = request.principal
        artifact = self.store.get_artifact(principal.tenant_id, request.params["artifact_id"])
        if artifact is None:
            raise HTTPError(404, "artifact-not-found")
        token = self.downloads.issue(
            tenant_id=principal.tenant_id, artifact_id=str(artifact["id"]), ttl_seconds=300)
        return Response.json({
            "token": token,
            "expires_in": 300,
            "url": f"{self.settings.public_base_url}/api/v1/downloads/{token}",
        })

    def download_with_token(self, request: Request) -> Response:
        try:
            tenant_id, artifact_id = self.downloads.verify(request.params["token"])
        except StorageError:
            raise HTTPError(401, "invalid-download-token") from None
        artifact = self.store.get_artifact(tenant_id, artifact_id)
        if artifact is None:
            raise HTTPError(404, "artifact-not-found")
        try:
            data = self.artifacts.read_bytes(
                tenant_id, str(artifact["storage_key"]),
                max_bytes=self.settings.artifact_max_bytes)
        except StorageError as exc:
            raise HTTPError(410, "artifact-unavailable", str(exc)[:200]) from None
        self.audit.append(
            tenant_id=tenant_id, actor_user_id=None, actor_type="capability",
            action="artifact.download", resource=f"artifact:{artifact_id}",
            decision="allow", reason=f"bytes:{len(data)}",
            correlation_id=request.request_id, ip=self._client_ip(request),
        )
        return self._artifact_response(artifact, data)

    # -- devices and sessions -------------------------------------------
    def device_list(self, request: Request) -> Response:
        principal: Principal = request.principal
        return Response.json({"devices": self.auth.list_devices(
            principal.tenant_id, principal.user_id)})

    def device_revoke(self, request: Request) -> Response:
        principal: Principal = request.principal
        revoked = self.auth.revoke_device(
            principal.tenant_id, principal.user_id, request.params["device_id"])
        if not revoked:
            raise HTTPError(404, "device-not-found")
        self._audit(principal, action="device.revoke",
                    resource=f"device:{request.params['device_id']}", decision="allow",
                    reason="user-request", request=request)
        return Response.json({"revoked": True})

    def session_list(self, request: Request) -> Response:
        principal: Principal = request.principal
        return Response.json({"sessions": self.auth.list_sessions(
            principal.tenant_id, principal.user_id)})

    def session_revoke(self, request: Request) -> Response:
        principal: Principal = request.principal
        revoked = self.auth.revoke_session(
            principal.tenant_id, principal.user_id, request.params["session_id"])
        if not revoked:
            raise HTTPError(404, "session-not-found")
        self._audit(principal, action="session.revoke",
                    resource=f"session:{request.params['session_id']}", decision="allow",
                    reason="user-request", request=request)
        return Response.json({"revoked": True})

    # -- audit ----------------------------------------------------------
    def audit_list(self, request: Request) -> Response:
        principal: Principal = request.principal
        if not principal.is_admin:
            raise HTTPError(403, "admin-required")
        action = request.query_str("action", None, max_length=200)
        job_id = request.query_str("job_id", None, max_length=80)
        payload: dict[str, Any] = {"events": self.audit.list(
            principal.tenant_id, action=action, job_id=job_id,
            limit=request.query_int("limit", 50, low=1, high=200),
            offset=request.query_int("offset", 0, low=0, high=1_000_000),
        )}
        if request.query_str("verify") == "1":
            payload["chain_valid"] = self.audit.verify(principal.tenant_id)
        return Response.json(payload)

    # -- MCP ------------------------------------------------------------
    def mcp_post(self, request: Request) -> Response:
        return self.mcp.handle(request)








