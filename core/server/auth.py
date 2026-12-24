"""Local authorization records, sessions, devices, and token exchanges.

In platform deployments the identity authority is the AXYRON ATOMIC Platform.
Explicit development/test (`local`) or operator-provisioned self-hosted
(`self_hosted`) deployments use Core's own scrypt password authentication.
Core never trusts tenant, user, role, or plan values supplied in a request
body.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from core.server.config import ServerSettings, is_valid_email
from core.server.db import Database
from core.server.platform import PlatformError, PlatformServiceClient
from core.server.storage import valid_platform
from core.server.security import (
    AccessClaims,
    TokenError,
    TokenSigner,
    constant_time_equal,
    hash_password,
    new_csrf_token,
    new_refresh_token,
    token_digest,
    verify_password,
)


class AuthError(RuntimeError):
    def __init__(self, code: str, *, status: int = 401) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


@dataclass(frozen=True, slots=True)
class Principal:
    user_id: str
    tenant_id: str
    email: str
    display_name: str
    role: str
    session_id: str
    device_id: str
    token_id: str
    csrf_hash: str
    auth_source: str

    @property
    def is_admin(self) -> bool:
        return self.role in {"owner", "admin"}


@dataclass(frozen=True, slots=True)
class SessionTokens:
    access_token: str
    refresh_token: str
    csrf_token: str
    expires_in: int
    session_id: str
    device_id: str


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _parse(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class AuthService:
    def __init__(self, database: Database, settings: ServerSettings,
                 *, platform: PlatformServiceClient | None = None) -> None:
        self._db = database
        self._settings = settings
        self._signer = TokenSigner(settings.secret_key)
        self._platform = platform

    @property
    def methods(self) -> dict[str, bool]:
        """Which sign-in methods the deployment actually supports.

        Only booleans are exposed: no URLs, tokens, or tenant data.
        """
        return {
            "local": self._settings.local_auth,
            "platform": self._settings.auth_mode == "platform" and self._platform is not None,
        }

    # -- provisioning ---------------------------------------------------
    def create_tenant(self, name: str, *, platform_account_id: str | None = None) -> str:
        if not isinstance(name, str) or not 2 <= len(name.strip()) <= 120:
            raise AuthError("tenant-name-invalid", status=400)
        tenant_id = str(uuid.uuid4())
        self._db.execute(
            "INSERT INTO tenants(id,name,platform_account_id,status,created_at) VALUES(?,?,?,?,?)",
            (tenant_id, name.strip(), platform_account_id, "active", _iso(_now())),
        )
        return tenant_id

    def create_local_user(self, *, tenant_id: str, email: str, display_name: str,
                          password: str, role: str = "owner") -> str:
        if not self._settings.local_auth:
            raise AuthError("local-user-provisioning-disabled", status=403)
        if not is_valid_email(email):
            raise AuthError("email-invalid", status=400)
        if not isinstance(display_name, str) or not 1 <= len(display_name.strip()) <= 120:
            raise AuthError("display-name-invalid", status=400)
        if role not in {"owner", "admin", "member"}:
            raise AuthError("role-invalid", status=400)
        tenant = self._db.query_one("SELECT status FROM tenants WHERE id=?", (tenant_id,))
        if tenant is None or tenant["status"] != "active":
            raise AuthError("tenant-unavailable", status=404)
        user_id = str(uuid.uuid4())
        self._db.execute(
            """INSERT INTO local_users(id,tenant_id,email,display_name,password_hash,role,status,created_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (user_id, tenant_id, email.strip().lower(), display_name.strip(),
             hash_password(password), role, "active", _iso(_now())),
        )
        return user_id

    def register_public(self, *, email: str, password: str, display_name: str,
                        organization_name: str, device_name: str, platform: str,
                        ip: str | None, user_agent: str | None,
                        device_id: str | None = None) -> tuple[SessionTokens, dict[str, Any]]:
        """Create a new isolated tenant and owner account for public self-service."""
        if not self._settings.local_auth or not self._settings.public_signup:
            raise AuthError("public-signup-disabled", status=403)
        if not is_valid_email(email):
            raise AuthError("email-invalid", status=400)
        if (not isinstance(password, str) or not 10 <= len(password) <= 200
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in password)):
            raise AuthError("password-too-weak", status=400)
        if (not isinstance(display_name, str) or not 1 <= len(display_name.strip()) <= 120
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in display_name)):
            raise AuthError("display-name-invalid", status=400)
        if (not isinstance(organization_name, str) or not 2 <= len(organization_name.strip()) <= 120
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in organization_name)):
            raise AuthError("organization-name-invalid", status=400)
        normalized_email = email.strip().lower()
        existing = self._db.query_one(
            "SELECT id FROM local_users WHERE email=?", (normalized_email,),
        )
        if existing is not None:
            raise AuthError("email-already-registered", status=409)
        tenant_id = str(uuid.uuid4())
        user_id = str(uuid.uuid4())
        now = _iso(_now())
        password_hash = hash_password(password)
        try:
            with self._db.transaction(immediate=True) as tx:
                tx.execute(
                    "INSERT INTO tenants(id,name,platform_account_id,status,created_at) VALUES(?,?,?,?,?)",
                    (tenant_id, organization_name.strip(), None, "active", now),
                )
                tx.execute(
                    """INSERT INTO local_users(id,tenant_id,email,display_name,password_hash,role,status,created_at)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (user_id, tenant_id, normalized_email, display_name.strip(),
                     password_hash, "owner", "active", now),
                )
        except Exception as exc:
            if type(exc).__name__ in {"IntegrityError", "UniqueViolation"}:
                raise AuthError("email-already-registered", status=409) from None
            raise
        tokens, account = self._issue_session(
            tenant_id=tenant_id, user_id=user_id, role="owner",
            email=normalized_email, display_name=display_name.strip(),
            device_name=device_name, platform=platform, ip=ip,
            user_agent=user_agent, device_id=device_id,
        )
        return tokens, account

    def set_local_password(self, *, tenant_id: str, email: str, password: str) -> bool:
        """Rotate a local account password and revoke its active sessions."""
        if not self._settings.local_auth:
            raise AuthError("local-user-provisioning-disabled", status=403)
        if not is_valid_email(email):
            raise AuthError("email-invalid", status=400)
        row = self._db.query_one(
            "SELECT id FROM local_users WHERE tenant_id=? AND email=?",
            (tenant_id, email.strip().lower()),
        )
        if row is None:
            return False
        user_id = str(row["id"])
        now = _iso(_now())
        with self._db.transaction(immediate=True) as tx:
            tx.execute(
                "UPDATE local_users SET password_hash=? WHERE id=? AND tenant_id=?",
                (hash_password(password), user_id, tenant_id),
            )
            tx.execute(
                """UPDATE sessions SET revoked_at=?
                   WHERE tenant_id=? AND user_id=? AND revoked_at IS NULL""",
                (now, tenant_id, user_id),
            )
        return True

    # -- login ----------------------------------------------------------
    def login(self, *, email: str, password: str, device_name: str, platform: str,
              ip: str | None, user_agent: str | None,
              device_id: str | None = None) -> tuple[SessionTokens, dict[str, Any]]:
        if self._settings.local_auth:
            return self._login_local(
                email=email, password=password, device_name=device_name,
                platform=platform, ip=ip, user_agent=user_agent, device_id=device_id,
            )
        raise AuthError("platform-token-login-required", status=400)

    def login_platform(self, *, platform_token: str, device_name: str, platform: str,
                       ip: str | None, user_agent: str | None,
                       device_id: str | None = None) -> tuple[SessionTokens, dict[str, Any]]:
        if self._settings.auth_mode != "platform" or self._platform is None:
            raise AuthError("platform-authentication-not-enabled", status=400)
        if not valid_platform(platform):
            raise AuthError("invalid-platform", status=400)
        if not isinstance(device_name, str) or not 1 <= len(device_name.strip()) <= 120:
            raise AuthError("invalid-device-name", status=400)
        if device_id is not None and (not isinstance(device_id, str)
                                      or not 1 <= len(device_id.strip()) <= 200):
            raise AuthError("invalid-device-id", status=400)
        try:
            session = self._platform.validate_session(platform_token)
        except PlatformError:
            raise AuthError("platform-session-invalid", status=401) from None
        user = session["user"]
        account_id = str(user.get("tenantId") or user.get("accountId"))
        platform_user_id = str(user["id"])
        email = user.get("email")
        if not isinstance(email, str) or not is_valid_email(email):
            raise AuthError("platform-session-lacks-valid-email", status=401)
        role = user.get("role") if user.get("role") in {"owner", "admin", "member"} else "member"
        tenant_name = user.get("tenantName") if isinstance(user.get("tenantName"), str) else f"AXYRON {account_id[:8]}"
        tenant_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"axyron-platform-account:{account_id}"))
        user_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"axyron-platform-user:{account_id}:{platform_user_id}"))
        now = _iso(_now())
        self._db.execute(
            """INSERT INTO tenants(id,name,platform_account_id,status,created_at)
               VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
               name=excluded.name, platform_account_id=excluded.platform_account_id""",
            (tenant_id, tenant_name[:120], account_id, "active", now),
        )
        self._db.execute(
            """INSERT INTO local_users(id,tenant_id,email,display_name,password_hash,role,status,created_at)
               VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
               email=excluded.email, display_name=excluded.display_name, role=excluded.role""",
            (user_id, tenant_id, email.strip().lower(),
             str(user.get("name") or email.split("@")[0])[:120],
             "!platform-managed-identity", role, "active", now),
        )
        return self._issue_session(
            tenant_id=tenant_id, user_id=user_id, role=role, email=email.strip().lower(),
            display_name=str(user.get("name") or email.split("@")[0])[:120],
            device_name=device_name, platform=platform, ip=ip,
            user_agent=user_agent, device_id=device_id,
        )

    def _login_local(self, *, email: str, password: str, device_name: str,
                     platform: str, ip: str | None, user_agent: str | None,
                     device_id: str | None) -> tuple[SessionTokens, dict[str, Any]]:
        if not is_valid_email(email) or not isinstance(password, str):
            raise AuthError("invalid-credentials")
        if not valid_platform(platform):
            raise AuthError("invalid-platform", status=400)
        if not isinstance(device_name, str) or not 1 <= len(device_name.strip()) <= 120:
            raise AuthError("invalid-device-name", status=400)
        if device_id is not None and (not isinstance(device_id, str)
                                      or not 1 <= len(device_id.strip()) <= 200):
            raise AuthError("invalid-device-id", status=400)
        row = self._db.query_one(
            """SELECT u.id,u.tenant_id,u.email,u.display_name,u.password_hash,u.role,u.status,
                      t.status AS tenant_status
               FROM local_users u JOIN tenants t ON t.id=u.tenant_id
               WHERE u.email=?""",
            (email.strip().lower(),),
        )
        # Always run a hash verification to reduce account-enumeration timing.
        encoded = str(row["password_hash"]) if row else hash_password("invalid-placeholder-password")
        valid = verify_password(password, encoded)
        if row is None or not valid or row["status"] != "active" or row["tenant_status"] != "active":
            raise AuthError("invalid-credentials")
        tokens, account = self._issue_session(
            tenant_id=str(row["tenant_id"]), user_id=str(row["id"]),
            role=str(row["role"]), email=str(row["email"]),
            display_name=str(row["display_name"]), device_name=device_name,
            platform=platform, ip=ip, user_agent=user_agent, device_id=device_id,
        )
        return tokens, account

    def _issue_session(self, *, tenant_id: str, user_id: str, role: str, email: str,
                       display_name: str, device_name: str, platform: str,
                       ip: str | None, user_agent: str | None,
                       device_id: str | None) -> tuple[SessionTokens, dict[str, Any]]:
        if not isinstance(device_name, str) or not 1 <= len(device_name.strip()) <= 120:
            raise AuthError("device-name-invalid", status=400)
        if platform not in {"linux", "windows", "macos", "termux", "web", "other"}:
            raise AuthError("device-platform-invalid", status=400)
        now = _now()
        active_device = None
        if device_id is not None:
            active_device = self._db.query_one(
                "SELECT id FROM devices WHERE id=? AND tenant_id=? AND user_id=? AND status='active'",
                (device_id, tenant_id, user_id),
            )
        if active_device is not None:
            selected_device = str(active_device["id"])
            self._db.execute(
                "UPDATE devices SET last_seen_at=?, name=? WHERE id=? AND tenant_id=?",
                (_iso(now), device_name.strip(), selected_device, tenant_id),
            )
        else:
            selected_device = str(uuid.uuid4())
            self._db.execute(
                """INSERT INTO devices(id,tenant_id,user_id,name,platform,status,created_at,last_seen_at)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (selected_device, tenant_id, user_id, device_name.strip(),
                 platform, "active", _iso(now), _iso(now)),
            )
        session_id = str(uuid.uuid4())
        refresh = new_refresh_token()
        csrf = new_csrf_token()
        expires = now + timedelta(seconds=self._settings.refresh_token_ttl_seconds)
        self._db.execute(
            """INSERT INTO sessions(id,tenant_id,user_id,device_id,refresh_hash,csrf_hash,
               created_at,expires_at,last_seen_at,ip,user_agent)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (session_id, tenant_id, user_id, selected_device, token_digest(refresh),
             token_digest(csrf), _iso(now), _iso(expires), _iso(now),
             (ip or "")[:200], (user_agent or "")[:512]),
        )
        access, _ = self._signer.issue_access(
            user_id=user_id, tenant_id=tenant_id, session_id=session_id,
            role=role, ttl_seconds=self._settings.access_token_ttl_seconds,
        )
        tokens = SessionTokens(
            access_token=access, refresh_token=refresh, csrf_token=csrf,
            expires_in=self._settings.access_token_ttl_seconds,
            session_id=session_id, device_id=selected_device,
        )
        account = {
            "user_id": user_id, "tenant_id": tenant_id, "email": email,
            "display_name": display_name, "role": role,
            "device_id": selected_device, "session_id": session_id,
        }
        return tokens, account

    # -- authentication -------------------------------------------------
    def authenticate_access(self, token: str) -> Principal:
        try:
            claims = self._signer.verify_access(token)
        except TokenError:
            raise AuthError("access-token-invalid") from None
        row = self._db.query_one(
            """SELECT s.id AS session_id,s.tenant_id,s.user_id,s.device_id,s.csrf_hash,
                      s.expires_at,s.revoked_at,s.last_seen_at,
                      u.email,u.display_name,u.role AS user_role,u.status AS user_status,
                      d.status AS device_status,t.status AS tenant_status
               FROM sessions s
               JOIN local_users u ON u.id=s.user_id
               JOIN devices d ON d.id=s.device_id
               JOIN tenants t ON t.id=s.tenant_id
               WHERE s.id=? AND s.tenant_id=? AND s.user_id=?""",
            (claims.session_id, claims.tenant_id, claims.user_id),
        )
        if row is None:
            raise AuthError("session-not-found")
        if row["revoked_at"] is not None or _parse(row["expires_at"]) <= _now():
            raise AuthError("session-expired")
        if row["user_status"] != "active" or row["device_status"] != "active" or row["tenant_status"] != "active":
            raise AuthError("principal-disabled")
        if claims.role != row["user_role"]:
            raise AuthError("token-role-mismatch")
        self._touch_session(str(row["session_id"]), row["last_seen_at"])
        return Principal(
            user_id=str(row["user_id"]), tenant_id=str(row["tenant_id"]),
            email=str(row["email"]), display_name=str(row["display_name"]),
            role=str(row["user_role"]), session_id=str(row["session_id"]),
            device_id=str(row["device_id"]), token_id=claims.token_id,
            csrf_hash=str(row["csrf_hash"]), auth_source="bearer",
        )

    def refresh(self, refresh_token: str, *,
                csrf_token: str | None = None) -> tuple[SessionTokens, dict[str, Any]]:
        if not isinstance(refresh_token, str) or not refresh_token.startswith("rf1."):
            raise AuthError("refresh-token-invalid")
        row = self._db.query_one(
            """SELECT s.id AS session_id,s.tenant_id,s.user_id,s.device_id,s.expires_at,
                      s.revoked_at,s.csrf_hash,u.email,u.display_name,u.role AS user_role,
                      u.status AS user_status,d.status AS device_status,
                      t.status AS tenant_status
               FROM sessions s JOIN local_users u ON u.id=s.user_id
               JOIN devices d ON d.id=s.device_id JOIN tenants t ON t.id=s.tenant_id
               WHERE s.refresh_hash=?""",
            (token_digest(refresh_token),),
        )
        if row is None:
            raise AuthError("refresh-token-invalid")
        if row["revoked_at"] is not None or _parse(row["expires_at"]) <= _now():
            raise AuthError("session-expired")
        if row["user_status"] != "active" or row["device_status"] != "active" or row["tenant_status"] != "active":
            raise AuthError("principal-disabled")
        if csrf_token is not None:
            presented = csrf_token if isinstance(csrf_token, str) else ""
            if not presented or not constant_time_equal(token_digest(presented), str(row["csrf_hash"])):
                raise AuthError("csrf-token-invalid", status=403)
        # Rotate the refresh token and CSRF secret on every exchange.
        new_refresh = new_refresh_token()
        new_csrf = new_csrf_token()
        now = _now()
        updated = self._db.execute(
            """UPDATE sessions SET refresh_hash=?,csrf_hash=?,last_seen_at=?
               WHERE id=? AND refresh_hash=? AND revoked_at IS NULL""",
            (token_digest(new_refresh), token_digest(new_csrf), _iso(now),
             row["session_id"], token_digest(refresh_token)),
        )
        if updated != 1:
            raise AuthError("refresh-token-replayed")
        access, _ = self._signer.issue_access(
            user_id=str(row["user_id"]), tenant_id=str(row["tenant_id"]),
            session_id=str(row["session_id"]), role=str(row["user_role"]),
            ttl_seconds=self._settings.access_token_ttl_seconds,
        )
        tokens = SessionTokens(
            access_token=access, refresh_token=new_refresh, csrf_token=new_csrf,
            expires_in=self._settings.access_token_ttl_seconds,
            session_id=str(row["session_id"]), device_id=str(row["device_id"]),
        )
        account = {
            "user_id": str(row["user_id"]), "tenant_id": str(row["tenant_id"]),
            "email": str(row["email"]), "display_name": str(row["display_name"]),
            "role": str(row["user_role"]), "device_id": str(row["device_id"]),
            "session_id": str(row["session_id"]),
        }
        return tokens, account

    def logout(self, refresh_token: str | None = None, *,
               session_id: str | None = None, tenant_id: str | None = None) -> bool:
        now = _iso(_now())
        if refresh_token:
            changed = self._db.execute(
                "UPDATE sessions SET revoked_at=? WHERE refresh_hash=? AND revoked_at IS NULL",
                (now, token_digest(refresh_token)),
            )
            return changed == 1
        if session_id and tenant_id:
            changed = self._db.execute(
                "UPDATE sessions SET revoked_at=? WHERE id=? AND tenant_id=? AND revoked_at IS NULL",
                (now, session_id, tenant_id),
            )
            return changed == 1
        return False

    # -- devices and sessions -------------------------------------------
    def list_devices(self, tenant_id: str, user_id: str) -> list[dict[str, Any]]:
        rows = self._db.query_all(
            """SELECT id,name,platform,status,created_at,last_seen_at,revoked_at
               FROM devices WHERE tenant_id=? AND user_id=? ORDER BY created_at DESC""",
            (tenant_id, user_id),
        )
        return [dict(row) for row in rows]

    def revoke_device(self, tenant_id: str, user_id: str, device_id: str) -> bool:
        now = _iso(_now())
        changed = self._db.execute(
            "UPDATE devices SET status='revoked',revoked_at=? WHERE id=? AND tenant_id=? AND user_id=? AND status='active'",
            (now, device_id, tenant_id, user_id),
        )
        if changed:
            self._db.execute(
                "UPDATE sessions SET revoked_at=? WHERE device_id=? AND tenant_id=? AND revoked_at IS NULL",
                (now, device_id, tenant_id),
            )
        return changed == 1

    def list_sessions(self, tenant_id: str, user_id: str) -> list[dict[str, Any]]:
        rows = self._db.query_all(
            """SELECT id,device_id,created_at,expires_at,last_seen_at,revoked_at,ip,user_agent
               FROM sessions WHERE tenant_id=? AND user_id=? ORDER BY created_at DESC LIMIT 100""",
            (tenant_id, user_id),
        )
        return [dict(row) for row in rows]

    def revoke_session(self, tenant_id: str, user_id: str, session_id: str) -> bool:
        changed = self._db.execute(
            "UPDATE sessions SET revoked_at=? WHERE id=? AND tenant_id=? AND user_id=? AND revoked_at IS NULL",
            (_iso(_now()), session_id, tenant_id, user_id),
        )
        return changed == 1

    def account(self, principal: Principal) -> dict[str, Any]:
        return {
            "user_id": principal.user_id, "tenant_id": principal.tenant_id,
            "email": principal.email, "display_name": principal.display_name,
            "role": principal.role, "session_id": principal.session_id,
            "device_id": principal.device_id, "auth_source": principal.auth_source,
        }

    def _touch_session(self, session_id: str, last_seen: str) -> None:
        try:
            if (_now() - _parse(last_seen)).total_seconds() >= 60:
                self._db.execute(
                    "UPDATE sessions SET last_seen_at=? WHERE id=?",
                    (_iso(_now()), session_id),
                )
        except Exception:
            # Last-seen maintenance must never grant or deny access.
            pass
