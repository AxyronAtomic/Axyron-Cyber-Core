"""Verification and caching of Platform-issued entitlement snapshots.

Platform remains the sole authority for accounts, subscriptions, plans,
credits, quotas, and entitlements. Cyber Core verifies an Ed25519-signed,
time-bounded snapshot and fails closed when it is missing, invalid, expired,
or unavailable for a protected action.
"""
from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core.licensing.keyring import load_trusted_public_keys
from core.server.db import Database
from core.server.plans import (
    FREE_PLAN_IDS,
    Plan,
    PlanError,
    normalize_limits,
    require_paid_plan,
)

ISSUER = "https://api.axyronatomic.com"
AUDIENCE = "axyron-core-server"
PRODUCT = "axyron-core"
TOKEN_TYPE = "AXYRON-CORE-ENTITLEMENT+jwt"
MAX_TOKEN_BYTES = 32_768
MAX_SNAPSHOT_LIFETIME = 24 * 60 * 60
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,200}$")
_KID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ACTIVE_STATUS = "active"


class EntitlementError(RuntimeError):
    """A missing, invalid, expired, or unusable entitlement."""


class SubscriptionRequired(EntitlementError):
    """The tenant has no active paid Cyber Core subscription."""


def _b64decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment or not _B64URL_RE.fullmatch(segment):
        raise EntitlementError("malformed entitlement snapshot")
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != segment:
            raise ValueError("non-canonical base64url")
        return raw
    except (ValueError, UnicodeEncodeError):
        raise EntitlementError("malformed entitlement snapshot") from None


def _object(segment: str) -> dict[str, Any]:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        value = json.loads(_b64decode(segment).decode("utf-8"), object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise EntitlementError("malformed entitlement snapshot") from None
    if not isinstance(value, dict):
        raise EntitlementError("malformed entitlement snapshot")
    return value


def _claim_str(payload: Mapping[str, Any], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise EntitlementError(f"entitlement claim {name} is invalid")
    return value


def _claim_int(payload: Mapping[str, Any], name: str, *, minimum: int = 0) -> int:
    value = payload.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise EntitlementError(f"entitlement claim {name} is invalid")
    return value


def _claim_time(payload: Mapping[str, Any], name: str) -> int:
    return _claim_int(payload, name, minimum=0)


@dataclass(frozen=True, slots=True)
class Entitlement:
    token: str
    tenant_id: str
    account_id: str
    plan_id: str
    plan: Plan
    status: str
    period_start: int
    period_end: int
    issued_at: int
    not_before: int
    expires_at: int
    limits: dict[str, int]
    agents: tuple[str, ...]
    tool_access: str
    token_id: str
    key_id: str

    def is_active(self, now: int | None = None) -> bool:
        current = int(time.time()) if now is None else int(now)
        return (
            self.status == _ACTIVE_STATUS
            and self.not_before <= current < self.expires_at
            and self.period_start <= current < self.period_end
        )

    def require_active(self, now: int | None = None) -> None:
        if self.plan_id in FREE_PLAN_IDS:
            raise SubscriptionRequired("free-or-missing-plan-cannot-execute-cyber-core")
        if not self.is_active(now):
            raise SubscriptionRequired("active-paid-subscription-required")

    def period_key(self) -> str:
        start = datetime.fromtimestamp(self.period_start, tz=timezone.utc)
        return start.strftime("%Y-%m")


def verify_entitlement_token(
    token: str,
    trusted_public_keys: Mapping[str, bytes],
    *,
    expected_tenant_id: str | None = None,
    now: int | None = None,
) -> Entitlement:
    if not isinstance(token, str) or not token or len(token.encode("utf-8", "ignore")) > MAX_TOKEN_BYTES:
        raise EntitlementError("malformed entitlement snapshot")
    parts = token.split(".")
    if len(parts) != 3 or any(not part for part in parts):
        raise EntitlementError("malformed entitlement snapshot")
    header = _object(parts[0])
    if header.get("alg") != "EdDSA" or header.get("typ") != TOKEN_TYPE:
        raise EntitlementError("unsupported entitlement snapshot format")
    kid = header.get("kid")
    if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
        raise EntitlementError("unknown entitlement signing key")
    key = trusted_public_keys.get(kid)
    if not isinstance(key, bytes) or len(key) != 32:
        raise EntitlementError("unknown entitlement signing key")
    try:
        signature = _b64decode(parts[2])
        if len(signature) != 64:
            raise ValueError
        Ed25519PublicKey.from_public_bytes(key).verify(signature, (parts[0] + "." + parts[1]).encode("ascii"))
    except (InvalidSignature, ValueError, TypeError):
        raise EntitlementError("entitlement signature verification failed") from None

    payload = _object(parts[1])
    if payload.get("iss") != ISSUER or payload.get("aud") != AUDIENCE or payload.get("product") != PRODUCT:
        raise EntitlementError("entitlement issuer or product mismatch")

    tenant_id = _claim_str(payload, "tenant_id")
    if expected_tenant_id is not None and tenant_id != expected_tenant_id:
        raise EntitlementError("entitlement is bound to another tenant")
    account_id = _claim_str(payload, "account_id")
    plan_id = _claim_str(payload, "plan_id").lower().replace("-", "_")
    try:
        plan = require_paid_plan(plan_id)
    except PlanError:
        raise SubscriptionRequired("active-paid-subscription-required") from None
    status = payload.get("status")
    if not isinstance(status, str) or status not in {"active", "past_due", "canceled", "expired"}:
        raise EntitlementError("entitlement status is invalid")

    period_start = _claim_time(payload, "period_start")
    period_end = _claim_time(payload, "period_end")
    issued_at = _claim_time(payload, "iat")
    not_before = _claim_time(payload, "nbf")
    expires_at = _claim_time(payload, "exp")
    if not (issued_at <= not_before <= expires_at):
        raise EntitlementError("entitlement time claims are inconsistent")
    if period_end <= period_start:
        raise EntitlementError("entitlement period is inconsistent")
    if expires_at - issued_at > MAX_SNAPSHOT_LIFETIME:
        raise EntitlementError("entitlement snapshot lifetime exceeds policy")
    current = int(time.time()) if now is None else int(now)
    if issued_at > current + 300 or current < not_before:
        raise EntitlementError("entitlement snapshot is not yet valid")

    raw_limits = payload.get("limits", {})
    if not isinstance(raw_limits, dict):
        raise EntitlementError("entitlement limits must be an object")
    try:
        limits = normalize_limits(plan, raw_limits)
    except PlanError as exc:
        raise EntitlementError(str(exc)) from None

    raw_agents = payload.get("agents", [])
    if raw_agents is None:
        raw_agents = []
    if not isinstance(raw_agents, list) or len(raw_agents) > 10_000:
        raise EntitlementError("entitlement agents must be a bounded list")
    agents: list[str] = []
    for item in raw_agents:
        if not isinstance(item, str) or not _ID_RE.fullmatch(item):
            raise EntitlementError("entitlement contains an invalid agent id")
        if item not in agents:
            agents.append(item)

    tool_access = payload.get("tool_access", plan.tool_access)
    if not isinstance(tool_access, str) or tool_access not in {"read_only_proposals", "controlled", "contract"}:
        raise EntitlementError("entitlement tool access is invalid")

    return Entitlement(
        token=token, tenant_id=tenant_id, account_id=account_id, plan_id=plan.plan_id,
        plan=plan, status=status, period_start=period_start, period_end=period_end,
        issued_at=issued_at, not_before=not_before, expires_at=expires_at,
        limits=limits, agents=tuple(agents), tool_access=tool_access,
        token_id=_claim_str(payload, "jti"), key_id=kid,
    )


def _validated_agents(raw_agents: Any) -> tuple[str, ...]:
    if raw_agents is None:
        return ()
    if not isinstance(raw_agents, (list, tuple)) or len(raw_agents) > 10_000:
        raise EntitlementError("entitlement agents must be a bounded list")
    agents: list[str] = []
    for item in raw_agents:
        if not isinstance(item, str) or not _ID_RE.fullmatch(item):
            raise EntitlementError("entitlement contains an invalid agent id")
        if item not in agents:
            agents.append(item)
    return tuple(agents)


class EntitlementService:
    def __init__(
        self,
        database: Database,
        *,
        keys_path: str | None,
        platform_client=None,
        clock: Callable[[], int] | None = None,
        self_hosted: bool = False,
    ) -> None:
        self._db = database
        self._keys_path = keys_path
        self._keys: dict[str, bytes] = {}
        self._self_hosted = bool(self_hosted)
        self._platform = platform_client
        self._clock = clock or (lambda: int(time.time()))
        if self._self_hosted:
            if platform_client is not None:
                raise EntitlementError("self-hosted mode cannot use a platform client")
            return
        if keys_path:
            try:
                self._keys = load_trusted_public_keys(keys_path)
            except ValueError as exc:
                raise EntitlementError(str(exc)) from None
            if not self._keys:
                raise EntitlementError("entitlement public-key trust set is empty")

    @property
    def has_trust_anchors(self) -> bool:
        return bool(self._keys)

    @property
    def self_hosted(self) -> bool:
        return self._self_hosted

    def assign_self_hosted(
        self,
        tenant_id: str,
        plan_id: str,
        *,
        status: str = "active",
        limits: Mapping[str, Any] | None = None,
        agents: list[str] | tuple[str, ...] | None = None,
        tool_access: str | None = None,
    ) -> Entitlement:
        """Create or update an operator-provisioned subscription.

        Only valid in explicit self-hosted mode. Plan assignment is never
        exposed through the HTTP API; the admin CLI writes it directly.
        """
        if not self._self_hosted:
            raise EntitlementError("self-hosted mode is not enabled")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise EntitlementError("tenant is missing or inactive")
        tenant = self._db.query_one("SELECT status FROM tenants WHERE id=?", (tenant_id,))
        if tenant is None or tenant["status"] != "active":
            raise EntitlementError("tenant is missing or inactive")
        try:
            plan = require_paid_plan(plan_id)
            normalized_limits = normalize_limits(plan, limits)
        except PlanError as exc:
            raise EntitlementError(str(exc)) from None
        if status not in {"active", "suspended"}:
            raise EntitlementError("self-hosted subscription status is invalid")
        normalized_agents = _validated_agents(agents)
        access = plan.tool_access if tool_access is None else tool_access
        if access not in {"read_only_proposals", "controlled", "contract"}:
            raise EntitlementError("entitlement tool access is invalid")
        now = datetime.fromtimestamp(self._clock(), tz=timezone.utc).isoformat()
        account_id = f"self-hosted:{tenant_id}"
        self._db.execute(
            """INSERT INTO self_hosted_subscriptions(tenant_id,account_id,plan_id,status,
               limits_json,agents_json,tool_access,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET
               account_id=excluded.account_id,plan_id=excluded.plan_id,status=excluded.status,
               limits_json=excluded.limits_json,agents_json=excluded.agents_json,
               tool_access=excluded.tool_access,updated_at=excluded.updated_at""",
            (
                tenant_id, account_id, plan.plan_id, status,
                json.dumps(normalized_limits, sort_keys=True),
                json.dumps(list(normalized_agents)), access, now, now,
            ),
        )
        return self._get_self_hosted(tenant_id, require_active=False)

    def _get_self_hosted(self, tenant_id: str, *, require_active: bool) -> Entitlement:
        row = self._db.query_one(
            """SELECT s.tenant_id,s.account_id,s.plan_id,s.status,s.limits_json,
                      s.agents_json,s.tool_access,t.status AS tenant_status
               FROM self_hosted_subscriptions s
               JOIN tenants t ON t.id=s.tenant_id
               WHERE s.tenant_id=?""",
            (tenant_id,),
        )
        if row is None or row["tenant_status"] != "active":
            raise SubscriptionRequired("active-paid-subscription-required")
        if row["status"] not in {"active", "suspended"}:
            raise EntitlementError("self-hosted subscription is invalid")
        if require_active and row["status"] != "active":
            raise SubscriptionRequired("active-paid-subscription-required")
        try:
            plan = require_paid_plan(str(row["plan_id"]))
            raw_limits = json.loads(str(row["limits_json"]))
            if not isinstance(raw_limits, dict):
                raise ValueError("limits must be an object")
            limits = normalize_limits(plan, raw_limits)
            raw_agents = json.loads(str(row["agents_json"]))
            agents = _validated_agents(raw_agents)
        except (PlanError, ValueError, TypeError, json.JSONDecodeError) as exc:
            if isinstance(exc, PlanError):
                raise EntitlementError(str(exc)) from None
            raise EntitlementError("self-hosted subscription is invalid") from None
        access = str(row["tool_access"])
        if access not in {"read_only_proposals", "controlled", "contract"}:
            raise EntitlementError("entitlement tool access is invalid")
        current = int(self._clock())
        moment = datetime.fromtimestamp(current, tz=timezone.utc)
        start = moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        end = (start.replace(year=start.year + 1, month=1) if start.month == 12
               else start.replace(month=start.month + 1))
        period_start = int(start.timestamp())
        period_end = int(end.timestamp())
        return Entitlement(
            token="self-hosted", tenant_id=str(row["tenant_id"]),
            account_id=str(row["account_id"]), plan_id=plan.plan_id, plan=plan,
            status=str(row["status"]), period_start=period_start, period_end=period_end,
            issued_at=current, not_before=current, expires_at=period_end,
            limits=limits, agents=agents, tool_access=access,
            token_id=f"self-hosted-{tenant_id}", key_id="self-hosted",
        )

    def ingest(self, token: str, *, expected_tenant_id: str, source: str = "platform") -> Entitlement:
        if self._self_hosted:
            raise EntitlementError("platform entitlement ingestion is disabled in self-hosted mode")
        if not self._keys:
            raise EntitlementError("no entitlement trust anchors are configured")
        entitlement = verify_entitlement_token(
            token, self._keys, expected_tenant_id=expected_tenant_id, now=self._clock()
        )
        self._persist(entitlement, source=source)
        return entitlement

    def _persist(self, entitlement: Entitlement, *, source: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self._db.execute(
            """INSERT INTO entitlements(tenant_id,account_id,plan_id,status,
               period_start,period_end,limits_json,agents_json,tool_access,
               issued_at,expires_at,signature,token,source,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(tenant_id) DO UPDATE SET
                 account_id=excluded.account_id, plan_id=excluded.plan_id,
                 status=excluded.status, period_start=excluded.period_start,
                 period_end=excluded.period_end, limits_json=excluded.limits_json,
                 agents_json=excluded.agents_json, tool_access=excluded.tool_access,
                 issued_at=excluded.issued_at, expires_at=excluded.expires_at,
                 signature=excluded.signature, token=excluded.token,
                 source=excluded.source, updated_at=excluded.updated_at""",
            (
                entitlement.tenant_id, entitlement.account_id, entitlement.plan_id,
                entitlement.status, str(entitlement.period_start), str(entitlement.period_end),
                json.dumps(entitlement.limits, sort_keys=True), json.dumps(list(entitlement.agents)),
                entitlement.tool_access, str(entitlement.issued_at), str(entitlement.expires_at),
                entitlement.key_id, entitlement.token, source, now,
            ),
        )

    def get(self, tenant_id: str, *, refresh: bool = True) -> Entitlement:
        if self._self_hosted:
            return self._get_self_hosted(tenant_id, require_active=True)
        row = self._db.query_one(
            "SELECT token,source FROM entitlements WHERE tenant_id=?", (tenant_id,)
        )
        if row is not None:
            try:
                entitlement = verify_entitlement_token(
                    str(row["token"]), self._keys, expected_tenant_id=tenant_id,
                    now=self._clock(),
                )
            except EntitlementError:
                entitlement = None
            if entitlement is not None and entitlement.is_active(self._clock()):
                return entitlement
        if refresh and self._platform is not None:
            token = self._platform.fetch_entitlement_token(tenant_id)
            return self.ingest(token, expected_tenant_id=tenant_id)
        raise SubscriptionRequired("active-paid-subscription-required")

    def peek(self, tenant_id: str) -> Entitlement | None:
        if self._self_hosted:
            try:
                return self._get_self_hosted(tenant_id, require_active=True)
            except EntitlementError:
                return None
        row = self._db.query_one("SELECT token FROM entitlements WHERE tenant_id=?", (tenant_id,))
        if row is None or not self._keys:
            return None
        try:
            return verify_entitlement_token(
                str(row["token"]), self._keys, expected_tenant_id=tenant_id,
                now=self._clock(),
            )
        except EntitlementError:
            return None
