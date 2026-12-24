"""Self-service subscription checkout and webhook activation.

Checkout is delegated to a hosted payment provider (currently Stripe). The
provider never grants access directly: the signed webhook is the only path
that activates or suspends a subscription, and it always writes through the
same entitlement service used by operator-managed plans.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Mapping

from core.server.config import ServerSettings, StripePlanConfig
from core.server.db import Database
from core.server.entitlements import EntitlementService, EntitlementError
from core.server.plans import PAID_PLAN_IDS, describe_plan, require_paid_plan

_STRIPE_API = "https://api.stripe.com"
_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
_WEBHOOK_TOLERANCE_SECONDS = 300
_MAX_PROVIDER_RESPONSE = 1_048_576


class BillingError(RuntimeError):
    def __init__(self, code: str, *, status: int = 400) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _period_end(value: Any) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and value > 0:
        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    return None


class BillingService:
    def __init__(self, settings: ServerSettings, db: Database,
                 entitlements: EntitlementService,
                 *, opener: urllib.request.OpenerDirector | None = None) -> None:
        self._settings = settings
        self._db = db
        self._entitlements = entitlements
        self._plans: dict[str, StripePlanConfig] = {
            item.plan_id: item for item in settings.stripe_plans
        }
        self._opener = opener or urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            _NoRedirect(),
        )

    @property
    def enabled(self) -> bool:
        return (
            self._settings.billing_mode == "stripe"
            and bool(self._settings.stripe_secret_key)
            and bool(self._settings.stripe_webhook_secret)
            and bool(self._plans)
        )

    def public_plans(self) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for plan_id in PAID_PLAN_IDS:
            plan = describe_plan(plan_id)
            config = self._plans.get(plan_id)
            plan["purchasable"] = bool(self.enabled and config is not None)
            plan["price_label"] = config.label if config is not None else None
            result.append(plan)
        return result

    def create_checkout(self, *, tenant_id: str, email: str, plan_id: str) -> dict[str, str]:
        if not self.enabled or not self._settings.stripe_secret_key:
            raise BillingError("billing-not-configured", status=503)
        if not isinstance(plan_id, str) or plan_id not in self._plans:
            raise BillingError("plan-not-purchasable", status=400)
        try:
            require_paid_plan(plan_id)
        except Exception:
            raise BillingError("plan-not-purchasable", status=400) from None
        config = self._plans[plan_id]
        base = self._settings.public_base_url.rstrip("/")
        form: list[tuple[str, str]] = [
            ("mode", "subscription"),
            ("success_url", f"{base}/?pago=exito&session_id={{CHECKOUT_SESSION_ID}}"),
            ("cancel_url", f"{base}/?pago=cancelado"),
            ("client_reference_id", tenant_id),
            ("customer_email", email),
            ("metadata[tenant_id]", tenant_id),
            ("metadata[plan_id]", plan_id),
            ("subscription_data[metadata][tenant_id]", tenant_id),
            ("subscription_data[metadata][plan_id]", plan_id),
            ("line_items[0][price]", config.price_id),
            ("line_items[0][quantity]", "1"),
            ("allow_promotion_codes", "true"),
        ]
        data = self._stripe_request("POST", "/v1/checkout/sessions", form)
        checkout_url = data.get("url")
        session_id = data.get("id")
        if not isinstance(session_id, str) or not isinstance(checkout_url, str):
            raise BillingError("billing-provider-error", status=502)
        parsed = urllib.parse.urlsplit(checkout_url)
        if (parsed.scheme != "https" or parsed.username or parsed.password
                or not parsed.hostname
                or not (parsed.hostname == "stripe.com" or parsed.hostname.endswith(".stripe.com"))):
            raise BillingError("billing-provider-error", status=502)
        return {"checkout_url": checkout_url, "session_id": session_id}

    def _stripe_request(self, method: str, path: str,
                        form: list[tuple[str, str]] | None = None) -> dict[str, Any]:
        secret = self._settings.stripe_secret_key or ""
        encoded = urllib.parse.urlencode(form or [], doseq=True).encode("utf-8")
        request = urllib.request.Request(
            _STRIPE_API + path,
            data=encoded if method != "GET" else None,
            method=method,
            headers={
                "Authorization": f"Bearer {secret}",
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": "cyber-core-server/0.1",
            },
        )
        try:
            with self._opener.open(request, timeout=20) as response:
                if response.status < 200 or response.status >= 300:
                    raise BillingError("billing-provider-error", status=502)
                raw = response.read(_MAX_PROVIDER_RESPONSE + 1)
        except BillingError:
            raise
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError):
            raise BillingError("billing-provider-error", status=502) from None
        if len(raw) > _MAX_PROVIDER_RESPONSE:
            raise BillingError("billing-provider-error", status=502)
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise BillingError("billing-provider-error", status=502) from None
        if not isinstance(value, dict):
            raise BillingError("billing-provider-error", status=502)
        return value

    def verify_webhook_signature(self, body: bytes, signature_header: str) -> None:
        secret = self._settings.stripe_webhook_secret
        if not secret:
            raise BillingError("billing-not-configured", status=503)
        if not isinstance(signature_header, str) or not signature_header.strip():
            raise BillingError("invalid-webhook-signature", status=400)
        timestamp: int | None = None
        signatures: list[str] = []
        for part in signature_header.split(","):
            key, sep, value = part.strip().partition("=")
            if not sep:
                continue
            if key == "t" and value.isdigit():
                timestamp = int(value)
            elif key == "v1" and _SIGNATURE_RE.fullmatch(value):
                signatures.append(value)
        if timestamp is None or not signatures:
            raise BillingError("invalid-webhook-signature", status=400)
        if abs(int(time.time()) - timestamp) > _WEBHOOK_TOLERANCE_SECONDS:
            raise BillingError("invalid-webhook-signature", status=400)
        signed = str(timestamp).encode("ascii") + b"." + body
        expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
        if not any(hmac.compare_digest(expected, candidate) for candidate in signatures):
            raise BillingError("invalid-webhook-signature", status=400)

    def handle_webhook(self, body: bytes, signature_header: str) -> dict[str, Any]:
        if len(body) > _MAX_PROVIDER_RESPONSE:
            raise BillingError("webhook-too-large", status=413)
        self.verify_webhook_signature(body, signature_header)
        try:
            event = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise BillingError("invalid-webhook-payload", status=400) from None
        if not isinstance(event, dict):
            raise BillingError("invalid-webhook-payload", status=400)
        event_id = event.get("id")
        event_type = event.get("type")
        data = event.get("data")
        obj = data.get("object") if isinstance(data, dict) else None
        if (not isinstance(event_id, str) or not event_id or len(event_id) > 200
                or not isinstance(event_type, str) or not isinstance(obj, dict)):
            raise BillingError("invalid-webhook-payload", status=400)
        existing = self._db.query_one("SELECT id FROM billing_events WHERE id=?", (event_id,))
        if existing is not None:
            return {"ok": True, "received": True, "duplicate": True}
        tenant_id = self._process_event(event_type, obj)
        self._db.execute(
            "INSERT INTO billing_events(id,event_type,tenant_id,processed_at) VALUES(?,?,?,?)",
            (event_id, event_type, tenant_id, _iso_now()),
        )
        return {"ok": True, "received": True, "duplicate": False}

    def _process_event(self, event_type: str, obj: dict[str, Any]) -> str | None:
        if event_type in {"checkout.session.completed", "checkout.session.async_payment_succeeded"}:
            return self._checkout_completed(event_type, obj)
        if event_type == "checkout.session.async_payment_failed":
            metadata = self._metadata(obj)
            tenant_id = metadata.get("tenant_id") or obj.get("client_reference_id")
            plan_id = metadata.get("plan_id")
            if not isinstance(tenant_id, str) or not tenant_id or not isinstance(plan_id, str):
                return None
            if plan_id not in PAID_PLAN_IDS:
                return None
            self._activate(
                tenant_id=tenant_id, plan_id=plan_id, active=False,
                billing_status="past_due",
                customer_id=obj.get("customer") if isinstance(obj.get("customer"), str) else None,
                subscription_id=(obj.get("subscription") if isinstance(obj.get("subscription"), str) else None),
                price_id=self._plans[plan_id].price_id if plan_id in self._plans else None,
                current_period_end=None,
            )
            return tenant_id
        if event_type in {
            "customer.subscription.created",
            "customer.subscription.updated",
            "customer.subscription.deleted",
        }:
            return self._subscription_event(event_type, obj)
        if event_type in {"invoice.paid", "invoice.payment_succeeded", "invoice.payment_failed"}:
            return self._invoice_event(event_type, obj)
        return None

    @staticmethod
    def _metadata(obj: Mapping[str, Any]) -> dict[str, Any]:
        metadata = obj.get("metadata")
        return metadata if isinstance(metadata, dict) else {}

    def _checkout_completed(self, event_type: str, obj: dict[str, Any]) -> str | None:
        metadata = self._metadata(obj)
        tenant_id = metadata.get("tenant_id") or obj.get("client_reference_id")
        plan_id = metadata.get("plan_id")
        if not isinstance(tenant_id, str) or not tenant_id or not isinstance(plan_id, str):
            return None
        if plan_id not in PAID_PLAN_IDS:
            return None
        if event_type == "checkout.session.completed" and obj.get("payment_status") not in {
            "paid", "no_payment_required",
        }:
            return None
        config = self._plans.get(plan_id)
        self._activate(
            tenant_id=tenant_id, plan_id=plan_id, active=True,
            billing_status="active",
            customer_id=obj.get("customer") if isinstance(obj.get("customer"), str) else None,
            subscription_id=(obj.get("subscription") if isinstance(obj.get("subscription"), str) else None),
            price_id=config.price_id if config is not None else None,
            current_period_end=None,
        )
        return tenant_id

    def _subscription_event(self, event_type: str, obj: dict[str, Any]) -> str | None:
        metadata = self._metadata(obj)
        subscription_id = obj.get("id") if isinstance(obj.get("id"), str) else None
        tenant_id = metadata.get("tenant_id")
        plan_id = metadata.get("plan_id")
        existing = self._billing_row(subscription_id=subscription_id) if subscription_id else None
        if not isinstance(tenant_id, str) or not tenant_id:
            tenant_id = existing["tenant_id"] if existing is not None else None
        if not isinstance(plan_id, str) or not plan_id:
            plan_id = existing["plan_id"] if existing is not None else None
        if not isinstance(tenant_id, str) or not tenant_id or not isinstance(plan_id, str):
            return None
        if plan_id not in PAID_PLAN_IDS:
            return None
        provider_status = obj.get("status")
        if event_type == "customer.subscription.deleted" or provider_status in {
            "canceled", "unpaid", "incomplete_expired", "paused", "past_due", "incomplete",
        }:
            active = False
            billing_status = (
                "expired" if provider_status == "incomplete_expired"
                else "canceled" if event_type == "customer.subscription.deleted" or provider_status == "canceled"
                else "past_due"
            )
        elif provider_status in {"active", "trialing"} or provider_status is None:
            active = True
            billing_status = "active"
        else:
            active = False
            billing_status = "past_due"
        period_end = _period_end(obj.get("current_period_end"))
        if period_end is None:
            items = obj.get("items")
            data = items.get("data") if isinstance(items, dict) else None
            if isinstance(data, list) and data and isinstance(data[0], dict):
                period_end = _period_end(data[0].get("current_period_end"))
        config = self._plans.get(plan_id)
        self._activate(
            tenant_id=tenant_id, plan_id=plan_id, active=active,
            billing_status=billing_status,
            customer_id=(obj.get("customer") if isinstance(obj.get("customer"), str)
                         else existing["customer_id"] if existing is not None else None),
            subscription_id=subscription_id,
            price_id=(config.price_id if config is not None else
                      existing["price_id"] if existing is not None else None),
            current_period_end=period_end,
        )
        return tenant_id

    def _invoice_event(self, event_type: str, obj: dict[str, Any]) -> str | None:
        subscription_id = obj.get("subscription")
        if not isinstance(subscription_id, str) or not subscription_id:
            parent = obj.get("parent")
            details = parent.get("subscription_details") if isinstance(parent, dict) else None
            subscription_id = details.get("subscription") if isinstance(details, dict) else None
        if not isinstance(subscription_id, str) or not subscription_id:
            return None
        existing = self._billing_row(subscription_id=subscription_id)
        if existing is None:
            return None
        active = event_type != "invoice.payment_failed"
        self._activate(
            tenant_id=str(existing["tenant_id"]),
            plan_id=str(existing["plan_id"]),
            active=active,
            billing_status="active" if active else "past_due",
            customer_id=existing["customer_id"],
            subscription_id=subscription_id,
            price_id=existing["price_id"],
            current_period_end=existing["current_period_end"],
        )
        return str(existing["tenant_id"])

    def _billing_row(self, *, subscription_id: str | None = None) -> Mapping[str, Any] | None:
        if not subscription_id:
            return None
        return self._db.query_one(
            """SELECT tenant_id,customer_id,subscription_id,price_id,plan_id,
                      status,current_period_end
               FROM billing_subscriptions WHERE provider='stripe' AND subscription_id=?""",
            (subscription_id,),
        )

    def _activate(self, *, tenant_id: str, plan_id: str, active: bool,
                  billing_status: str, customer_id: str | None,
                  subscription_id: str | None, price_id: str | None,
                  current_period_end: str | None) -> None:
        tenant = self._db.query_one("SELECT status FROM tenants WHERE id=?", (tenant_id,))
        if tenant is None or tenant["status"] != "active":
            return
        try:
            self._entitlements.assign_self_hosted(
                tenant_id, plan_id, status="active" if active else "suspended",
            )
        except EntitlementError as exc:
            raise BillingError("billing-plan-invalid", status=400) from exc
        now = _iso_now()
        existing = self._db.query_one(
            """SELECT customer_id,subscription_id,price_id,current_period_end
               FROM billing_subscriptions WHERE tenant_id=?""",
            (tenant_id,),
        )
        if existing is not None:
            customer_id = customer_id or existing["customer_id"]
            subscription_id = subscription_id or existing["subscription_id"]
            price_id = price_id or existing["price_id"]
            current_period_end = current_period_end or existing["current_period_end"]
        self._db.execute(
            """INSERT INTO billing_subscriptions(tenant_id,provider,customer_id,
               subscription_id,price_id,plan_id,status,current_period_end,
               created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(tenant_id) DO UPDATE SET
               provider=excluded.provider,customer_id=excluded.customer_id,
               subscription_id=excluded.subscription_id,price_id=excluded.price_id,
               plan_id=excluded.plan_id,status=excluded.status,
               current_period_end=excluded.current_period_end,
               updated_at=excluded.updated_at""",
            (
                tenant_id, "stripe", customer_id, subscription_id, price_id,
                plan_id, billing_status, current_period_end, now, now,
            ),
        )
