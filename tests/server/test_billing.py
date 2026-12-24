"""Public signup, self-service checkout and signed billing webhooks."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import unittest
import urllib.parse
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.app import ServerApp
from core.server.http import Request
from tests.server.support import make_settings

PASSWORD = "correct horse battery staple"
WEBHOOK_SECRET = "whsec_test_123"
PLANS_JSON = json.dumps({
    "starter": {"price_id": "price_starter123", "label": "29 €/mes"},
})


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self.status = 200

    def read(self, size: int = -1) -> bytes:
        return self._payload if size < 0 else self._payload[:size]

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


class _FakeOpener:
    def __init__(self, response: dict) -> None:
        self.response = response
        self.requests: list = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        return _FakeResponse(json.dumps(self.response).encode("utf-8"))


def _request(app: ServerApp, method: str, path: str, *, body: bytes | None = None,
             json_body: dict | None = None, token: str | None = None,
             headers: dict[str, str] | None = None) -> Request:
    hdrs = dict(headers or {})
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("content-type", "application/json")
    if token:
        hdrs["authorization"] = f"Bearer {token}"
    return Request(
        method=method, path=path, raw_query="", headers=hdrs,
        body=body or b"", remote_ip="127.0.0.1", scheme="http", request_id="test",
    )


def _json(response) -> dict:
    return json.loads(response.body.decode("utf-8"))


def _signed_webhook(event: dict, secret: str = WEBHOOK_SECRET,
                    timestamp: int | None = None) -> tuple[bytes, str]:
    raw = json.dumps(event, separators=(",", ":")).encode("utf-8")
    ts = int(time.time()) if timestamp is None else timestamp
    signature = hmac.new(
        secret.encode("utf-8"), f"{ts}.".encode("ascii") + raw, hashlib.sha256,
    ).hexdigest()
    return raw, f"t={ts},v1={signature}"


class BillingRegistrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.app = ServerApp(make_settings(
            self.root,
            AXYRON_SERVER_AUTH_MODE="self_hosted",
            AXYRON_SERVER_PUBLIC_SIGNUP="1",
            AXYRON_SERVER_BILLING_MODE="stripe",
            AXYRON_STRIPE_SECRET_KEY="sk_test_123",
            AXYRON_STRIPE_WEBHOOK_SECRET=WEBHOOK_SECRET,
            AXYRON_STRIPE_PLANS_JSON=PLANS_JSON,
        ))
        self.opener = _FakeOpener({
            "id": "cs_test_123",
            "url": "https://checkout.stripe.com/c/pay/cs_test_123",
        })
        self.app.billing._opener = self.opener

    def tearDown(self) -> None:
        self.app.db.close()
        self._tmp.cleanup()

    def _register(self, email: str = "nuevo@example.com") -> dict:
        response = self.app.handle(_request(
            self.app, "POST", "/api/v1/auth/register",
            json_body={
                "organization_name": "Organización Nueva",
                "display_name": "Nuevo Usuario",
                "email": email,
                "password": PASSWORD,
            },
        ))
        self.assertEqual(response.status, 201, response.body)
        return _json(response)

    def test_public_info_exposes_signup_and_purchasable_plan(self) -> None:
        response = self.app.handle(_request(self.app, "GET", "/api/v1/public/info"))
        self.assertEqual(response.status, 200)
        payload = _json(response)
        self.assertTrue(payload["auth"]["signup"])
        self.assertTrue(payload["billing"]["enabled"])
        plans = {plan["plan_id"]: plan for plan in payload["plans"]}
        self.assertTrue(plans["starter"]["purchasable"])
        self.assertEqual(plans["starter"]["price_label"], "29 €/mes")
        self.assertFalse(plans["professional"]["purchasable"])

    def test_register_creates_tenant_owner_and_session(self) -> None:
        payload = self._register()
        self.assertEqual(payload["account"]["role"], "owner")
        self.assertEqual(payload["account"]["email"], "nuevo@example.com")
        self.assertIn("access_token", payload)
        me = self.app.handle(_request(
            self.app, "GET", "/api/v1/me", token=payload["access_token"],
        ))
        self.assertEqual(me.status, 200)
        me_payload = _json(me)
        self.assertEqual(me_payload["tenant"]["name"], "Organización Nueva")
        self.assertIsNone(me_payload["subscription"])
        self.assertTrue(me_payload["subscription_required"])
        rows = self.app.db.query_all(
            "SELECT action FROM audit_events WHERE tenant_id=?",
            (payload["account"]["tenant_id"],),
        )
        self.assertIn("auth.register", [row["action"] for row in rows])

    def test_duplicate_email_and_weak_password_are_rejected(self) -> None:
        self._register()
        duplicate = self.app.handle(_request(
            self.app, "POST", "/api/v1/auth/register",
            json_body={
                "organization_name": "Otra Org",
                "display_name": "Otro",
                "email": "nuevo@example.com",
                "password": PASSWORD,
            },
        ))
        self.assertEqual(duplicate.status, 409)
        self.assertEqual(_json(duplicate)["error"]["code"], "email-already-registered")
        weak = self.app.handle(_request(
            self.app, "POST", "/api/v1/auth/register",
            json_body={
                "organization_name": "Otra Org",
                "display_name": "Otro",
                "email": "otro@example.com",
                "password": "corta",
            },
        ))
        self.assertEqual(weak.status, 400)
        self.assertEqual(_json(weak)["error"]["code"], "password-too-weak")

    def test_checkout_creates_stripe_subscription_session(self) -> None:
        registered = self._register()
        response = self.app.handle(_request(
            self.app, "POST", "/api/v1/billing/checkout",
            token=registered["access_token"], json_body={"plan_id": "starter"},
        ))
        self.assertEqual(response.status, 200, response.body)
        payload = _json(response)
        self.assertEqual(payload["checkout_url"], "https://checkout.stripe.com/c/pay/cs_test_123")
        self.assertEqual(payload["session_id"], "cs_test_123")
        request = self.opener.requests[0]
        self.assertEqual(request.full_url, "https://api.stripe.com/v1/checkout/sessions")
        self.assertEqual(request.get_header("Authorization"), "Bearer sk_test_123")
        form = urllib.parse.parse_qs(request.data.decode("utf-8"))
        self.assertEqual(form["mode"], ["subscription"])
        self.assertEqual(form["client_reference_id"], [registered["account"]["tenant_id"]])
        self.assertEqual(form["line_items[0][price]"], ["price_starter123"])
        self.assertEqual(form["metadata[plan_id]"], ["starter"])
        self.assertEqual(form["subscription_data[metadata][tenant_id]"],
                         [registered["account"]["tenant_id"]])
        self.assertIn("pago=exito", form["success_url"][0])

    def test_checkout_rejects_unconfigured_plan_and_requires_auth(self) -> None:
        registered = self._register()
        bad_plan = self.app.handle(_request(
            self.app, "POST", "/api/v1/billing/checkout",
            token=registered["access_token"], json_body={"plan_id": "enterprise"},
        ))
        self.assertEqual(bad_plan.status, 400)
        self.assertEqual(_json(bad_plan)["error"]["code"], "plan-not-purchasable")
        unauth = self.app.handle(_request(
            self.app, "POST", "/api/v1/billing/checkout",
            json_body={"plan_id": "starter"},
        ))
        self.assertEqual(unauth.status, 401)

    def test_checkout_rejects_non_stripe_redirect(self) -> None:
        registered = self._register()
        self.opener.response = {"id": "cs_test_bad", "url": "https://evil.example/checkout"}
        response = self.app.handle(_request(
            self.app, "POST", "/api/v1/billing/checkout",
            token=registered["access_token"], json_body={"plan_id": "starter"},
        ))
        self.assertEqual(response.status, 502)
        self.assertEqual(_json(response)["error"]["code"], "billing-provider-error")

    def test_signed_webhook_activates_and_suspends_subscription(self) -> None:
        registered = self._register()
        tenant_id = registered["account"]["tenant_id"]
        token = registered["access_token"]
        checkout_event = {
            "id": "evt_checkout_1",
            "type": "checkout.session.completed",
            "data": {"object": {
                "id": "cs_test_123",
                "client_reference_id": tenant_id,
                "metadata": {"tenant_id": tenant_id, "plan_id": "starter"},
                "payment_status": "paid",
                "customer": "cus_test_1",
                "subscription": "sub_test_1",
            }},
        }
        body, signature = _signed_webhook(checkout_event)
        response = self.app.handle(_request(
            self.app, "POST", "/api/v1/billing/webhook", body=body,
            headers={"stripe-signature": signature},
        ))
        self.assertEqual(response.status, 200, response.body)
        self.assertFalse(_json(response)["duplicate"])
        me = _json(self.app.handle(_request(
            self.app, "GET", "/api/v1/me", token=token,
        )))
        self.assertEqual(me["subscription"]["plan_id"], "starter")
        self.assertEqual(me["subscription"]["status"], "active")
        row = self.app.db.query_one(
            "SELECT plan_id,status,subscription_id FROM billing_subscriptions WHERE tenant_id=?",
            (tenant_id,),
        )
        self.assertEqual(dict(row), {
            "plan_id": "starter", "status": "active", "subscription_id": "sub_test_1",
        })
        duplicate = self.app.handle(_request(
            self.app, "POST", "/api/v1/billing/webhook", body=body,
            headers={"stripe-signature": signature},
        ))
        self.assertEqual(duplicate.status, 200)
        self.assertTrue(_json(duplicate)["duplicate"])

        past_due_event = {
            "id": "evt_sub_1",
            "type": "customer.subscription.updated",
            "data": {"object": {
                "id": "sub_test_1",
                "status": "past_due",
                "customer": "cus_test_1",
                "metadata": {"tenant_id": tenant_id, "plan_id": "starter"},
            }},
        }
        body, signature = _signed_webhook(past_due_event)
        self.assertEqual(self.app.handle(_request(
            self.app, "POST", "/api/v1/billing/webhook", body=body,
            headers={"stripe-signature": signature},
        )).status, 200)
        me = _json(self.app.handle(_request(
            self.app, "GET", "/api/v1/me", token=token,
        )))
        self.assertIsNone(me["subscription"])
        self.assertTrue(me["subscription_required"])

        invoice_paid = {
            "id": "evt_invoice_1",
            "type": "invoice.paid",
            "data": {"object": {"subscription": "sub_test_1"}},
        }
        body, signature = _signed_webhook(invoice_paid)
        self.assertEqual(self.app.handle(_request(
            self.app, "POST", "/api/v1/billing/webhook", body=body,
            headers={"stripe-signature": signature},
        )).status, 200)
        me = _json(self.app.handle(_request(
            self.app, "GET", "/api/v1/me", token=token,
        )))
        self.assertEqual(me["subscription"]["status"], "active")

        deleted = {
            "id": "evt_sub_deleted",
            "type": "customer.subscription.deleted",
            "data": {"object": {
                "id": "sub_test_1",
                "status": "canceled",
                "metadata": {"tenant_id": tenant_id, "plan_id": "starter"},
            }},
        }
        body, signature = _signed_webhook(deleted)
        self.assertEqual(self.app.handle(_request(
            self.app, "POST", "/api/v1/billing/webhook", body=body,
            headers={"stripe-signature": signature},
        )).status, 200)
        self.assertIsNone(_json(self.app.handle(_request(
            self.app, "GET", "/api/v1/me", token=token,
        )))["subscription"])

    def test_webhook_rejects_invalid_and_stale_signatures(self) -> None:
        event = {"id": "evt_bad", "type": "ping", "data": {"object": {}}}
        body = json.dumps(event).encode("utf-8")
        for header in ("", "t=1,v1=deadbeef"):
            response = self.app.handle(_request(
                self.app, "POST", "/api/v1/billing/webhook", body=body,
                headers={"stripe-signature": header},
            ))
            self.assertEqual(response.status, 400)
            self.assertEqual(_json(response)["error"]["code"], "invalid-webhook-signature")
        stale_body, stale_signature = _signed_webhook(event, timestamp=int(time.time()) - 600)
        response = self.app.handle(_request(
            self.app, "POST", "/api/v1/billing/webhook", body=stale_body,
            headers={"stripe-signature": stale_signature},
        ))
        self.assertEqual(response.status, 400)


class BillingConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _settings(self, **overrides):
        return make_settings(
            self.root,
            AXYRON_SERVER_AUTH_MODE="self_hosted",
            **overrides,
        )

    def test_public_signup_can_be_enabled_without_platform_integration(self) -> None:
        settings = self._settings(AXYRON_SERVER_PUBLIC_SIGNUP="1")
        self.assertTrue(settings.public_signup)
        self.assertEqual(settings.billing_mode, "disabled")

    def test_stripe_requires_credentials_and_valid_plan_config(self) -> None:
        for overrides in (
            {"AXYRON_SERVER_BILLING_MODE": "stripe"},
            {
                "AXYRON_SERVER_BILLING_MODE": "stripe",
                "AXYRON_STRIPE_SECRET_KEY": "sk_test_123",
                "AXYRON_STRIPE_WEBHOOK_SECRET": WEBHOOK_SECRET,
                "AXYRON_STRIPE_PLANS_JSON": "{}",
            },
            {
                "AXYRON_SERVER_BILLING_MODE": "stripe",
                "AXYRON_STRIPE_SECRET_KEY": "sk_test_123",
                "AXYRON_STRIPE_WEBHOOK_SECRET": WEBHOOK_SECRET,
                "AXYRON_STRIPE_PLANS_JSON": '{"free":{"price_id":"price_x1234","label":"Gratis"}}',
            },
            {
                "AXYRON_SERVER_BILLING_MODE": "stripe",
                "AXYRON_STRIPE_SECRET_KEY": "sk_test_123",
                "AXYRON_STRIPE_WEBHOOK_SECRET": WEBHOOK_SECRET,
                "AXYRON_STRIPE_PLANS_JSON": '{"starter":{"price_id":"bad","label":"29"}',
            },
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(Exception):
                    self._settings(**overrides)


if __name__ == "__main__":
    unittest.main()
