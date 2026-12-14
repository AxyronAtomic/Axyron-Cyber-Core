"""Entitlement snapshot verification must fail closed."""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.entitlements import (
    EntitlementError,
    EntitlementService,
    SubscriptionRequired,
    verify_entitlement_token,
)
from core.server.plans import PlanError

from tests.server.support import (
    TEST_KEY_ID,
    entitlement_token,
    make_db,
    make_keypair,
    write_keystore,
)

NOW = 1_800_000_000


class EntitlementVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.private, public = make_keypair()
        self.keys = {TEST_KEY_ID: public}

    def _verify(self, token: str, **kwargs):
        return verify_entitlement_token(token, self.keys, now=NOW, **kwargs)

    def test_valid_token_is_accepted(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW)
        entitlement = self._verify(token, expected_tenant_id="tenant-1")
        self.assertEqual(entitlement.tenant_id, "tenant-1")
        self.assertEqual(entitlement.plan_id, "advanced")
        self.assertEqual(entitlement.limits["concurrent_jobs"], 5)
        self.assertTrue(entitlement.is_active(NOW))
        entitlement.require_active(NOW)

    def test_tampered_payload_is_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW)
        head, payload, signature = token.split(".")
        replacement = payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB")
        with self.assertRaises(EntitlementError):
            self._verify(f"{head}.{replacement}.{signature}")

    def test_unknown_key_id_is_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW, key_id="other-key")
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_wrong_issuer_is_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW,
                                  iss="https://evil.example.com")
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_wrong_product_is_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW, product="other")
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_tenant_binding_is_enforced(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW)
        with self.assertRaises(EntitlementError):
            self._verify(token, expected_tenant_id="tenant-2")

    def test_free_plan_is_rejected(self) -> None:
        for plan in ("free", "trial", "community", ""):
            token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW,
                                      plan_id=plan or "free")
            with self.assertRaises(SubscriptionRequired):
                self._verify(token)

    def test_unknown_plan_is_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW, plan_id="platinum")
        with self.assertRaises(SubscriptionRequired):
            self._verify(token)

    def test_snapshot_lifetime_is_bounded(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW,
                                  lifetime=25 * 3600)
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_inconsistent_time_claims_are_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW,
                                  period_start=NOW, period_end=NOW - 10)
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_not_yet_valid_is_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW + 600)
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_limit_override_is_applied(self) -> None:
        token = entitlement_token(
            self.private, tenant_id="tenant-1", now=NOW,
            limits={"executions_per_month": 1234},
        )
        entitlement = self._verify(token)
        self.assertEqual(entitlement.limits["executions_per_month"], 1234)
        self.assertEqual(entitlement.limits["concurrent_jobs"], 5)

    def test_unknown_limit_is_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW,
                                  limits={"unlimited_everything": 1})
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_out_of_range_limit_is_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW,
                                  limits={"concurrent_jobs": 0})
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_contract_plan_requires_explicit_limits(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW,
                                  plan_id="enterprise")
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_invalid_status_is_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW, status="trialing")
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_invalid_agent_id_is_rejected(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW,
                                  agents=["agent.good", "bad agent/../id"])
        with self.assertRaises(EntitlementError):
            self._verify(token)

    def test_period_key_is_month(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=NOW)
        entitlement = self._verify(token)
        self.assertRegex(entitlement.period_key(), r"^\d{4}-\d{2}$")


class EntitlementServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.private, public = make_keypair()
        self.keystore = write_keystore(self.root / "keys.json", public)
        self.db = make_db(self.root)
        self.clock = NOW
        self.service = EntitlementService(
            self.db, keys_path=str(self.keystore), platform_client=None,
            clock=lambda: self.clock,
        )
        self.db.execute(
            "INSERT INTO tenants(id,name,platform_account_id,status,created_at) VALUES(?,?,?,?,?)",
            ("tenant-1", "Tenant One", "acct-1", "active", "2026-01-01T00:00:00+00:00"),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_ingest_persists_and_get_returns_snapshot(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=self.clock)
        self.service.ingest(token, expected_tenant_id="tenant-1")
        fetched = self.service.get("tenant-1")
        self.assertEqual(fetched.tenant_id, "tenant-1")
        self.assertEqual(fetched.plan_id, "advanced")
        self.assertTrue(self.service.has_trust_anchors)

    def test_get_fails_closed_for_unknown_tenant(self) -> None:
        with self.assertRaises(SubscriptionRequired):
            self.service.get("tenant-unknown")

    def test_get_fails_closed_after_snapshot_expiry(self) -> None:
        token = entitlement_token(self.private, tenant_id="tenant-1", now=self.clock)
        self.service.ingest(token, expected_tenant_id="tenant-1")
        self.clock = NOW + 7200
        with self.assertRaises(SubscriptionRequired):
            self.service.get("tenant-1")

    def test_peek_returns_none_when_missing(self) -> None:
        self.assertIsNone(self.service.peek("tenant-1"))

    def test_empty_trust_set_is_rejected(self) -> None:
        empty = self.root / "empty.json"
        empty.write_text("{}", encoding="utf-8")
        with self.assertRaises(EntitlementError):
            EntitlementService(self.db, keys_path=str(empty))

    def test_plan_error_is_not_leaked_as_success(self) -> None:
        # normalize_limits is a separate public guard; ensure a bad plan raises.
        from core.server.plans import require_paid_plan

        with self.assertRaises(PlanError):
            require_paid_plan("free")


if __name__ == "__main__":
    unittest.main()
