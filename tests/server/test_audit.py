"""Append-only audit chain behaviour and tenant scoping."""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.audit import AuditService

from tests.server.support import make_db


class AuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = make_db(self.root)
        for tenant in ("tenant-1", "tenant-2"):
            self.db.execute(
                "INSERT INTO tenants(id,name,platform_account_id,status,created_at) VALUES(?,?,?,?,?)",
                (tenant, tenant, f"acct-{tenant}", "active", "2026-01-01T00:00:00+00:00"),
            )
        self.audit = AuditService(self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _append(self, tenant: str = "tenant-1", **overrides):
        payload = {
            "tenant_id": tenant, "actor_user_id": "user-1", "actor_type": "user",
            "action": "job.submit", "resource": "agent:agent.python_engineering_agent",
            "decision": "allow", "reason": "policy satisfied",
        }
        payload.update(overrides)
        return self.audit.append(**payload)

    def test_append_and_verify(self) -> None:
        first = self._append()
        second = self._append(action="job.view")
        self.assertTrue(first["hash"])
        self.assertNotEqual(first["hash"], second["hash"])
        self.assertTrue(self.audit.verify("tenant-1"))
        events = self.audit.list("tenant-1")
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["action"], "job.view")

    def test_tampering_breaks_the_chain(self) -> None:
        self._append()
        self._append(action="job.view")
        self.assertTrue(self.audit.verify("tenant-1"))
        self.db.execute(
            "UPDATE audit_events SET reason='tampered' WHERE action='job.view'")
        self.assertFalse(self.audit.verify("tenant-1"))

    def test_chains_are_independent_per_tenant(self) -> None:
        self._append("tenant-1")
        self._append("tenant-2")
        self._append("tenant-1", action="job.view")
        self._append("tenant-2", action="job.view")
        self.assertTrue(self.audit.verify("tenant-1"))
        self.assertTrue(self.audit.verify("tenant-2"))
        self.assertEqual(len(self.audit.list("tenant-1")), 2)
        self.assertEqual(len(self.audit.list("tenant-2")), 2)

    def test_secrets_are_redacted(self) -> None:
        event = self._append(reason="token=super-secret-token-value")
        self.assertNotIn("super-secret-token-value", event["reason"])
        self.assertIn("[REDACTED]", event["reason"])

    def test_invalid_decision_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._append(decision="maybe")

    def test_tenant_id_is_required(self) -> None:
        with self.assertRaises(ValueError):
            self._append(tenant="")

    def test_filters(self) -> None:
        self._append(action="job.submit", job_id="job-1")
        self._append(action="job.view", job_id="job-1")
        self._append(action="job.submit", job_id="job-2")
        self.assertEqual(len(self.audit.list("tenant-1", action="job.submit")), 2)
        self.assertEqual(len(self.audit.list("tenant-1", job_id="job-1")), 2)
        self.assertEqual(len(self.audit.list("tenant-1", limit=1)), 1)


if __name__ == "__main__":
    unittest.main()
