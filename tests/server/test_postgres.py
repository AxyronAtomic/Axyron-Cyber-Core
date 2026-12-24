"""PostgreSQL adapter and migration checks.

The suite is skipped unless ``AXYRON_TEST_POSTGRES_URL`` points at a
disposable PostgreSQL database. It never truncates or drops existing tables:
rows use random identifiers and are removed again by the tests that create
them. CI runs it against a fresh service container.
"""
from __future__ import annotations

import os
import unittest
import uuid

from core.server.db import Database

POSTGRES_URL = os.environ.get("AXYRON_TEST_POSTGRES_URL", "").strip()


@unittest.skipUnless(POSTGRES_URL, "set AXYRON_TEST_POSTGRES_URL to run")
class PostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.db = Database(POSTGRES_URL)
        cls.applied = cls.db.migrate()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.db.close()

    def test_migrations_are_idempotent(self) -> None:
        self.assertIn(self.applied, (0, 1, 2, 3, 4))
        self.assertEqual(self.db.migrate(), 0)
        self.assertEqual(self.db.schema_version(), "0004_billing")

    def test_expected_schema_exists(self) -> None:
        rows = self.db.query_all(
            "SELECT table_name FROM information_schema.tables WHERE table_schema='public'")
        tables = {str(row["table_name"]) for row in rows}
        self.assertTrue({
            "tenants", "local_users", "devices", "sessions", "entitlements",
            "self_hosted_subscriptions", "billing_subscriptions", "billing_events",
            "usage_reservations", "jobs", "job_events", "approvals", "artifacts",
            "artifact_objects", "audit_events", "worker_heartbeats",
            "schema_migrations",
        }.issubset(tables))

    def test_placeholders_and_transactions_work(self) -> None:
        tenant_id = str(uuid.uuid4())
        with self.db.transaction() as tx:
            tx.execute(
                "INSERT INTO tenants(id,name,platform_account_id,status,created_at)"
                " VALUES(?,?,?,?,?)",
                (tenant_id, "Pg Tenant", None, "active", "2026-01-01T00:00:00+00:00"),
            )
            row = tx.query_one("SELECT id,name FROM tenants WHERE id=?", (tenant_id,))
            self.assertIsNotNone(row)
            assert row is not None
            self.assertEqual(row["name"], "Pg Tenant")
        self.db.execute("DELETE FROM tenants WHERE id=?", (tenant_id,))
        self.assertIsNone(self.db.query_one("SELECT id FROM tenants WHERE id=?", (tenant_id,)))

    def test_foreign_keys_are_enforced(self) -> None:
        with self.assertRaises(Exception):
            self.db.execute(
                "INSERT INTO local_users(id,tenant_id,email,display_name,password_hash,"
                "role,status,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), "missing-tenant", "pg@example.com", "Pg",
                 "x", "owner", "active", "2026-01-01T00:00:00+00:00"),
            )

    def test_connection_pool_handles_concurrent_queries(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        pooled = Database(POSTGRES_URL, pool_size=4)
        try:
            def query(value: int) -> int:
                row = pooled.query_one("SELECT ?::int AS value", (value,))
                assert row is not None
                return int(row["value"])

            with ThreadPoolExecutor(max_workers=32) as executor:
                results = list(executor.map(query, range(128)))
            self.assertEqual(results, list(range(128)))
        finally:
            pooled.close()


if __name__ == "__main__":
    unittest.main()
