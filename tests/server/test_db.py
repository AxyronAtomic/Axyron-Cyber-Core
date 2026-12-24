"""Migration runner and database adapter invariants."""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.config import ServerConfigError
from core.server.db import Database, DatabaseError, _statements

EXPECTED_TABLES = {
    "tenants", "local_users", "devices", "sessions", "entitlements",
    "self_hosted_subscriptions", "billing_subscriptions", "billing_events",
    "usage_reservations", "jobs", "job_events", "approvals", "artifacts",
    "artifact_objects", "audit_events", "worker_heartbeats", "schema_migrations",
}

EXPECTED_SELF_HOSTED_COLUMNS = {
    "tenant_id", "account_id", "plan_id", "status", "limits_json",
    "agents_json", "tool_access", "created_at", "updated_at",
}


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_migrations_apply_once(self) -> None:
        db = Database(f"sqlite:///{self.root}/db.sqlite")
        self.assertEqual(db.migrate(), 4)
        self.assertEqual(db.migrate(), 0)
        self.assertEqual(db.schema_version(), "0004_billing")

    def test_migrations_are_idempotent_across_instances(self) -> None:
        url = f"sqlite:///{self.root}/db.sqlite"
        Database(url).migrate()
        second = Database(url)
        self.assertEqual(second.migrate(), 0)
        self.assertEqual(second.schema_version(), "0004_billing")

    def test_self_hosted_subscription_columns_exist(self) -> None:
        db = Database(f"sqlite:///{self.root}/db.sqlite")
        db.migrate()
        columns = {
            row["name"] for row in db.query_all("PRAGMA table_info(self_hosted_subscriptions)")
        }
        self.assertEqual(columns, EXPECTED_SELF_HOSTED_COLUMNS)

    def test_expected_schema_is_created(self) -> None:
        db = Database(f"sqlite:///{self.root}/db.sqlite")
        db.migrate()
        tables = {
            row["name"] for row in db.query_all(
                "SELECT name FROM sqlite_master WHERE type='table'")
        }
        self.assertTrue(EXPECTED_TABLES.issubset(tables))

    def test_foreign_keys_are_enforced(self) -> None:
        db = Database(f"sqlite:///{self.root}/db.sqlite")
        db.migrate()
        with self.assertRaises(Exception):
            db.execute(
                "INSERT INTO local_users(id,tenant_id,email,display_name,password_hash,role,status,created_at)"
                " VALUES(?,?,?,?,?,?,?,?)",
                ("u", "missing-tenant", "a@example.com", "A", "x", "owner", "active", "now"),
            )

    def test_database_url_is_required(self) -> None:
        with self.assertRaises(ServerConfigError):
            Database("")
        with self.assertRaises(ServerConfigError):
            Database("mysql://localhost/db")

    def test_sqlite_url_forms(self) -> None:
        absolute = self.root / "a.sqlite"
        db = Database(f"sqlite:///{absolute}")
        self.assertEqual(db.sqlite_path, absolute)
        self.assertEqual(db.dialect, "sqlite")

    def test_postgres_url_is_accepted_without_connecting(self) -> None:
        db = Database("postgresql://user:pass@localhost/axyron")
        self.assertEqual(db.dialect, "postgresql")
        self.assertIsNone(db.sqlite_path)

    def test_postgres_pool_size_is_validated(self) -> None:
        for bad in (0, -1, True):
            with self.subTest(pool_size=bad):
                with self.assertRaises(ValueError):
                    Database("postgresql://user:pass@localhost/axyron", pool_size=bad)
        self.assertEqual(
            Database("postgresql://user:pass@localhost/axyron", pool_size=25)._pool_size,
            25,
        )

    def test_missing_driver_is_reported_safely(self) -> None:
        import importlib.util

        if (importlib.util.find_spec("psycopg") is not None
                or importlib.util.find_spec("psycopg2") is not None):
            self.skipTest("a PostgreSQL driver is installed")
        db = Database("postgresql://user:pass@localhost/axyron")
        with self.assertRaises(DatabaseError):
            db.query_all("SELECT 1")

    def test_statement_splitter(self) -> None:
        script = """
        -- comment
        CREATE TABLE a (x TEXT);
        CREATE TABLE b (y TEXT);

        INSERT INTO a(x) VALUES('semi;colon');
        """
        statements = _statements(script)
        self.assertEqual(len(statements), 3)
        self.assertTrue(statements[0].startswith("CREATE TABLE a"))
        self.assertIn("semi;colon", statements[2])


if __name__ == "__main__":
    unittest.main()
