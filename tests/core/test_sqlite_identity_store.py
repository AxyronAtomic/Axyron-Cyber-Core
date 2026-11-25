"""Regression tests for durable principal and credential lifecycle."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.identity.models import AuthContext, PrincipalType, SecurityPrincipal
from core.identity.sqlite_store import SQLiteIdentityStore


class SQLiteIdentityStoreTests(unittest.TestCase):
    def test_credentials_survive_restart_without_storing_bearer_token(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.db"
            store = SQLiteIdentityStore(path)
            store.register(SecurityPrincipal("analyst-1", PrincipalType.LOCAL_USER))
            credential = store.issue_credential("analyst-1")
            context = store.authenticate(credential)
            self.assertIsNotNone(context)
            self.assertTrue(store.validate_context(context))
            stored = store._connection.execute(
                "SELECT credential_id FROM identity_credentials"
            ).fetchone()[0]
            self.assertNotEqual(stored, credential)
            self.assertEqual(len(stored), 64)
            store.close()

            reopened = SQLiteIdentityStore(path)
            restored = reopened.authenticate(credential)
            self.assertIsNotNone(restored)
            self.assertEqual(restored.principal.principal_id, "analyst-1")
            self.assertTrue(reopened.validate_context(restored))
            self.assertTrue(reopened.integrity_check())
            reopened.close()

    def test_revocation_invalidates_existing_context_and_token_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.db"
            store = SQLiteIdentityStore(path)
            store.register(SecurityPrincipal("analyst-2", PrincipalType.LOCAL_USER))
            credential = store.issue_credential("analyst-2")
            context = store.authenticate(credential)
            store.revoke_credential(credential)
            self.assertFalse(store.validate_context(context))
            self.assertIsNone(store.authenticate(credential))
            store.close()
            reopened = SQLiteIdentityStore(path)
            self.assertIsNone(reopened.authenticate(credential))
            reopened.close()

    def test_disabled_principal_cannot_authenticate_or_receive_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteIdentityStore(Path(directory) / "identity.db")
            store.register(SecurityPrincipal("service-1", PrincipalType.LOCAL_SERVICE))
            credential = store.issue_credential("service-1")
            self.assertTrue(store.set_enabled("service-1", False))
            self.assertIsNone(store.authenticate(credential))
            self.assertIsNone(store.get("service-1"))
            with self.assertRaises(ValueError):
                store.issue_credential("service-1")
            self.assertFalse(store.validate_context(AuthContext.now(
                SecurityPrincipal("service-1", PrincipalType.LOCAL_SERVICE), "0" * 64
            )))
            store.close()

    def test_unknown_principal_and_duplicate_registration_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteIdentityStore(Path(directory) / "identity.db")
            with self.assertRaises(ValueError):
                store.issue_credential("missing")
            principal = SecurityPrincipal("agent-1", PrincipalType.AGENT)
            store.register(principal)
            with self.assertRaises(sqlite3.IntegrityError):
                store.register(principal)
            self.assertIsNone(store.authenticate("not-a-token"))
            store.close()

    def test_closed_store_rejects_access(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteIdentityStore(Path(directory) / "identity.db")
            store.close()
            with self.assertRaises(RuntimeError):
                store.get("anything")


    def test_unsupported_schema_version_fails_closed_without_rewriting_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.db"
            connection = sqlite3.connect(path)
            connection.execute(
                "CREATE TABLE identity_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            connection.execute(
                "INSERT INTO identity_metadata(key,value) VALUES('schema_version','999')"
            )
            connection.commit()
            connection.close()

            with self.assertRaisesRegex(RuntimeError, "unsupported.*schema"):
                SQLiteIdentityStore(path)

            check = sqlite3.connect(path)
            version = check.execute(
                "SELECT value FROM identity_metadata WHERE key='schema_version'"
            ).fetchone()[0]
            tables = {row[0] for row in check.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            check.close()
            self.assertEqual(version, "999")
            self.assertEqual(tables, {"identity_metadata"})

    def test_identity_store_rejects_invalid_timeout_and_corrupt_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.db"
            for timeout in (0, -1, True, float("nan")):
                with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                    SQLiteIdentityStore(path, timeout_seconds=timeout)

            path.write_bytes(b"not a sqlite database")
            with self.assertRaises(sqlite3.DatabaseError):
                SQLiteIdentityStore(path)


if __name__ == "__main__":
    unittest.main()
