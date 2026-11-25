from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core.permissions.capability import Capability
from core.permissions.sqlite_store import SQLiteCapabilityStore


class SQLiteCapabilityStoreTests(unittest.TestCase):
    def test_grant_survives_restart_and_revocation_is_durable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capabilities.sqlite3"
            store = SQLiteCapabilityStore(path)
            store.grant(Capability(
                "cap-1", "operator", "task.execute",
                "task:maintenance.status:local", agent_id="status-agent",
            ))
            self.assertTrue(store.allows(
                "operator", "task.execute", "task:maintenance.status:local",
                agent_id="status-agent",
            ))
            self.assertFalse(store.allows(
                "operator", "task.execute", "task:maintenance.status:local",
                agent_id="other-agent",
            ))
            self.assertFalse(store.allows(
                "operator", "task.execute", "task:maintenance.status:other",
                agent_id="status-agent",
            ))
            store.close()

            reopened = SQLiteCapabilityStore(path)
            try:
                self.assertTrue(reopened.integrity_check())
                self.assertTrue(reopened.allows(
                    "operator", "task.execute", "task:maintenance.status:local",
                    agent_id="status-agent",
                ))
                reopened.revoke("cap-1")
                self.assertFalse(reopened.allows(
                    "operator", "task.execute", "task:maintenance.status:local",
                    agent_id="status-agent",
                ))
            finally:
                reopened.close()

            final = SQLiteCapabilityStore(path)
            try:
                self.assertFalse(final.allows(
                    "operator", "task.execute", "task:maintenance.status:local",
                    agent_id="status-agent",
                ))
            finally:
                final.close()

    def test_expired_capability_is_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteCapabilityStore(Path(directory) / "caps.db")
            try:
                store.grant(Capability(
                    "expired", "operator", "task.execute", "resource",
                    expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
                ))
                self.assertFalse(store.allows("operator", "task.execute", "resource"))
            finally:
                store.close()

    def test_duplicate_id_is_rejected_without_corrupting_store(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteCapabilityStore(Path(directory) / "caps.db")
            grant = Capability("same", "operator", "task.execute", "resource")
            try:
                store.grant(grant)
                with self.assertRaises(Exception):
                    store.grant(grant)
                self.assertTrue(store.integrity_check())
                self.assertTrue(store.allows("operator", "task.execute", "resource"))
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
