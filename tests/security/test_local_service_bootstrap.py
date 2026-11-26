from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.contracts import AgentManifest
from core.service.bootstrap import bootstrap_local_admin
from core.service.local_api import initialize_local_identity_store, initialize_local_security_runtime


class LocalServiceBootstrapTests(unittest.TestCase):
    def test_bootstrap_creates_principal_issues_credential_and_grants_manifest_caps(self):
        with tempfile.TemporaryDirectory() as d:
            manifest = AgentManifest(
                agent_id="admin-agent",
                name="Admin Agent",
                supported_task_types=frozenset({"identity.principal.create", "identity.credential.issue"}),
            )
            result = bootstrap_local_admin(
                principal_id="operator-1",
                identity_db=Path(d) / "identity.sqlite3",
                audit_db=Path(d) / "audit.sqlite3",
                capability_db=Path(d) / "capabilities.sqlite3",
                agent_manifest=manifest,
            )
            self.assertEqual(result.principal_id, "operator-1")
            self.assertTrue(result.credential)
            self.assertEqual(len(result.capability_ids), 2)

            identities = initialize_local_identity_store(Path(d) / "identity.sqlite3")
            try:
                context = identities.authenticate(result.credential)
                self.assertIsNotNone(context)
                self.assertEqual(context.principal.principal_id, "operator-1")
            finally:
                identities.close()

            handle = initialize_local_security_runtime(
                identity_db=Path(d) / "identity.sqlite3",
                audit_db=Path(d) / "audit.sqlite3",
                capability_db=Path(d) / "capabilities.sqlite3",
            )
            try:
                self.assertTrue(handle.capabilities.allows(
                    "operator-1", "task.execute", "task:identity.principal.create:*", agent_id="admin-agent"
                ))
            finally:
                handle.close()

    def test_bootstrap_rejects_empty_principal(self):
        with self.assertRaises(ValueError):
            bootstrap_local_admin(principal_id=" ")


if __name__ == "__main__":
    unittest.main()
