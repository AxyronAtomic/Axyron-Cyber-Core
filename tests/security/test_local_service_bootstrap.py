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


class BootstrapCapabilityConflictTests(unittest.TestCase):
    def _manifest(self):
        return AgentManifest(
            agent_id="scan-agent", name="Scan Agent",
            supported_task_types=frozenset({"network.scan"}),
        )

    def _paths(self, directory):
        return {
            "identity_db": Path(directory) / "identity.sqlite3",
            "audit_db": Path(directory) / "audit.sqlite3",
            "capability_db": Path(directory) / "capabilities.sqlite3",
        }

    def test_conflicting_existing_capability_is_rejected(self):
        from core.permissions.capability import Capability
        from core.permissions.sqlite_store import SQLiteCapabilityStore
        with tempfile.TemporaryDirectory() as d:
            paths = self._paths(d)
            store = SQLiteCapabilityStore(paths["capability_db"])
            store.grant(Capability(
                "bootstrap:operator-1:scan-agent:network.scan", "operator-1",
                "task.execute", "task:network.scan:different-target",
            ))
            store.close()
            with self.assertRaisesRegex(ValueError, "scope mismatch"):
                bootstrap_local_admin(principal_id="operator-1", agent_manifest=self._manifest(), **paths)

    def test_revoked_bootstrap_capability_is_not_reported_as_granted(self):
        from core.permissions.capability import Capability
        from core.permissions.sqlite_store import SQLiteCapabilityStore
        with tempfile.TemporaryDirectory() as d:
            paths = self._paths(d)
            store = SQLiteCapabilityStore(paths["capability_db"])
            store.grant(Capability(
                "bootstrap:operator-1:scan-agent:network.scan", "operator-1",
                "task.execute", "task:network.scan:*", agent_id="scan-agent",
            ))
            store.revoke("bootstrap:operator-1:scan-agent:network.scan")
            store.close()
            with self.assertRaisesRegex(ValueError, "revoked"):
                bootstrap_local_admin(principal_id="operator-1", agent_manifest=self._manifest(), **paths)


class BootstrapCapabilityCompatibilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_bootstrapped_task_type_wildcard_authorizes_concrete_target(self):
        import asyncio
        from core.contracts import TaskRequest

        with tempfile.TemporaryDirectory() as d:
            manifest = AgentManifest(
                agent_id="scan-agent",
                name="Scan Agent",
                supported_task_types=frozenset({"network.scan"}),
            )
            result = bootstrap_local_admin(
                principal_id="operator-1",
                identity_db=Path(d) / "identity.sqlite3",
                audit_db=Path(d) / "audit.sqlite3",
                capability_db=Path(d) / "capabilities.sqlite3",
                agent_manifest=manifest,
            )
            handle = initialize_local_security_runtime(
                identity_db=Path(d) / "identity.sqlite3",
                audit_db=Path(d) / "audit.sqlite3",
                capability_db=Path(d) / "capabilities.sqlite3",
            )
            try:
                handle.runtime.authorizer.register_agent(manifest)
                context = handle.identities.authenticate(result.credential)
                decision = await handle.runtime.authorize(
                    TaskRequest("network.scan", "example.com", "operator-1"),
                    "scan-agent",
                    auth_context=context,
                    agent_manifest=manifest,
                )
                self.assertTrue(decision.allowed)
            finally:
                handle.close()


if __name__ == "__main__":
    unittest.main()
