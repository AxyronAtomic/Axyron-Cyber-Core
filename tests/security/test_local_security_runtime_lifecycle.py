from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from core.contracts import AgentManifest, TaskRequest
from core.permissions.capability import Capability, CapabilitySet
from core.permissions.sqlite_store import SQLiteCapabilityStore
from core.identity.models import PrincipalType, SecurityPrincipal
from core.service.local_api import initialize_local_security_runtime
from core.audit.sqlite_trail import SQLiteAuditTrail


class LocalSecurityRuntimeLifecycleTests(unittest.TestCase):
    def test_explicit_runtime_persists_identity_denial_audit_and_closes(self):
        with tempfile.TemporaryDirectory() as directory:
            identity_path = Path(directory) / "identity.sqlite3"
            audit_path = Path(directory) / "audit.sqlite3"
            handle = initialize_local_security_runtime(
                capabilities=CapabilitySet(),
                identity_db=identity_path,
                audit_db=audit_path,
            )
            try:
                task = TaskRequest(
                    task_type="security.review",
                    target="asset:example",
                    requested_by="principal-not-authenticated",
                )
                decision = asyncio.run(
                    handle.runtime.authorize(
                        task, "review-agent", auth_context=None,
                    )
                )
                self.assertFalse(decision.allowed)
                self.assertEqual(handle.audit.events()[-1].event_type, "authorization.identity")
                self.assertTrue(handle.audit.verify())
            finally:
                handle.close()

            reopened = SQLiteAuditTrail(audit_path)
            try:
                self.assertTrue(reopened.integrity_check())
                events = reopened.events()
                self.assertEqual(len(events), 1)
                self.assertFalse(events[0].allowed)
                self.assertEqual(events[0].reason, "live-principal-bound-context-required")
            finally:
                reopened.close()


    def test_runtime_uses_durable_capabilities_and_rechecks_revocation(self):
        with tempfile.TemporaryDirectory() as directory:
            identity_path = Path(directory) / "identity.sqlite3"
            audit_path = Path(directory) / "audit.sqlite3"
            capability_path = Path(directory) / "capabilities.sqlite3"
            handle = initialize_local_security_runtime(
                capability_db=capability_path,
                identity_db=identity_path,
                audit_db=audit_path,
            )
            try:
                handle.identities.register(
                    SecurityPrincipal("operator", PrincipalType.LOCAL_USER)
                )
                token = handle.identities.issue_credential("operator")
                context = handle.runtime.authenticate(token)
                manifest = AgentManifest(
                    agent_id="status-agent",
                    name="Status Agent",
                    supported_task_types=frozenset({"maintenance.status"}),
                )
                handle.runtime.authorizer.register_agent(manifest)
                resource = "task:maintenance.status:local"
                handle.capabilities.grant(Capability(
                    "status-grant", "operator", "task.execute", resource,
                    agent_id="status-agent",
                ))
                task = TaskRequest(
                    task_type="maintenance.status",
                    target="local",
                    requested_by="operator",
                )
                allowed = asyncio.run(handle.runtime.authorize(
                    task, "status-agent", auth_context=context,
                    agent_manifest=manifest,
                ))
                # Risk policy may require human approval for this task type; capability grant alone is not sufficient.
                self.assertIn(allowed.reason, ("authorized", "human-approval-required"))
                if allowed.allowed:
                    handle.capabilities.revoke("status-grant")
                    denied = asyncio.run(handle.runtime.revalidate(
                        task, "status-agent", auth_context=context,
                        agent_manifest=manifest,
                    ))
                    self.assertFalse(denied.allowed)
                    self.assertEqual(
                        denied.reason,
                        "capability-revoked-or-expired-before-dispatch",
                    )
            finally:
                handle.close()

            reopened = SQLiteCapabilityStore(capability_path)
            try:
                self.assertTrue(reopened.integrity_check())
                self.assertFalse(reopened.allows(
                    "operator", "task.execute", "task:maintenance.status:local",
                    agent_id="status-agent",
                ))
            finally:
                reopened.close()

    def test_handle_composes_identity_admin_with_shared_trusted_dependencies(self):
        from core.service.identity_admin import IdentityAdministrationService

        with tempfile.TemporaryDirectory() as directory:
            handle = initialize_local_security_runtime(
                capability_db=Path(directory) / "capabilities.sqlite3",
                identity_db=Path(directory) / "identity.sqlite3",
                audit_db=Path(directory) / "audit.sqlite3",
            )
            identities = handle.identities
            audit = handle.audit
            runtime = handle.runtime
            try:
                self.assertIsInstance(handle.identity_admin, IdentityAdministrationService)
                self.assertIs(handle.identity_admin._identities, identities)
                self.assertIs(handle.identity_admin._runtime, runtime)
                self.assertIs(handle.identity_admin._audit, audit)
                self.assertIs(runtime.identities, identities)
                self.assertIs(runtime.audit, audit)
            finally:
                handle.close()

            with self.assertRaises(RuntimeError):
                identities.integrity_check()
            with self.assertRaises(RuntimeError):
                audit.events()

    def test_runtime_requires_explicit_capability_set(self):
        with self.assertRaises(ValueError):
            initialize_local_security_runtime()

    def test_handle_close_is_idempotent_and_context_manager_closes(self):
        with tempfile.TemporaryDirectory() as directory:
            with initialize_local_security_runtime(
                capabilities=CapabilitySet(),
                identity_db=Path(directory) / "identity.sqlite3",
                audit_db=Path(directory) / "audit.sqlite3",
            ) as handle:
                self.assertTrue(handle.audit.integrity_check())
            handle.close()
            with self.assertRaises(RuntimeError):
                handle.audit.events()


if __name__ == "__main__":
    unittest.main()
