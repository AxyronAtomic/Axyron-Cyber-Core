"""Regression tests for authenticated local GUI/CLI client sessions."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.audit.trail import InMemoryAuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.identity.models import PrincipalType, SecurityPrincipal
from core.identity.sqlite_store import SQLiteIdentityStore
from core.permissions.capability import CapabilitySet
from core.service.client_auth import LocalClientAuthenticator
from core.service.security_runtime import LocalSecurityRuntime


class LocalClientAuthenticatorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.identities = SQLiteIdentityStore(Path(self.tempdir.name) / "identity.sqlite3")
        self.identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
        self.token = self.identities.issue_credential("operator")
        self.audit = InMemoryAuditTrail()
        self.runtime = LocalSecurityRuntime(
            identities=self.identities, capabilities=CapabilitySet(), audit=self.audit,
        )
        self.authenticator = LocalClientAuthenticator(self.runtime)
        self.manifest = AgentManifest(
            agent_id="local-status-agent",
            name="Local status agent",
            supported_task_types=frozenset({"maintenance.status"}),
        )

    def tearDown(self):
        self.identities.close()
        self.tempdir.cleanup()

    def task(self, principal="operator"):
        return TaskRequest(
            task_type="maintenance.status", target="local", requested_by=principal,
        )

    def test_invalid_and_revoked_credentials_fail_authentication(self):
        with self.assertRaises(PermissionError):
            self.authenticator.authenticate("not-a-valid-token")
        self.identities.revoke_credential(self.token)
        with self.assertRaises(PermissionError):
            self.authenticator.authenticate(self.token)

    async def test_session_binds_task_to_authenticated_principal(self):
        session = self.authenticator.authenticate(self.token)
        self.assertEqual(session.principal_id, "operator")
        with self.assertRaises(PermissionError):
            await session.authorize(self.task("another-principal"), self.manifest)

    async def test_revocation_invalidates_existing_session_before_dispatch(self):
        session = self.authenticator.authenticate(self.token)
        self.identities.revoke_credential(self.token)
        decision = await session.revalidate(self.task(), self.manifest)
        self.assertFalse(decision.allowed)
        self.assertEqual(
            decision.reason,
            "identity-revoked-or-mismatched-before-dispatch",
        )


if __name__ == "__main__":
    unittest.main()
