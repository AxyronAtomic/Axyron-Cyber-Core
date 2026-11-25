"""Capability-gated identity administration regressions."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from core.audit.trail import InMemoryAuditTrail
from core.contracts import AgentManifest
from core.identity.models import PrincipalType, SecurityPrincipal
from core.identity.sqlite_store import SQLiteIdentityStore
from core.permissions.capability import Capability, CapabilitySet
from core.service.identity_admin import IdentityAdministrationService
from core.service.security_runtime import LocalSecurityRuntime

class IdentityAdministrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.identities = SQLiteIdentityStore(Path(self.directory.name) / "identity.db")
        self.identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
        self.token = self.identities.issue_credential("operator")
        self.context = self.identities.authenticate(self.token)
        self.audit = InMemoryAuditTrail()
        self.capabilities = CapabilitySet()
        self.runtime = LocalSecurityRuntime(identities=self.identities, capabilities=self.capabilities, audit=self.audit)
        self.manifest = AgentManifest(
            agent_id="identity-admin-agent", name="Identity administration",
            supported_task_types=frozenset({"identity.principal.create", "identity.credential.issue", "identity.credential.revoke", "identity.principal.disable", "identity.principal.enable"}),
        )
        self.runtime.authorizer.register_agent(self.manifest, provenance="test")
        self.service = IdentityAdministrationService(identities=self.identities, runtime=self.runtime, audit=self.audit)

    async def asyncTearDown(self):
        self.identities.close()
        self.directory.cleanup()

    def grant(self, task_type, target):
        self.capabilities.grant(Capability(f"grant-{task_type}-{target}", "operator", "task.execute", f"task:{task_type}:{target}", agent_id=self.manifest.agent_id))

    async def test_missing_exact_capability_denies_principal_creation(self):
        with self.assertRaises(PermissionError):
            await self.service.create_principal(context=self.context, manifest=self.manifest, principal_id="analyst", principal_type=PrincipalType.LOCAL_USER)
        self.assertIsNone(self.identities.get("analyst"))
        self.assertTrue(self.audit.verify())

    async def test_exact_grant_controls_creation_and_credential_lifecycle(self):
        target = "principal:analyst"
        self.grant("identity.principal.create", target)
        created = await self.service.create_principal(context=self.context, manifest=self.manifest, principal_id="analyst", principal_type=PrincipalType.LOCAL_USER)
        self.assertEqual(created.principal_id, "analyst")
        self.grant("identity.credential.issue", target)
        issued = await self.service.issue_credential(context=self.context, manifest=self.manifest, principal_id="analyst")
        self.assertIsNotNone(self.identities.authenticate(issued))
        credential_target = f"credential:{hashlib.sha256(issued.encode()).hexdigest()}"
        self.grant("identity.credential.revoke", credential_target)
        await self.service.revoke_credential(context=self.context, manifest=self.manifest, credential=issued)
        self.assertIsNone(self.identities.authenticate(issued))
        self.assertTrue(self.audit.verify())

    async def test_revoked_operator_context_cannot_administer(self):
        self.identities.revoke_credential(self.token)
        with self.assertRaises(PermissionError):
            await self.service.create_principal(context=self.context, manifest=self.manifest, principal_id="blocked", principal_type=PrincipalType.LOCAL_USER)
        self.assertIsNone(self.identities.get("blocked"))
        self.assertTrue(self.audit.verify())

if __name__ == "__main__":
    unittest.main()
