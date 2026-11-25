"""Local authenticated security runtime composition regressions."""
import tempfile
import unittest
from pathlib import Path

from core.audit.trail import InMemoryAuditTrail
from core.contracts import TaskRequest
from core.identity.models import PrincipalType, SecurityPrincipal
from core.identity.sqlite_store import SQLiteIdentityStore
from core.permissions.capability import CapabilitySet
from core.service.security_runtime import LocalSecurityRuntime


class LocalSecurityRuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def test_live_context_is_required_and_denial_is_audited(self):
        with tempfile.TemporaryDirectory() as directory:
            identities = SQLiteIdentityStore(Path(directory) / "identity.db")
            identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
            audit = InMemoryAuditTrail()
            runtime = LocalSecurityRuntime(
                identities=identities, capabilities=CapabilitySet(), audit=audit,
            )
            task = TaskRequest(task_type="maintenance.status", target="local", requested_by="operator")
            decision = await runtime.authorize(task, "status-agent", auth_context=None)
            self.assertFalse(decision.allowed)
            self.assertEqual(audit.events()[-1].reason, "live-principal-bound-context-required")
            self.assertTrue(audit.verify())
            identities.close()

    async def test_authenticated_but_unprivileged_context_is_denied_by_kernel(self):
        with tempfile.TemporaryDirectory() as directory:
            identities = SQLiteIdentityStore(Path(directory) / "identity.db")
            identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
            token = identities.issue_credential("operator")
            context = identities.authenticate(token)
            audit = InMemoryAuditTrail()
            runtime = LocalSecurityRuntime(
                identities=identities, capabilities=CapabilitySet(), audit=audit,
            )
            task = TaskRequest(task_type="maintenance.status", target="local", requested_by="operator")
            decision = await runtime.authorize(task, "status-agent", auth_context=context)
            self.assertFalse(decision.allowed)
            self.assertEqual(decision.reason, "unknown-or-revoked-agent")
            self.assertTrue(audit.verify())
            identities.close()

    async def test_revoked_context_is_denied_again_at_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            identities = SQLiteIdentityStore(Path(directory) / "identity.db")
            identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
            token = identities.issue_credential("operator")
            context = identities.authenticate(token)
            audit = InMemoryAuditTrail()
            runtime = LocalSecurityRuntime(
                identities=identities, capabilities=CapabilitySet(), audit=audit,
            )
            task = TaskRequest(task_type="maintenance.status", target="local", requested_by="operator")
            identities.revoke_credential(token)
            decision = await runtime.revalidate(task, "status-agent", auth_context=context)
            self.assertFalse(decision.allowed)
            self.assertEqual(decision.reason, "identity-revoked-or-mismatched-before-dispatch")
            self.assertTrue(audit.verify())
            identities.close()


if __name__ == "__main__":
    unittest.main()
