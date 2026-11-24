import unittest
from datetime import datetime,timedelta,timezone
from core.audit import InMemoryAuditTrail
from core.contracts import TaskRequest
from core.identity import InMemoryIdentityStore,PrincipalType,SecurityPrincipal
from core.permissions import Capability,CapabilitySet
from core.policy_engine.kernel import SecurityKernelAuthorizer
class SecurityKernelTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ids=InMemoryIdentityStore(); self.ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER)); self.caps=CapabilitySet(); self.audit=InMemoryAuditTrail(); self.authz=SecurityKernelAuthorizer(identities=self.ids,capabilities=self.caps,audit=self.audit); self.task=TaskRequest("scan","host-1","alice")
    async def test_default_deny_and_audit(self):
        r=await self.authz.authorize(self.task,"scanner"); self.assertFalse(r.allowed); self.assertEqual(r.reason,"missing-or-invalid-capability"); self.assertFalse(self.audit.events()[0].allowed); self.assertTrue(self.audit.verify())
    async def test_explicit_capability_allows_exact_scope(self):
        self.caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1")); r=await self.authz.authorize(self.task,"scanner"); self.assertTrue(r.allowed); self.assertEqual(r.reason,"authorized")
    async def test_scope_mismatch_denied(self):
        self.caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-2")); self.assertFalse((await self.authz.authorize(self.task,"scanner")).allowed)
    async def test_expired_capability_denied(self):
        self.caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1",datetime.now(timezone.utc)-timedelta(seconds=1))); self.assertFalse((await self.authz.authorize(self.task,"scanner")).allowed)
    async def test_unknown_principal_denied(self):
        self.assertFalse((await self.authz.authorize(TaskRequest("scan","host-1","ghost"),"scanner")).allowed)
    async def test_revoked_capability_denied(self):
        self.caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1")); self.caps.revoke("cap-1"); self.assertFalse((await self.authz.authorize(self.task,"scanner")).allowed)
if __name__=="__main__": unittest.main()
