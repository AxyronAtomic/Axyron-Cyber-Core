import unittest
from core.audit import InMemoryAuditTrail
from core.contracts import TaskRequest
from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.permissions import Capability, CapabilitySet
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.agent_runtime.trust import AgentTrustRecord, InMemoryAgentTrustRegistry, manifest_digest
from core.contracts import AgentManifest
class AgentTrustTests(unittest.TestCase):
    def test_manifest_digest_is_stable(self):
        manifest=AgentManifest("scanner","Scanner",frozenset({"scan"}),version="1.0.0")
        self.assertEqual(manifest_digest(manifest),manifest_digest(manifest))
    def test_registry_rejects_changed_digest(self):
        registry=InMemoryAgentTrustRegistry(); registry.register(AgentTrustRecord("scanner","a"*64,"builtin:scanner"))
        self.assertTrue(registry.verify("scanner","a"*64)); self.assertFalse(registry.verify("scanner","b"*64))
    def test_revocation_fails_closed(self):
        registry=InMemoryAgentTrustRegistry(); registry.register(AgentTrustRecord("scanner","a"*64,"builtin:scanner")); registry.revoke("scanner")
        self.assertFalse(registry.verify("scanner","a"*64))


class AgentManifestIntegrityTests(unittest.IsolatedAsyncioTestCase):
    async def test_kernel_denies_forged_manifest_for_registered_agent(self):
        ids=InMemoryIdentityStore()
        ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        caps=CapabilitySet()
        caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1"))
        audit=InMemoryAuditTrail()
        authz=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit)
        registered=AgentManifest("scanner","scanner",frozenset({"scan"}),version="1.0.0")
        authz.register_agent(registered)
        forged=AgentManifest("scanner","attacker",frozenset({"scan"}),version="9.9.9")
        cred=ids.issue_credential("alice"); ctx=ids.authenticate(cred)
        result=await authz.authorize(TaskRequest("scan","host-1","alice"),"scanner",agent_manifest=forged,auth_context=ctx)
        self.assertFalse(result.allowed)
        self.assertIn("manifest-integrity",result.reason)

    async def test_revoked_agent_is_denied_during_revalidation(self):
        ids=InMemoryIdentityStore()
        ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        caps=CapabilitySet()
        caps.grant(Capability("cap-1","alice","task.execute","task:scan:host-1"))
        audit=InMemoryAuditTrail()
        authz=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit)
        manifest=AgentManifest("scanner","scanner",frozenset({"scan"}))
        authz.register_agent(manifest)
        authz.revoke_agent("scanner")
        cred=ids.issue_credential("alice"); ctx=ids.authenticate(cred)
        result=await authz.revalidate(TaskRequest("scan","host-1","alice"),"scanner",agent_manifest=manifest,auth_context=ctx)
        self.assertFalse(result.allowed)
        self.assertIn("agent-revoked",result.reason)

class AgentCapabilityBindingTests(unittest.IsolatedAsyncioTestCase):
    async def test_agent_bound_capability_does_not_authorize_other_agent(self):
        ids=InMemoryIdentityStore()
        ids.register(SecurityPrincipal("alice",PrincipalType.LOCAL_USER))
        caps=CapabilitySet()
        caps.grant(Capability("cap-scanner","alice","task.execute","task:scan:host-1",agent_id="scanner"))
        audit=InMemoryAuditTrail()
        authz=SecurityKernelAuthorizer(identities=ids,capabilities=caps,audit=audit)
        scanner=AgentManifest("scanner","scanner",frozenset({"scan"}))
        other=AgentManifest("other","other",frozenset({"scan"}))
        authz.register_agent(scanner)
        authz.register_agent(other)
        cred=ids.issue_credential("alice"); ctx=ids.authenticate(cred)
        denied=await authz.authorize(TaskRequest("scan","host-1","alice"),"other",agent_manifest=other,auth_context=ctx)
        allowed=await authz.authorize(TaskRequest("scan","host-1","alice"),"scanner",agent_manifest=scanner,auth_context=ctx)
        self.assertFalse(denied.allowed)
        self.assertTrue(allowed.allowed)

    async def test_revoked_agent_can_be_re_registered_with_new_manifest(self):
        registry=InMemoryAgentTrustRegistry()
        first=AgentManifest("scanner","scanner",frozenset({"scan"}),version="1.0.0")
        second=AgentManifest("scanner","scanner-v2",frozenset({"scan"}),version="2.0.0")
        registry.register(AgentTrustRecord("scanner",manifest_digest(first),"builtin:v1"))
        registry.revoke("scanner")
        registry.register(AgentTrustRecord("scanner",manifest_digest(second),"builtin:v2"))
        self.assertTrue(registry.verify("scanner",manifest_digest(second)))
        self.assertFalse(registry.verify("scanner",manifest_digest(first)))
