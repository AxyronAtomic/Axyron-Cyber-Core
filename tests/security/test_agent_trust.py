import unittest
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
        result=await authz.authorize(TaskRequest("scan","host-1","alice"),"scanner",agent_manifest=forged)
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
        result=await authz.revalidate(TaskRequest("scan","host-1","alice"),"scanner",agent_manifest=manifest)
        self.assertFalse(result.allowed)
        self.assertIn("agent-revoked",result.reason)
