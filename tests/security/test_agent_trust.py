import unittest
from core.agent_runtime.trust import AgentTrustRecord, InMemoryAgentTrustRegistry, manifest_digest
from core.contracts import AgentManifest

class AgentTrustTests(unittest.TestCase):
    def test_manifest_digest_is_stable(self):
        manifest=AgentManifest("scanner","Scanner",frozenset({"scan"}),version="1.0.0")
        self.assertEqual(manifest_digest(manifest),manifest_digest(manifest))
    def test_registry_rejects_changed_digest(self):
        registry=InMemoryAgentTrustRegistry()
        registry.register(AgentTrustRecord("scanner","a"*64,"builtin:scanner"))
        self.assertTrue(registry.verify("scanner","a"*64))
        self.assertFalse(registry.verify("scanner","b"*64))
    def test_revocation_fails_closed(self):
        registry=InMemoryAgentTrustRegistry()
        registry.register(AgentTrustRecord("scanner","a"*64,"builtin:scanner"))
        registry.revoke("scanner")
        self.assertFalse(registry.verify("scanner","a"*64))
