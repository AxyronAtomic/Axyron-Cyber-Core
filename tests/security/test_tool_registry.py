"""Tool registry lifecycle, identity pinning, and integrity regressions."""
import unittest
from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest
from core.identity import InMemoryIdentityStore
from core.permissions import CapabilitySet
from core.permissions.tool import ToolPermission, ToolPermissionSet
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_registry import ToolManifest, ToolRegistry, handler_digest
from core.policy_engine.kernel import SecurityKernelAuthorizer

class ToolRegistryTests(unittest.TestCase):
    def test_duplicate_and_handler_tampering_fail_closed(self):
        registry=ToolRegistry()
        handler=lambda: "ok"
        manifest=ToolManifest("t","test","1.0.0","builtin:test",handler_digest(handler))
        registry.register(manifest,handler)
        with self.assertRaises(ValueError): registry.register(manifest,handler)
        self.assertTrue(registry.verify("t"))
        registry._items["t"]=registry._items["t"].__class__(manifest,lambda: "tampered")
        self.assertFalse(registry.verify("t"))

    def test_permission_pins_tool_version_and_digest(self):
        from core.identity import PrincipalType, SecurityPrincipal
        permissions=ToolPermissionSet()
        handler=lambda: "ok"
        digest=handler_digest(handler)
        permissions.grant(ToolPermission("p","scanner","code_reader","execute","*",True,"1.0.0",digest))
        ids=InMemoryIdentityStore()
        ids.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
        context=ids.authenticate(ids.issue_credential("operator"))
        kernel=SecurityKernelAuthorizer(identities=ids,capabilities=CapabilitySet(),audit=InMemoryAuditTrail(),tool_permissions=permissions)
        agent=AgentManifest("scanner","scanner",frozenset({"scan"}))
        kernel.register_agent(agent)
        executor=AuthorizedToolExecutor(authorizer=kernel)
        executor.register(ToolManifest("code_reader","test","1.0.0","builtin:test",digest),handler)
        invocation=ToolInvocation("scanner",agent,"code_reader","execute",principal_id="operator",auth_context=context)
        self.assertEqual(executor.execute(invocation),"ok")
        executor.revoke("code_reader")
        with self.assertRaises(PermissionError): executor.execute(invocation)

    def test_changed_tool_version_or_digest_denied(self):
        permissions=ToolPermissionSet()
        handler=lambda: "v1"
        digest=handler_digest(handler)
        permissions.grant(ToolPermission("p","scanner","t","execute","*",True,"1.0.0",digest))
        self.assertTrue(permissions.allows("scanner","t","execute","*","1.0.0",digest))
        self.assertFalse(permissions.allows("scanner","t","execute","*","2.0.0",digest))
        self.assertFalse(permissions.allows("scanner","t","execute","*","1.0.0","forged"))
