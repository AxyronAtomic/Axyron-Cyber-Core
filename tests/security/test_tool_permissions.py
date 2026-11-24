"""Security Kernel tool authorization regressions."""
import unittest
from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest
from core.identity import InMemoryIdentityStore
from core.permissions import CapabilitySet
from core.permissions.tool import ToolPermission, ToolPermissionSet
from core.policy_engine.kernel import SecurityKernelAuthorizer

class ToolPermissionTests(unittest.TestCase):
    def make(self):
        tools=ToolPermissionSet()
        authz=SecurityKernelAuthorizer(identities=InMemoryIdentityStore(),capabilities=CapabilitySet(),audit=InMemoryAuditTrail(),tool_permissions=tools)
        return authz,tools
    def test_tool_permission_is_bound_to_agent(self):
        authz,tools=self.make()
        tools.grant(ToolPermission("p1","scanner","portscan","execute","host-1"))
        scanner=AgentManifest("scanner","scanner",frozenset({"scan"}))
        other=AgentManifest("other","other",frozenset({"scan"}))
        authz.register_agent(scanner); authz.register_agent(other)
        self.assertTrue(authz.authorize_tool(agent_id="scanner",agent_manifest=scanner,tool_id="portscan",action="execute",resource="host-1").allowed)
        self.assertFalse(authz.authorize_tool(agent_id="other",agent_manifest=other,tool_id="portscan",action="execute",resource="host-1").allowed)
    def test_revoked_tool_permission_fails_closed(self):
        authz,tools=self.make()
        tools.grant(ToolPermission("p1","scanner","portscan","execute"))
        manifest=AgentManifest("scanner","scanner",frozenset({"scan"}))
        authz.register_agent(manifest)
        self.assertTrue(authz.authorize_tool(agent_id="scanner",agent_manifest=manifest,tool_id="portscan",action="execute").allowed)
        tools.revoke("p1")
        self.assertFalse(authz.authorize_tool(agent_id="scanner",agent_manifest=manifest,tool_id="portscan",action="execute").allowed)
