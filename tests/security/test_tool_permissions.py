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
        from core.identity import PrincipalType, SecurityPrincipal
        ids = InMemoryIdentityStore()
        ids.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
        context = ids.authenticate(ids.issue_credential("operator"))
        tools=ToolPermissionSet()
        authz=SecurityKernelAuthorizer(identities=ids,capabilities=CapabilitySet(),audit=InMemoryAuditTrail(),tool_permissions=tools)
        return authz,tools,context
    def test_tool_permission_is_bound_to_agent(self):
        authz,tools,context=self.make()
        tools.grant(ToolPermission("p1","scanner","portscan","execute","host-1"))
        scanner=AgentManifest("scanner","scanner",frozenset({"scan"}))
        other=AgentManifest("other","other",frozenset({"scan"}))
        authz.register_agent(scanner); authz.register_agent(other)
        self.assertTrue(authz.authorize_tool(agent_id="scanner",agent_manifest=scanner,tool_id="portscan",action="execute",resource="host-1",principal_id="operator",auth_context=context).allowed)
        self.assertFalse(authz.authorize_tool(agent_id="other",agent_manifest=other,tool_id="portscan",action="execute",resource="host-1",principal_id="operator",auth_context=context).allowed)
    def test_revoked_tool_permission_fails_closed(self):
        authz,tools,context=self.make()
        tools.grant(ToolPermission("p1","scanner","portscan","execute"))
        manifest=AgentManifest("scanner","scanner",frozenset({"scan"}))
        authz.register_agent(manifest)
        self.assertTrue(authz.authorize_tool(agent_id="scanner",agent_manifest=manifest,tool_id="portscan",action="execute",principal_id="operator",auth_context=context).allowed)
        tools.revoke("p1")
        self.assertFalse(authz.authorize_tool(agent_id="scanner",agent_manifest=manifest,tool_id="portscan",action="execute",principal_id="operator",auth_context=context).allowed)


class ToolAuthContextTests(unittest.TestCase):
    def make(self):
        from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
        from core.identity.models import AuthContext
        ids = InMemoryIdentityStore()
        ids.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
        credential = ids.issue_credential("operator")
        context = ids.authenticate(credential)
        tools = ToolPermissionSet()
        tools.grant(ToolPermission("p1", "scanner", "portscan", "execute", "host-1"))
        authz = SecurityKernelAuthorizer(
            identities=ids, capabilities=CapabilitySet(),
            audit=InMemoryAuditTrail(), tool_permissions=tools,
        )
        manifest = AgentManifest("scanner", "scanner", frozenset({"scan"}))
        authz.register_agent(manifest)
        return authz, manifest, context, ids, AuthContext

    def test_live_bound_context_allows_tool(self):
        authz, manifest, context, _, _ = self.make()
        decision = authz.authorize_tool(
            agent_id="scanner", agent_manifest=manifest, tool_id="portscan",
            action="execute", resource="host-1",
            principal_id="operator", auth_context=context,
        )
        self.assertTrue(decision.allowed)

    def test_forged_or_mismatched_context_is_denied(self):
        authz, manifest, _, ids, AuthContext = self.make()
        forged = AuthContext.now(ids.get("operator"), "0" * 64)
        self.assertFalse(authz.authorize_tool(
            agent_id="scanner", agent_manifest=manifest, tool_id="portscan",
            action="execute", resource="host-1",
            principal_id="operator", auth_context=forged,
        ).allowed)
        context = ids.authenticate(ids.issue_credential("operator"))
        self.assertFalse(authz.authorize_tool(
            agent_id="scanner", agent_manifest=manifest, tool_id="portscan",
            action="execute", resource="host-1",
            principal_id="someone-else", auth_context=context,
        ).allowed)
