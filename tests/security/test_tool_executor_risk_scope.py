import unittest
from core.contracts import AgentManifest
from core.permissions.tool import ToolPermission, ToolPermissionSet
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_registry import ToolRegistry, ToolManifest, handler_digest
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.identity import InMemoryIdentityStore, PrincipalType, SecurityPrincipal
from core.permissions import CapabilitySet
from core.audit import InMemoryAuditTrail

class ToolExecutorRiskScopeTests(unittest.TestCase):
    def test_mutating_tool_requires_scoped_resource(self):
        ids=InMemoryIdentityStore(); ids.register(SecurityPrincipal('alice',PrincipalType.LOCAL_USER))
        kernel=SecurityKernelAuthorizer(identities=ids,capabilities=CapabilitySet(),audit=InMemoryAuditTrail(),tool_permissions=ToolPermissionSet())
        reg=ToolRegistry()
        def h(args=None,**k): return {'ok':True}
        m=ToolManifest('code_writer','Code Writer','1.0.0','test',handler_digest(h))
        reg.register(m,h)
        man=AgentManifest('a','a',frozenset({'t'}))
        ex=AuthorizedToolExecutor(authorizer=kernel, registry=reg)
        inv=ToolInvocation(agent_id='a',agent_manifest=man,tool_id='code_writer',action='execute',resource='*')
        d=ex.authorize(inv)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason,'tool-resource-scope-required')

if __name__=='__main__': unittest.main()
