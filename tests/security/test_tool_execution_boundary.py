"""Tool execution boundary regressions."""
import unittest

from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest
from core.identity import InMemoryIdentityStore
from core.permissions import CapabilitySet
from core.permissions.tool import ToolPermission, ToolPermissionSet
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_registry import ToolManifest, handler_digest


class AuthorizedToolExecutorTests(unittest.TestCase):
    def make(self):
        permissions = ToolPermissionSet()
        kernel = SecurityKernelAuthorizer(
            identities=InMemoryIdentityStore(),
            capabilities=CapabilitySet(),
            audit=InMemoryAuditTrail(),
            tool_permissions=permissions,
        )
        return kernel, permissions

    def test_execution_requires_kernel_authorization(self):
        kernel, permissions = self.make()
        manifest = AgentManifest("scanner", "scanner", frozenset({"scan"}))
        kernel.register_agent(manifest)
        calls = []
        executor = AuthorizedToolExecutor(authorizer=kernel)
        handler = lambda target: calls.append(target) or "ok"
        executor.register(ToolManifest("portscan", "portscan", "1.0.0", "test", handler_digest(handler)), handler)

        with self.assertRaises(PermissionError):
            executor.execute(
                ToolInvocation("scanner", manifest, "portscan", "execute", "host-1"),
                "host-1",
            )
        self.assertEqual(calls, [])

        permissions.grant(ToolPermission("p1", "scanner", "portscan", "execute", "host-1"))
        self.assertEqual(
            executor.execute(
                ToolInvocation("scanner", manifest, "portscan", "execute", "host-1"),
                "host-1",
            ),
            "ok",
        )
        self.assertEqual(calls, ["host-1"])

    def test_revoked_agent_cannot_reach_handler(self):
        kernel, permissions = self.make()
        permissions.grant(ToolPermission("p1", "scanner", "portscan", "execute"))
        manifest = AgentManifest("scanner", "scanner", frozenset({"scan"}))
        kernel.register_agent(manifest)
        calls = []
        executor = AuthorizedToolExecutor(authorizer=kernel)
        handler = lambda: calls.append("called")
        executor.register(ToolManifest("portscan", "portscan", "1.0.0", "test", handler_digest(handler)), handler)

        kernel.revoke_agent("scanner")
        with self.assertRaises(PermissionError):
            executor.execute(ToolInvocation("scanner", manifest, "portscan", "execute"))
        self.assertEqual(calls, [])
