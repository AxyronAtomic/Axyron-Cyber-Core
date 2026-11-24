"""Tool registry lifecycle and integrity regressions."""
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
        registry = ToolRegistry()
        handler = lambda: "ok"
        manifest = ToolManifest("t", "test", "1.0.0", "builtin:test", handler_digest(handler))
        registry.register(manifest, handler)
        with self.assertRaises(ValueError):
            registry.register(manifest, handler)
        self.assertTrue(registry.verify("t"))
        registry._items["t"] = registry._items["t"].__class__(manifest, lambda: "tampered")
        self.assertFalse(registry.verify("t"))

    def test_revocation_blocks_execution(self):
        permissions = ToolPermissionSet()
        permissions.grant(ToolPermission("p", "scanner", "t", "execute"))
        kernel = SecurityKernelAuthorizer(
            identities=InMemoryIdentityStore(),
            capabilities=CapabilitySet(),
            audit=InMemoryAuditTrail(),
            tool_permissions=permissions,
        )
        agent = AgentManifest("scanner", "scanner", frozenset({"scan"}))
        kernel.register_agent(agent)
        handler = lambda: "ok"
        manifest = ToolManifest("t", "test", "1.0.0", "builtin:test", handler_digest(handler))
        executor = AuthorizedToolExecutor(authorizer=kernel)
        executor.register(manifest, handler)
        self.assertEqual(executor.execute(ToolInvocation("scanner", agent, "t", "execute")), "ok")
        executor.revoke("t")
        with self.assertRaises(PermissionError):
            executor.execute(ToolInvocation("scanner", agent, "t", "execute"))
