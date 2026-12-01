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
        identities = InMemoryIdentityStore()
        from core.identity import PrincipalType, SecurityPrincipal
        identities.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
        context = identities.authenticate(identities.issue_credential("alice"))
        kernel = SecurityKernelAuthorizer(
            identities=identities,
            capabilities=CapabilitySet(),
            audit=InMemoryAuditTrail(),
            tool_permissions=permissions,
        )
        return kernel, permissions, context

    def test_execution_requires_kernel_authorization(self):
        kernel, permissions, context = self.make()
        manifest = AgentManifest("scanner", "scanner", frozenset({"scan"}))
        kernel.register_agent(manifest)
        calls = []
        executor = AuthorizedToolExecutor(authorizer=kernel)
        handler = lambda target: calls.append(target) or "ok"
        executor.register(ToolManifest("code_reader", "portscan", "1.0.0", "test", handler_digest(handler)), handler)

        with self.assertRaises(PermissionError):
            executor.execute(
                ToolInvocation("scanner", manifest, "code_reader", "execute", "host-1", principal_id="alice", auth_context=context),
                "host-1",
            )
        self.assertEqual(calls, [])

        permissions.grant(ToolPermission("p1", "scanner", "code_reader", "execute", "host-1"))
        # A grant without a live authenticated context must never reach the handler.
        with self.assertRaises(PermissionError):
            executor.execute(
                ToolInvocation("scanner", manifest, "code_reader", "execute", "host-1"),
                "host-1",
            )
        self.assertEqual(calls, [])
        self.assertEqual(
            executor.execute(
                ToolInvocation("scanner", manifest, "code_reader", "execute", "host-1", principal_id="alice", auth_context=context),
                "host-1",
            ),
            "ok",
        )
        self.assertEqual(calls, ["host-1"])


    def test_revoke_cannot_race_between_authorization_and_handler_dispatch(self):
        import threading
        from core.policy_engine.decision import PolicyDecision

        entered = threading.Event()
        release = threading.Event()
        calls = []

        class BlockingAuthorizer:
            def authorize_tool(self, **kwargs):
                entered.set()
                if not release.wait(timeout=2):
                    raise TimeoutError("test authorization gate timed out")
                return PolicyDecision(True, "allowed")

        handler = lambda: calls.append("ran") or "ok"
        executor = AuthorizedToolExecutor(authorizer=BlockingAuthorizer())
        manifest = AgentManifest("scanner", "scanner", frozenset({"scan"}))
        executor.register(
            ToolManifest("code_reader", "race-tool", "1.0.0", "test", handler_digest(handler)),
            handler,
        )
        invocation = ToolInvocation("scanner", manifest, "code_reader", "execute")
        outcome = []

        invocation_thread = threading.Thread(
            target=lambda: outcome.append(executor.execute(invocation))
        )
        invocation_thread.start()
        self.assertTrue(entered.wait(timeout=2), "authorization did not start")

        revoke_started = threading.Event()

        def revoke_tool():
            revoke_started.set()
            executor.revoke("code_reader")

        revoke_thread = threading.Thread(target=revoke_tool)
        revoke_thread.start()
        self.assertTrue(revoke_started.wait(timeout=2), "revocation thread did not start")
        revoke_thread.join(timeout=0.05)
        self.assertTrue(revoke_thread.is_alive(), "revoke should wait for guarded dispatch")

        release.set()
        invocation_thread.join(timeout=2)
        revoke_thread.join(timeout=2)
        self.assertFalse(invocation_thread.is_alive())
        self.assertFalse(revoke_thread.is_alive())
        self.assertEqual(outcome, ["ok"])
        self.assertEqual(calls, ["ran"])
        with self.assertRaises(PermissionError):
            executor.execute(invocation)

    def test_revoked_agent_cannot_reach_handler(self):
        kernel, permissions, context = self.make()
        permissions.grant(ToolPermission("p1", "scanner", "code_reader", "execute"))
        manifest = AgentManifest("scanner", "scanner", frozenset({"scan"}))
        kernel.register_agent(manifest)
        calls = []
        executor = AuthorizedToolExecutor(authorizer=kernel)
        handler = lambda: calls.append("called")
        executor.register(ToolManifest("code_reader", "portscan", "1.0.0", "test", handler_digest(handler)), handler)

        kernel.revoke_agent("scanner")
        with self.assertRaises(PermissionError):
            executor.execute(ToolInvocation("scanner", manifest, "code_reader", "execute", principal_id="alice", auth_context=context))
        self.assertEqual(calls, [])
