"""Asset discovery agent scope and authorization regressions."""
import unittest

from core.contracts import AgentManifest, TaskRequest
from core.permissions.tool_executor import AuthorizedToolExecutor
from core.permissions.tool_registry import ToolManifest, handler_digest
from security.asset_discovery import AssetDiscoveryAgent


class AllowAuthorizer:
    def authorize_tool(self, **kwargs):
        from core.policy_engine.decision import PolicyDecision
        return PolicyDecision(True, "test-authorized")


class AssetDiscoveryTests(unittest.IsolatedAsyncioTestCase):
    def make_agent(self, scope=frozenset({"example.com", "192.0.2.10"})):
        calls = []
        executor = AuthorizedToolExecutor(authorizer=AllowAuthorizer())
        handler = lambda target: calls.append(target) or {"status": "inventory-only"}
        executor.register(
            ToolManifest("asset.inspect", "Asset inventory lookup", "1.0.0",
                         "test-fixture", handler_digest(handler)),
            handler,
        )
        manifest = AgentManifest("asset-discovery", "Asset Discovery", frozenset({"asset.discovery"}))
        return AssetDiscoveryAgent(executor=executor, manifest=manifest,
                                   authorized_targets=scope), calls

    async def test_inspects_only_exact_configured_targets(self):
        agent, calls = self.make_agent()
        task = TaskRequest("asset.discovery", "inventory", "operator",
                           {"targets": ["EXAMPLE.com", "192.0.2.10"]})
        result = await agent.execute(task)
        self.assertEqual(calls, ["example.com", "192.0.2.10"])
        self.assertEqual(result["targets_inspected"], 2)

    async def test_out_of_scope_target_fails_before_tool_call(self):
        agent, calls = self.make_agent()
        task = TaskRequest("asset.discovery", "inventory", "operator",
                           {"targets": ["example.net"]})
        with self.assertRaises(PermissionError):
            await agent.execute(task)
        self.assertEqual(calls, [])

    async def test_rejects_cidr_url_and_duplicate_targets(self):
        agent, calls = self.make_agent()
        for target in ("192.0.2.0/24", "https://example.com", "example.com"):
            targets = [target, target] if target == "example.com" else [target]
            with self.assertRaises((ValueError, PermissionError)):
                await agent.execute(TaskRequest("asset.discovery", "inventory", "operator",
                                                 {"targets": targets}))
        self.assertEqual(calls, [])

    async def test_rejects_wrong_task_type_and_target_overflow(self):
        agent, calls = self.make_agent()
        with self.assertRaises(ValueError):
            await agent.execute(TaskRequest("port.scan", "x", "operator", {"targets": ["example.com"]}))
        with self.assertRaises(ValueError):
            await agent.execute(TaskRequest("asset.discovery", "x", "operator",
                                             {"targets": ["example.com"] * 26}))
        self.assertEqual(calls, [])
