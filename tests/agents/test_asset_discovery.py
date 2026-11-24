"""Asset discovery agent scope and Security Kernel regressions."""
import unittest

from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.identity import InMemoryIdentityStore
from core.permissions import CapabilitySet
from core.permissions.tool import ToolPermission, ToolPermissionSet
from core.permissions.tool_executor import AuthorizedToolExecutor
from core.permissions.tool_registry import ToolManifest, handler_digest
from core.policy_engine.kernel import SecurityKernelAuthorizer
from security.asset_discovery import AssetDiscoveryAgent, SQLiteAssetInventoryStore
import tempfile
from pathlib import Path


class AssetDiscoveryTests(unittest.IsolatedAsyncioTestCase):
    def make_agent(self, scope=frozenset({"example.com", "192.0.2.10"})):
        calls = []
        permissions = ToolPermissionSet()
        handler = lambda target: calls.append(target) or {"status": "inventory-only"}
        digest = handler_digest(handler)
        permissions.grant(ToolPermission(
            "asset-inspect-permission", "asset-discovery", "asset.inspect",
            "inspect", "*", True, "1.0.0", digest,
        ))
        kernel = SecurityKernelAuthorizer(
            identities=InMemoryIdentityStore(), capabilities=CapabilitySet(),
            audit=InMemoryAuditTrail(), tool_permissions=permissions,
        )
        manifest = AgentManifest("asset-discovery", "Asset Discovery",
                                 frozenset({"asset.discovery"}))
        kernel.register_agent(manifest)
        executor = AuthorizedToolExecutor(authorizer=kernel)
        executor.register(ToolManifest("asset.inspect", "Asset inventory lookup",
                                       "1.0.0", "test-fixture", digest), handler)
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


    async def test_persists_inventory_observations_when_store_configured(self):
        with tempfile.TemporaryDirectory() as directory:
            inventory = SQLiteAssetInventoryStore(Path(directory) / "assets.sqlite3")
            calls = []
            permissions = ToolPermissionSet()
            handler = lambda target: calls.append(target) or {"status": "inventory-only"}
            digest = handler_digest(handler)
            permissions.grant(ToolPermission(
                "asset-inspect-permission", "asset-discovery", "asset.inspect",
                "inspect", "*", True, "1.0.0", digest,
            ))
            kernel = SecurityKernelAuthorizer(
                identities=InMemoryIdentityStore(), capabilities=CapabilitySet(),
                audit=InMemoryAuditTrail(), tool_permissions=permissions,
            )
            manifest = AgentManifest("asset-discovery", "Asset Discovery",
                                     frozenset({"asset.discovery"}))
            kernel.register_agent(manifest)
            executor = AuthorizedToolExecutor(authorizer=kernel)
            executor.register(ToolManifest("asset.inspect", "Asset inventory lookup",
                                           "1.0.0", "test-fixture", digest), handler)
            agent = AssetDiscoveryAgent(executor=executor, manifest=manifest,
                                        authorized_targets=frozenset({"example.com"}),
                                        inventory_store=inventory)
            task = TaskRequest("asset.discovery", "inventory", "operator",
                               {"targets": ["example.com"]})
            result = await agent.execute(task)
            observations = inventory.list_for_task(task.task_id)
            self.assertEqual(len(observations), 1)
            self.assertEqual(observations[0].target, "example.com")
            self.assertEqual(result["findings"][0]["observation_id"],
                             observations[0].observation_id)
            self.assertTrue(inventory.verify())
            inventory.close()

    async def test_rejects_wrong_task_type_and_target_overflow(self):
        agent, calls = self.make_agent()
        with self.assertRaises(ValueError):
            await agent.execute(TaskRequest("port.scan", "x", "operator",
                                             {"targets": ["example.com"]}))
        with self.assertRaises(ValueError):
            await agent.execute(TaskRequest("asset.discovery", "x", "operator",
                                             {"targets": ["example.com"] * 26}))
        self.assertEqual(calls, [])
