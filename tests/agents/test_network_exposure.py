"""Network exposure agent scope, authorization, and inventory integration tests."""
import tempfile
import unittest
from pathlib import Path

from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.identity import InMemoryIdentityStore


def _ctx(context):
    """Minimal orchestrator execution context carrying the authenticated identity."""
    class _C:
        auth_context = context
    return _C()

from core.permissions import CapabilitySet
from core.permissions.tool import ToolPermission, ToolPermissionSet
from core.permissions.tool_executor import AuthorizedToolExecutor
from core.permissions.tool_registry import ToolManifest, handler_digest
from core.policy_engine.kernel import SecurityKernelAuthorizer
from security.asset_discovery.inventory import SQLiteAssetInventoryStore
from security.network_exposure import NetworkExposureAgent


class NetworkExposureTests(unittest.IsolatedAsyncioTestCase):
    def make_agent(self, inventory_store=None):
        calls = []
        handler = lambda target, port: calls.append((target, port)) or {"state": "observed"}
        digest = handler_digest(handler)
        permissions = ToolPermissionSet()
        permissions.grant(ToolPermission(
            "network-exposure-permission", "network-exposure",
            "network.exposure.inspect", "inspect", "*", True, "1.0.0", digest,
        ))
        identities = InMemoryIdentityStore()
        from core.identity import PrincipalType, SecurityPrincipal
        identities.register(SecurityPrincipal("operator", PrincipalType.LOCAL_USER))
        self.context = identities.authenticate(identities.issue_credential("operator"))
        kernel = SecurityKernelAuthorizer(
            identities=identities, capabilities=CapabilitySet(),
            audit=InMemoryAuditTrail(), tool_permissions=permissions,
        )
        manifest = AgentManifest("network-exposure", "Network Exposure",
                                 frozenset({"network.exposure"}))
        kernel.register_agent(manifest)
        executor = AuthorizedToolExecutor(authorizer=kernel)
        executor.register(ToolManifest("network.exposure.inspect", "Endpoint inspection",
                                       "1.0.0", "test-fixture", digest), handler)
        agent = NetworkExposureAgent(
            executor=executor, manifest=manifest,
            authorized_targets=frozenset({"example.com", "192.0.2.10"}),
            authorized_ports=frozenset({22, 443}),
            inventory_store=inventory_store,
        )
        return agent, calls

    async def test_assesses_only_authorized_exact_endpoints(self):
        agent, calls = self.make_agent()
        result = await agent.execute_with_context(TaskRequest(
            "network.exposure", "assessment", "operator",
            {"targets": ["EXAMPLE.com", "192.0.2.10"], "ports": [443, 22]},
        ), _ctx(self.context))
        self.assertEqual(calls, [
            ("example.com", 443), ("example.com", 22),
            ("192.0.2.10", 443), ("192.0.2.10", 22),
        ])
        self.assertEqual(result["endpoints_assessed"], 4)

    async def test_rejects_out_of_scope_target_or_port_before_execution(self):
        agent, calls = self.make_agent()
        for parameters in (
            {"targets": ["example.net"], "ports": [443]},
            {"targets": ["example.com"], "ports": [8080]},
        ):
            with self.assertRaises(PermissionError):
                await agent.execute_with_context(TaskRequest("network.exposure", "x", "operator", parameters), _ctx(self.context))
        self.assertEqual(calls, [])

    async def test_rejects_ranges_urls_duplicates_and_invalid_ports(self):
        agent, calls = self.make_agent()
        invalid = (
            {"targets": ["192.0.2.0/24"], "ports": [443]},
            {"targets": ["https://example.com"], "ports": [443]},
            {"targets": ["example.com", "example.com"], "ports": [443]},
            {"targets": ["example.com"], "ports": [443, 443]},
            {"targets": ["example.com"], "ports": [0]},
            {"targets": ["example.com"], "ports": [True]},
        )
        for parameters in invalid:
            with self.assertRaises((ValueError, PermissionError)):
                await agent.execute_with_context(TaskRequest("network.exposure", "x", "operator", parameters), _ctx(self.context))
        self.assertEqual(calls, [])

    async def test_caps_endpoint_product_and_result_size(self):
        agent, calls = self.make_agent()
        limited = NetworkExposureAgent(
            executor=agent._executor, manifest=agent.manifest,
            authorized_targets=frozenset({"example.com", "192.0.2.10"}),
            authorized_ports=frozenset({22, 443}), max_endpoints=3,
        )
        with self.assertRaises(ValueError):
            await limited.execute(TaskRequest("network.exposure", "x", "operator",
                                               {"targets": ["example.com", "192.0.2.10"],
                                                "ports": [22, 443]}))
        self.assertEqual(calls, [])

    async def test_rejects_scoped_ipv6_and_non_ascii_hostnames(self):
        agent, calls = self.make_agent()
        for target in ("fe80::1%eth0", "exämple.com", "example.com.."):
            with self.assertRaises(ValueError):
                await agent.execute_with_context(TaskRequest("network.exposure", "x", "operator",
                                                  {"targets": [target], "ports": [443]}), _ctx(self.context))
        self.assertEqual(calls, [])

    async def test_rejects_wrong_task_and_resource_overflow(self):
        agent, calls = self.make_agent()
        with self.assertRaises(ValueError):
            await agent.execute_with_context(TaskRequest("asset.discovery", "x", "operator",
                                             {"targets": ["example.com"], "ports": [443]}), _ctx(self.context))
        limited = NetworkExposureAgent(
            executor=agent._executor, manifest=agent.manifest,
            authorized_targets=frozenset({"example.com"}),
            authorized_ports=frozenset({22, 443}), max_ports=1,
        )
        with self.assertRaises(ValueError):
            await limited.execute(TaskRequest("network.exposure", "x", "operator",
                                               {"targets": ["example.com"], "ports": [22, 443]}))
        self.assertEqual(calls, [])

    async def test_persists_endpoint_observations_and_detects_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteAssetInventoryStore(Path(directory) / "inventory.sqlite3")
            agent, calls = self.make_agent(store)
            first = await agent.execute_with_context(TaskRequest(
                "network.exposure", "run-1", "operator",
                {"targets": ["example.com"], "ports": [443]},
            ), _ctx(self.context))
            first_finding = first["findings"][0]
            self.assertEqual(first_finding["change_status"], "new")
            self.assertEqual(first_finding["inventory_key"], "example.com:443/tcp")
            self.assertEqual(len(store.list_for_target("example.com:443/tcp")), 1)

            second = await agent.execute_with_context(TaskRequest(
                "network.exposure", "run-2", "operator",
                {"targets": ["example.com"], "ports": [443]},
            ), _ctx(self.context))
            second_finding = second["findings"][0]
            self.assertEqual(second_finding["change_status"], "unchanged")
            self.assertEqual(second_finding["baseline_observation_id"],
                             first_finding["observation_id"])
            self.assertTrue(store.verify())
            self.assertEqual(len(calls), 2)
            store.close()
