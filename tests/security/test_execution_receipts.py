"""End-to-end evidence receipts for authorized tool dispatch."""
import unittest
from core.audit import InMemoryAuditTrail
from core.contracts import AgentManifest
from core.evidence import InMemoryExecutionReceiptStore
from core.identity import InMemoryIdentityStore
from core.permissions import CapabilitySet
from core.permissions.tool import ToolPermission, ToolPermissionSet
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_registry import ToolManifest, handler_digest
from core.policy_engine.kernel import SecurityKernelAuthorizer

class ExecutionReceiptTests(unittest.TestCase):
    def setUp(self):
        self.permissions = ToolPermissionSet()
        self.audit = InMemoryAuditTrail()
        self.kernel = SecurityKernelAuthorizer(
            identities=InMemoryIdentityStore(), capabilities=CapabilitySet(),
            audit=self.audit, tool_permissions=self.permissions,
        )
        self.agent = AgentManifest("inventory-agent", "Inventory", frozenset({"inspect"}))
        self.kernel.register_agent(self.agent)
        self.receipts = InMemoryExecutionReceiptStore()
        self.executor = AuthorizedToolExecutor(authorizer=self.kernel, receipt_store=self.receipts)
        self.handler = lambda target: {"target": target, "status": "observed"}
        self.tool_digest = handler_digest(self.handler)
        self.executor.register(ToolManifest(
            "asset.inspect", "Asset inspector", "1.2.0", "builtin:asset-inspector",
            self.tool_digest), self.handler)
        self.invocation = ToolInvocation(
            "inventory-agent", self.agent, "asset.inspect", "inspect", "host.example",
            task_id="task-42", principal_id="analyst-7")

    def grant(self):
        self.permissions.grant(ToolPermission(
            "inventory", "inventory-agent", "asset.inspect", "inspect",
            "host.example", True, "1.2.0", self.tool_digest))

    def test_authorized_dispatch_creates_scoped_receipt(self):
        self.grant()
        result = self.executor.execute(self.invocation, "host.example")
        self.assertEqual(result["status"], "observed")
        rows = self.receipts.list_for_task("task-42", principal_id="analyst-7")
        self.assertEqual(len(rows), 1)
        receipt = rows[0]
        self.assertEqual(receipt.agent_id, "inventory-agent")
        self.assertEqual(receipt.tool_id, "asset.inspect")
        self.assertEqual(receipt.tool_version, "1.2.0")
        self.assertEqual(receipt.tool_handler_digest, self.tool_digest)
        self.assertEqual(receipt.outcome, "succeeded")
        self.assertFalse(receipt.origin_verified)
        self.assertTrue(self.receipts.verify())
        self.assertTrue(self.audit.verify())

    def test_denied_invocation_never_runs_or_records(self):
        calls = []
        handler = lambda target: calls.append(target)
        digest = handler_digest(handler)
        executor = AuthorizedToolExecutor(authorizer=self.kernel, receipt_store=self.receipts)
        executor.register(ToolManifest("denied.tool", "Denied", "1", "test", digest), handler)
        invocation = ToolInvocation(
            "inventory-agent", self.agent, "denied.tool", "inspect", "host.example",
            task_id="task-43", principal_id="analyst-7")
        with self.assertRaises(PermissionError):
            executor.execute(invocation, "host.example")
        self.assertEqual(calls, [])
        self.assertEqual(self.receipts.list_for_task("task-43", principal_id="analyst-7"), ())

    def test_receipt_capture_requires_task_and_principal(self):
        self.grant()
        invocation = ToolInvocation(
            "inventory-agent", self.agent, "asset.inspect", "inspect", "host.example")
        with self.assertRaises(ValueError):
            self.executor.execute(invocation, "host.example")
