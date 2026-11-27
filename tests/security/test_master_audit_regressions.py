import asyncio, tempfile, unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.approval_store_impl import SQLiteApprovalStore
from core.state.sqlite_store import SQLiteStateStore
from core.orchestrator.engine import Orchestrator
from core.event_bus.bus import EventBus
from core.state.store import InMemoryStateStore
from core.contracts import AgentManifest, TaskRequest


class BadOutputAgent:
    manifest = AgentManifest("bad", "bad", frozenset({"t"}))
    async def execute(self, task):
        return ["not", "a", "dict"]


class AllowAll:
    async def authorize(self, *a, **k):
        class D: allowed=True; reason='ok'
        return D()
    async def revalidate(self, *a, **k):
        return await self.authorize(*a, **k)


class MasterAuditRegressions(unittest.IsolatedAsyncioTestCase):
    async def test_nondict_output_fails_cleanly(self):
        o = Orchestrator(authorizer=AllowAll(), state=InMemoryStateStore(), events=EventBus())
        o.register(BadOutputAgent())
        r = await o.submit(TaskRequest("t", "x", "u"))
        self.assertEqual(r.status.value, "failed")
        self.assertIn("dictionary", r.error.lower())
        snap = o.agent_resource_snapshot("bad")
        self.assertEqual(snap.active_executions, 0)

    def test_sqlite_approval_rejects_requester_as_approver(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d)/"s.db"
            store = SQLiteStateStore(db)
            try:
                gate = ApprovalGate(store.approval_store())
                req = gate.request("task1", "alice", "task.execute", "task:t:x", "high")
                gate.decide(req.approval_id, "bob", True, "ok")
                with self.assertRaises(ValueError):
                    gate.consume(req.approval_id, task_id=req.task_id, principal_id=req.principal_id, action=req.action, resource=req.resource, approver_id="alice")
            finally:
                store.close()

if __name__ == "__main__":
    unittest.main()
