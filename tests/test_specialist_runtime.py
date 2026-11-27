import asyncio, unittest
from core.orchestrator.engine import Orchestrator
from core.event_bus.bus import EventBus
from core.state.store import InMemoryStateStore
from core.contracts import TaskRequest
from core.agent_runtime.specialist_registry import register_specialist_agents

class AllowAll:
    async def authorize(self, *a, **k):
        class D: allowed=True; reason='ok'
        return D()
    async def revalidate(self, *a, **k):
        return await self.authorize(*a, **k)

class SpecialistRuntimeTests(unittest.TestCase):
    def test_register_and_execute(self):
        async def run():
            o=Orchestrator(authorizer=AllowAll(), state=InMemoryStateStore(), events=EventBus())
            ids=register_specialist_agents(o)
            self.assertEqual(len(ids), 9)
            r=await o.submit(TaskRequest(task_type='security.red_team', target='scope', requested_by='alice', parameters={'authorized':False}))
            self.assertEqual(r.status.value, 'succeeded')
            self.assertEqual(r.output['summary'], 'blocked-unauthorized')
            self.assertTrue(r.output['untrusted'])
        asyncio.run(run())
