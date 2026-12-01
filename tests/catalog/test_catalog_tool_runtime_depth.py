import os, tempfile, unittest
from core.catalog.tools import build_tool_specs

class CatalogToolRuntimeDepthTests(unittest.TestCase):
    def _tool(self, tid):
        return next(s for s in build_tool_specs() if s.tool_id==tid)

    def test_planner_engine_uses_real_planner(self):
        res=self._tool('planner_engine').handler({'goal':'ship safely','task_id':'t1','principal_id':'p1'})
        self.assertEqual(res['status'],'ok')
        self.assertIn('plan_digest',res)
        self.assertGreaterEqual(len(res['steps']),3)

    def test_task_scheduler_plan_is_bounded_control_plane(self):
        res=self._tool('task_scheduler').handler({'action':'plan','goal':'x','task_id':'t1','principal_id':'p1'})
        self.assertEqual(res['mode'],'deterministic-plan')
        self.assertEqual(res['status'],'planned')\n        self.assertFalse(res['executed'])

    def test_memory_manager_verify_local_store(self):
        from core.memory.store import SQLiteOperationalMemoryStore
        import asyncio
        async def run():
            with tempfile.TemporaryDirectory() as td:
                db=os.path.join(td,'m.db')
                s=SQLiteOperationalMemoryStore(db)
                await s.append(case_id='c1',task_id='t1',principal_id='p1',source='test',content='hello')
                await s.close()
                res=self._tool('memory_manager').handler({'action':'verify','db_path':db})
                self.assertTrue(res['result']['verified'])
        asyncio.run(run())

    def test_agent_orchestrator_is_control_plane_only(self):
        res=self._tool('agent_orchestrator').handler({'task':'x','agent_id':'agent.ai_architect_agent'})
        self.assertEqual(res['status'],'unavailable')
        self.assertFalse(res['authorized_execution'])

if __name__ == '__main__':
    unittest.main()
