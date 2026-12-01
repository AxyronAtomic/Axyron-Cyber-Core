import unittest

from core.catalog.tools import build_tool_specs


class CatalogToolRuntimeDepthTests(unittest.TestCase):
    def _tool(self, tool_id):
        return next(spec for spec in build_tool_specs() if spec.tool_id == tool_id)

    def test_planner_engine_uses_real_bounded_planner(self):
        result = self._tool("planner_engine").handler({
            "goal": "ship safely", "task_id": "t1", "principal_id": "p1",
        })
        self.assertEqual(result["status"], "ok")
        self.assertIn("plan_digest", result)
        self.assertGreaterEqual(len(result["steps"]), 3)

    def test_task_scheduler_returns_plan_without_claiming_scheduling(self):
        result = self._tool("task_scheduler").handler({
            "action": "plan", "goal": "x", "task_id": "t1", "principal_id": "p1",
        })
        self.assertEqual(result["mode"], "deterministic-plan")
        self.assertEqual(result["status"], "planned")
        self.assertFalse(result["executed"])

    def test_default_memory_handler_is_unavailable_without_authorized_injection(self):
        result = self._tool("memory_manager").handler({
            "action": "verify",
            "db_path": "/tmp/untrusted-memory.sqlite3",
            "principal_id": "attacker",
        })
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["executed"])

    def test_agent_orchestrator_is_not_connected_to_kernel_submission(self):
        result = self._tool("agent_orchestrator").handler({
            "task": "x", "agent_id": "agent.ai_architect_agent",
        })
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["authorized_execution"])


if __name__ == "__main__":
    unittest.main()
