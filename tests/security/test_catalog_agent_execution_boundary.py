"""Catalog agent execution must not bypass the kernel tool boundary."""
import asyncio
import unittest

from core.catalog.agent_runtime import CatalogTaskAgent
from core.catalog.model import AgentSpec, SkillSpec, ToolSpec
from core.contracts import TaskRequest


class _Agents:
    def __init__(self, skill):
        self._skill = skill

    def get_skill(self, skill_id):
        return self._skill if skill_id == self._skill.skill_id else None


class _Tools:
    def __init__(self, tool):
        self._tool = tool

    def get(self, tool_id):
        return self._tool if tool_id == self._tool.tool_id else None


class _DenyingExecutor:
    def __init__(self):
        self.calls = 0

    def execute(self, invocation):
        self.calls += 1
        raise PermissionError("tool-permission-denied")


class _ReturningExecutor:
    def __init__(self, result):
        self.result = result

    def execute(self, invocation):
        return self.result


class CatalogAgentExecutionBoundaryTests(unittest.TestCase):
    def test_skill_handler_cannot_bypass_policy_when_tool_is_denied(self):
        handler_calls = []

        def handler(_args):
            handler_calls.append("executed")
            return {"should": "never happen"}

        agent = AgentSpec(
            agent_id="agent.test",
            name="Test Agent",
            domain="cybersecurity",
            description="test",
            skills=("skill.test",),
            supported_tasks=("agent.execute.agent.test",),
            allowed_tools=("restricted_tool",),
            permissions=("security.read",),
            input_schema={"type": "object", "required": ["skill_id", "input"]},
            output_schema={
                "type": "object",
                "required": ["status", "agent_id", "skill_id", "result"],
            },
        )
        skill = SkillSpec(
            skill_id="skill.test",
            name="Test Skill",
            description="test",
            agent_id=agent.agent_id,
            input_schema={"type": "object", "required": ["target"]},
            output_schema={
                "type": "object",
                "required": ["status", "agent_id", "skill_id", "result"],
            },
            required_permissions=("security.read",),
            allowed_tools=("restricted_tool",),
        )
        tool = ToolSpec(
            tool_id="restricted_tool",
            name="Restricted Tool",
            description="test",
            args_schema={"type": "object"},
            output_schema={"type": "object"},
            required_permissions=("security.read",),
            handler=handler,
        )
        executor = _DenyingExecutor()
        runtime_agent = CatalogTaskAgent(
            agent,
            agents=_Agents(skill),
            tools=_Tools(tool),
            executor=executor,
        )

        task = TaskRequest(
            task_type="agent.execute.agent.test",
            target="example",
            requested_by="user-1",
            parameters={"skill_id": "skill.test", "input": {"target": "example"}},
        )
        result = asyncio.run(runtime_agent.execute(task))

        self.assertEqual(result["result"]["status"], "blocked")
        self.assertEqual(executor.calls, 1)
        self.assertEqual(handler_calls, [])

    def test_unavailable_tool_result_is_not_reported_as_agent_success(self):
        agent = AgentSpec(
            agent_id="agent.test", name="Test Agent", domain="cybersecurity",
            description="test", skills=("skill.test",),
            supported_tasks=("agent.execute.agent.test",),
            allowed_tools=("restricted_tool",), permissions=("security.read",),
            input_schema={"type": "object", "required": ["skill_id", "input"]},
            output_schema={"type": "object", "required": ["status", "agent_id", "skill_id", "result"]},
        )
        skill = SkillSpec(
            skill_id="skill.test", name="Test Skill", description="test",
            agent_id=agent.agent_id,
            input_schema={"type": "object", "required": ["target"]},
            output_schema={"type": "object", "required": ["status", "agent_id", "skill_id", "result"]},
            required_permissions=("security.read",), allowed_tools=("restricted_tool",),
        )
        tool = ToolSpec(
            tool_id="restricted_tool", name="Restricted Tool", description="test",
            args_schema={"type": "object"}, output_schema={"type": "object"},
            required_permissions=("security.read",), handler=lambda _args: {},
        )
        runtime_agent = CatalogTaskAgent(
            agent, agents=_Agents(skill), tools=_Tools(tool),
            executor=_ReturningExecutor({
                "tool_id": "restricted_tool", "status": "unavailable",
                "executed": False, "reason": "provider-not-attached",
            }),
        )
        task = TaskRequest(
            task_type="agent.execute.agent.test", target="example",
            requested_by="user-1",
            parameters={"skill_id": "skill.test", "input": {"target": "example"}},
        )

        result = asyncio.run(runtime_agent.execute(task))

        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["result"]["status"], "unavailable")
        self.assertEqual(result["result"]["tool_result"]["reason"], "provider-not-attached")
        self.assertNotIn("executed via", result["result"]["summary"])

    def test_skill_id_is_explicit_and_never_defaults_to_first_skill(self):
        agent = AgentSpec(
            agent_id="agent.test",
            name="Test Agent",
            domain="cybersecurity",
            description="test",
            skills=("skill.test",),
            supported_tasks=("agent.execute.agent.test",),
            allowed_tools=("restricted_tool",),
            permissions=("security.read",),
            input_schema={"type": "object", "required": ["skill_id", "input"]},
            output_schema={
                "type": "object",
                "required": ["status", "agent_id", "skill_id", "result"],
            },
        )
        skill = SkillSpec(
            skill_id="skill.test",
            name="Test Skill",
            description="test",
            agent_id=agent.agent_id,
            input_schema={"type": "object", "required": ["target"]},
            output_schema={
                "type": "object",
                "required": ["status", "agent_id", "skill_id", "result"],
            },
            required_permissions=("security.read",),
            allowed_tools=("restricted_tool",),
        )
        tool = ToolSpec(
            tool_id="restricted_tool",
            name="Restricted Tool",
            description="test",
            args_schema={"type": "object"},
            output_schema={"type": "object"},
            required_permissions=("security.read",),
            handler=lambda _args: {},
        )
        runtime_agent = CatalogTaskAgent(
            agent,
            agents=_Agents(skill),
            tools=_Tools(tool),
            executor=_DenyingExecutor(),
        )
        task = TaskRequest(
            task_type="agent.execute.agent.test",
            target="example",
            requested_by="user-1",
            parameters={"input": {"target": "example"}},
        )

        with self.assertRaises(PermissionError):
            asyncio.run(runtime_agent.execute(task))


if __name__ == "__main__":
    unittest.main()
