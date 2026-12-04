import asyncio
import unittest
from datetime import datetime, timedelta, timezone

from core.contracts import TaskRequest
from core.platform.agent import PlatformInferenceAgent
from core.platform.capabilities import PlatformCapabilityGrant, PlatformCapabilitySet, PlatformPlanRule
from core.platform.inference import InferenceResult


class _Provider:
    async def generate(self, request):
        return InferenceResult(
            request_id=request.request_id,
            provider_request_id="job-1",
            content="untrusted-result",
        )


class PlatformInferenceAgentCapabilityTests(unittest.TestCase):
    def _task(self):
        return TaskRequest(
            task_type=PlatformInferenceAgent.TASK_TYPE,
            target="hello",
            requested_by="principal-1",
            parameters={"skill_id": "skill.ai.inference"},
            task_id="task-1",
        )

    def test_missing_platform_grant_denies_inference(self):
        agent = PlatformInferenceAgent(
            _Provider(), platform_capabilities=PlatformCapabilitySet()
        )
        with self.assertRaises(PermissionError):
            asyncio.run(agent.execute(self._task()))

    def test_matching_platform_grant_allows_inference(self):
        grant = PlatformCapabilityGrant(
            grant_id="grant-inference",
            agent_id=PlatformInferenceAgent.AGENT_ID,
            skill_id="skill.ai.inference",
            tool_id="llm_inference",
            action="tool.execute",
            resource="model:nanogpt:*",
            risk_level="read_only",
            approval_required=False,
            limits={},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        capabilities = PlatformCapabilitySet((grant,), principal_id="principal-1")
        capabilities.replace_policy((
            PlatformPlanRule("agent", grant.agent_id, "execute"),
            PlatformPlanRule("skill", grant.skill_id, "execute"),
            PlatformPlanRule("tool", grant.tool_id, "read"),
        ))
        agent = PlatformInferenceAgent(_Provider(), platform_capabilities=capabilities)
        result = asyncio.run(agent.execute(self._task()))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["content"], "untrusted-result")
        self.assertTrue(result["untrusted"])


if __name__ == "__main__":
    unittest.main()
