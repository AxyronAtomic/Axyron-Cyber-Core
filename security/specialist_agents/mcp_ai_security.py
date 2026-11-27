from security.specialist_agents.base import AgentFinding, SpecialistAgentBase

class McpAiSecurityAgent(SpecialistAgentBase):
    name = "mcp_ai_security"
    def run(self, context: dict) -> AgentFinding:
        return AgentFinding(agent=self.name, summary="baseline-not-executed", confidence=0.0, evidence=(), uncertainty="specialist logic not fully implemented")
