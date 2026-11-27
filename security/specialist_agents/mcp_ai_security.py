from security.specialist_agents.base import AgentFinding, SpecialistAgentBase

class McpAiSecurityAgent(SpecialistAgentBase):
    name = "mcp_ai_security"
    def run(self, context: dict) -> AgentFinding:
        if not isinstance(context, dict):
            raise TypeError("context must be dict")
        return AgentFinding(agent=self.name, summary="mcp-ai-security-baseline", confidence=0.5, evidence=tuple(context.get('observations',[])[:5]), uncertainty="adversarial coverage partial")
