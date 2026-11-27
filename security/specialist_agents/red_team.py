from security.specialist_agents.base import AgentFinding, SpecialistAgentBase

class RedTeamAgent(SpecialistAgentBase):
    name = "red_team"
    def run(self, context: dict) -> AgentFinding:
        if not isinstance(context, dict):
            raise TypeError("context must be dict")
        auth=bool(context.get('authorized',False)); return AgentFinding(agent=self.name, summary="authorized-scope" if auth else "blocked-unauthorized", confidence=0.8 if auth else 0.0, evidence=(), uncertainty="strict scope enforcement required")
