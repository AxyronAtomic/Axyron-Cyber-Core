from security.specialist_agents.base import AgentFinding, SpecialistAgentBase

class BlueTeamAgent(SpecialistAgentBase):
    name = "blue_team"
    def run(self, context: dict) -> AgentFinding:
        if not isinstance(context, dict):
            raise TypeError("context must be dict")
        return AgentFinding(agent=self.name, summary="hardening-baseline", confidence=0.5, evidence=tuple(context.get('controls',[])[:5]), uncertainty="environment-specific")
