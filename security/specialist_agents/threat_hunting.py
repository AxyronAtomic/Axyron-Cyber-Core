from security.specialist_agents.base import AgentFinding, SpecialistAgentBase

class ThreatHuntingAgent(SpecialistAgentBase):
    name = "threat_hunting"
    def run(self, context: dict) -> AgentFinding:
        if not isinstance(context, dict):
            raise TypeError("context must be dict")
        return AgentFinding(agent=self.name, summary=f"hunt:{context.get('target','unknown')}", confidence=0.5 if context.get('indicators') else 0.2, evidence=tuple(context.get('indicators',[])[:5]), uncertainty="baseline rule-based")
