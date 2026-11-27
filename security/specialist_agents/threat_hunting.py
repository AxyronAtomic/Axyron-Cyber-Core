from security.specialist_agents.base import AgentFinding, SpecialistAgentBase

class ThreatHuntingAgent(SpecialistAgentBase):
    name = "threat_hunting"
    def run(self, context: dict) -> AgentFinding:
        return AgentFinding(agent=self.name, summary="baseline-not-executed", confidence=0.0, evidence=(), uncertainty="specialist logic not fully implemented")
