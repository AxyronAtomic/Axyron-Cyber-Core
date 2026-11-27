from security.specialist_agents.base import AgentFinding, SpecialistAgentBase

class ReportingAgent(SpecialistAgentBase):
    name = "reporting"
    def run(self, context: dict) -> AgentFinding:
        if not isinstance(context, dict):
            raise TypeError("context must be dict")
        return AgentFinding(agent=self.name, summary="report-compiled", confidence=0.7, evidence=tuple(context.get('evidence_refs',[])[:10]), uncertainty="depends on upstream evidence")
