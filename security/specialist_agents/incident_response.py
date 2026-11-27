from security.specialist_agents.base import AgentFinding, SpecialistAgentBase

class IncidentResponseAgent(SpecialistAgentBase):
    name = "incident_response"
    def run(self, context: dict) -> AgentFinding:
        if not isinstance(context, dict):
            raise TypeError("context must be dict")
        sev=context.get('severity','unknown'); return AgentFinding(agent=self.name, summary=f"ir_severity:{sev}", confidence=0.6, evidence=tuple(context.get('evidence',[])[:5]), uncertainty="playbook automation partial")
