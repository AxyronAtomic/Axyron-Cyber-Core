from security.specialist_agents.base import AgentFinding, SpecialistAgentBase

class DevSecOpsAgent(SpecialistAgentBase):
    name = "devsecops"
    def run(self, context: dict) -> AgentFinding:
        if not isinstance(context, dict):
            raise TypeError("context must be dict")
        issues=context.get('issues',[]); return AgentFinding(agent=self.name, summary=f"devsecops_issues:{len(issues)}", confidence=0.6, evidence=tuple(map(str,issues[:5])), uncertainty="code context dependent")
