"""Build/register baseline specialist agents with explicit task-type mapping."""
from __future__ import annotations
from core.agent_runtime.specialist_agent import SpecialistRuntimeAgent
from security.specialist_agents.threat_hunting import ThreatHuntingAgent
from security.specialist_agents.vulnerability_assessment import VulnerabilityAssessmentAgent
from security.specialist_agents.incident_response import IncidentResponseAgent
from security.specialist_agents.malware_analysis import MalwareAnalysisAgent
from security.specialist_agents.red_team import RedTeamAgent
from security.specialist_agents.blue_team import BlueTeamAgent
from security.specialist_agents.devsecops import DevSecOpsAgent
from security.specialist_agents.mcp_ai_security import McpAiSecurityAgent
from security.specialist_agents.reporting import ReportingAgent


DEFAULT_SPECIALISTS = [
    ("specialist.threat-hunting", "security.threat_hunt", ThreatHuntingAgent()),
    ("specialist.vuln-assessment", "security.vulnerability_assessment", VulnerabilityAssessmentAgent()),
    ("specialist.incident-response", "security.incident_response", IncidentResponseAgent()),
    ("specialist.malware-analysis", "security.malware_analysis", MalwareAnalysisAgent()),
    ("specialist.red-team", "security.red_team", RedTeamAgent()),
    ("specialist.blue-team", "security.blue_team", BlueTeamAgent()),
    ("specialist.devsecops", "security.devsecops", DevSecOpsAgent()),
    ("specialist.mcp-ai-security", "security.mcp_ai_security", McpAiSecurityAgent()),
    ("specialist.reporting", "security.reporting", ReportingAgent()),
]


def build_specialist_runtime_agents() -> list[SpecialistRuntimeAgent]:
    return [SpecialistRuntimeAgent(specialist=s, agent_id=aid, task_type=tt) for aid, tt, s in DEFAULT_SPECIALISTS]


def register_specialist_agents(orchestrator) -> list[str]:
    ids = []
    for agent in build_specialist_runtime_agents():
        orchestrator.register(agent)
        ids.append(agent.manifest.agent_id)
    return ids
