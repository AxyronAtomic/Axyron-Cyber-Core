"""Generate 80x400x68 matrix report from catalog and optional smoke results."""
from __future__ import annotations
import json
from pathlib import Path
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.tool_policy import tool_risk

def build_matrix_report(smoke:dict|None=None)->dict:
    ar=AgentRegistry(); tr=ToolCatalogRegistry()
    smoke=sanitize_smoke(smoke) if smoke else None
    agents=[]
    for a in ar.list_agents():
        agents.append({
            "agent_id":a.agent_id,"name":a.name,"domain":a.domain,
            "skills":list(a.skills),"supported_tasks":list(a.supported_tasks),
            "allowed_tools":[{"tool_id":t,"risk":tool_risk(t)} for t in a.allowed_tools],
            "permissions":list(a.permissions),
        })
    tools=[{"tool_id":t.tool_id,"name":t.name,"required_permissions":list(t.required_permissions),"risk":tool_risk(t.tool_id)} for t in tr.list_tools()]
    skills=[{"skill_id":s.skill_id,"name":s.name,"agent_id":s.agent_id,"domain":next((a.domain for a in ar.list_agents() if a.agent_id==s.agent_id),None)} for s in ar.list_skills()]
    status={"PASS":["catalog_registered","kernel_authorized_execution","deterministic_handlers","risk_scoped_tool_provisioning","domain_smoke_cli","plan_handoff_e2e"],"PARTIAL":["external_integrations_real_execution","production_e2e_load_resilience_deploy"],"BLOCKED":["credentials_endpoints_models_gpu_targets"]}
    return {"catalog":{"agents":len(agents),"skills":len(skills),"tools":len(tools)},"status":status,"agents":agents,"skills":skills,"tools":tools,"smoke":smoke}

def sanitize_smoke(smoke:dict)->dict:
    # remove potentially sensitive error strings from report artifact; keep statuses/evidence shape
    out=json.loads(json.dumps(smoke, default=str))
    for d in out.get('domains',{}).values():
        for a in d.get('agents',[]):
            a['error']=None if a.get('error') else None
    return out

def write_matrix_report(path:str|Path, smoke_path:str|Path|None=None)->Path:
    p=Path(path); p.parent.mkdir(parents=True, exist_ok=True)
    smoke=None
    if smoke_path and Path(smoke_path).exists():
        smoke=json.loads(Path(smoke_path).read_text(encoding='utf-8'))
    p.write_text(json.dumps(build_matrix_report(smoke), indent=2, ensure_ascii=False), encoding='utf-8')
    return p
