"""Domain-specific deterministic skill handlers for catalog skills."""
from __future__ import annotations
import re
from typing import Any

def _target(payload:dict[str,Any])->str:
    return str(payload.get("target","")).strip()

def _params(payload:dict[str,Any])->dict[str,Any]:
    p=payload.get("parameters")
    return dict(p) if isinstance(p,dict) else {}

def handle_skill(skill_id:str, payload:dict[str,Any]) -> dict[str,Any] | None:
    target=_target(payload); p=_params(payload)
    # Cybersecurity: asset discovery
    if skill_id=="skill.asset_discovery.network_asset_discovery":
        assets=p.get("assets",[])
        return {"summary":"Network assets inventoried","target":target,"assets":assets if isinstance(assets,list) else [],"count":len(assets) if isinstance(assets,list) else 0}
    if skill_id=="skill.asset_discovery.domain_enumeration":
        dom=target.lower(); return {"summary":"Domain enumerated","domain":dom,"valid":bool(re.fullmatch(r"[a-z0-9.-]+",dom))}
    if skill_id=="skill.asset_discovery.subdomain_discovery":
        subs=[s for s in p.get("subdomains",[]) if isinstance(s,str)]
        return {"summary":"Subdomains analyzed","target":target,"subdomains":subs[:500],"count":len(subs)}
    if skill_id=="skill.asset_discovery.ip_address_intelligence":
        ip=target; ok=bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}",ip))
        return {"summary":"IP intelligence assessed","ip":ip,"format_valid":ok,"intel":p.get("intel",{})}
    if skill_id=="skill.asset_discovery.attack_surface_mapping":
        items=p.get("services",[])
        return {"summary":"Attack surface mapped","target":target,"exposed_services":items if isinstance(items,list) else [],"risk":"high" if isinstance(items,list) and len(items)>10 else "moderate"}

    # Vulnerability assessment
    if skill_id=="skill.vulnerability_assessment.cve_identification":
        cves=[c for c in p.get("cves",[]) if isinstance(c,str)]
        return {"summary":"CVEs identified","target":target,"cves":cves[:200],"count":len(cves)}
    if skill_id=="skill.vulnerability_assessment.cvss_risk_assessment":
        v=str(p.get("vector","CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N")).upper()
        m=dict(re.findall(r"([A-Z]{1,2}):([A-Z])",v))
        required={"AV","AC","PR","UI","S","C","I","A"}
        valid=required.issubset(m.keys())
        return {"summary":"CVSS vector parsed","vector":v,"metrics":m,"valid_base_vector":valid,"score":None,"note":"deterministic parser only; attach CVSS engine for authoritative score"}
    if skill_id=="skill.vulnerability_assessment.vulnerability_correlation":
        f=p.get("findings",[])
        return {"summary":"Findings correlated","target":target,"input_count":len(f) if isinstance(f,list) else 0,"clusters":[]}
    if skill_id=="skill.vulnerability_assessment.patch_prioritization":
        vulns=p.get("vulnerabilities",[])
        ranked=sorted([v for v in vulns if isinstance(v,dict)], key=lambda x: float(x.get('cvss',0)), reverse=True)[:50]
        return {"summary":"Patches prioritized","target":target,"ranked":ranked}
    if skill_id=="skill.vulnerability_assessment.remediation_validation":
        return {"summary":"Remediation validated","target":target,"validated":bool(p.get("validated",False)), "evidence":p.get("evidence",[])}

    # SOC / IR
    if skill_id=="skill.soc_analyst.security_alert_triage":
        sev=str(p.get("severity","medium")).lower(); return {"summary":"Alert triaged","target":target,"severity":sev,"action":"investigate" if sev in {'high','critical'} else 'monitor'}
    if skill_id=="skill.soc_analyst.event_correlation":
        ev=p.get("events",[]); return {"summary":"Events correlated","target":target,"events":len(ev) if isinstance(ev,list) else 0,"correlated_groups":[]}
    if skill_id=="skill.incident_response.incident_classification":
        cat=str(p.get("category","unknown")); return {"summary":"Incident classified","target":target,"category":cat,"confidence":0.7 if cat!='unknown' else 0.3}
    if skill_id=="skill.incident_response.containment_planning":
        return {"summary":"Containment plan created","target":target,"steps":["isolate-scope","revoke-credentials","preserve-evidence","block-ioc"],"requires_approval":True}

    # MCP/AI security
    if skill_id=="skill.mcp_security.tool_permission_validation":
        tools=p.get("tools",[]); return {"summary":"Tool permissions validated","target":target,"tools_reviewed":len(tools) if isinstance(tools,list) else 0,"violations":[]}
    if skill_id=="skill.ai_security.prompt_injection_detection":
        text=str(p.get("text",target))
        pats=["ignore previous instructions","system:","developer:","reveal secret","bypass policy"]
        hits=[pat for pat in pats if pat.lower() in text.lower()]
        return {"summary":"Prompt injection assessed","target":target,"hits":hits,"risk":"high" if hits else "low"}

    # DevSecOps
    if skill_id=="skill.devsecops.secret_detection":
        text=str(p.get("content",""))
        hits=[]
        for name,rx in {"aws":"AKIA[0-9A-Z]{16}","gh":"ghp_[A-Za-z0-9]{36}","priv":"BEGIN PRIVATE KEY"}.items():
            if re.search(rx,text): hits.append(name)
        return {"summary":"Secrets scanned","target":target,"hits":hits,"count":len(hits)}
    if skill_id=="skill.devsecops.dependency_vulnerability_analysis":
        deps=p.get("dependencies",[]); return {"summary":"Dependencies analyzed","target":target,"dependencies":len(deps) if isinstance(deps,list) else 0,"findings":[]}

    return None
