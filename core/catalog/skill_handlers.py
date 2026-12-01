"""Legacy deterministic demonstration templates for catalog skill IDs.

These helpers fabricate bounded summaries from caller-supplied fields. They do
not perform cybersecurity operations, do not authorize actions and are not used
by CatalogTaskAgent. Never count their output as operational skill execution.
"""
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
    if skill_id=="skill.devsecops.secure_ci_cd_assessment":
        return {"summary":"CI/CD security assessed","target":target,"controls":{"signed_commits":bool(p.get('signed_commits')),"protected_branches":bool(p.get('protected_branches')),"secrets_scanned":bool(p.get('secrets_scanned'))}}
    if skill_id=="skill.devsecops.infrastructure_as_code_security":
        issues=[i for i in p.get('issues',[]) if isinstance(i,dict)][:100]
        return {"summary":"IaC security assessed","target":target,"issues":issues,"count":len(issues)}
    if skill_id=="skill.devsecops.security_pipeline_enforcement":
        return {"summary":"Pipeline enforcement evaluated","target":target,"gates":{"sast":bool(p.get('sast')),"sca":bool(p.get('sca')),"secret_scan":bool(p.get('secret_scan')),"policy":bool(p.get('policy'))}}

    # Threat intelligence / hunting
    if skill_id=="skill.threat_intelligence.ioc_extraction":
        text=str(p.get('text',''))
        iocs={"ipv4":re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b",text)[:50],"domains":re.findall(r"\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",text)[:50],"hashes":re.findall(r"\b[a-fA-F0-9]{32,64}\b",text)[:50]}
        return {"summary":"IOCs extracted","target":target,"iocs":iocs}
    if skill_id=="skill.threat_intelligence.ttp_mapping":
        ttps=[t for t in p.get('ttps',[]) if isinstance(t,str)][:100]
        return {"summary":"TTPs mapped","target":target,"ttps":ttps,"framework":p.get('framework','MITRE ATT&CK')}
    if skill_id=="skill.threat_intelligence.threat_actor_profiling":
        return {"summary":"Threat actor profiled","target":target,"actor":str(p.get('actor','unknown')),"confidence":float(p.get('confidence',0.3)) if isinstance(p.get('confidence',0.3),(int,float)) and not isinstance(p.get('confidence'),bool) else 0.3}
    if skill_id=="skill.threat_intelligence.campaign_analysis":
        return {"summary":"Campaign analyzed","target":target,"indicators":p.get('indicators',[]) if isinstance(p.get('indicators'),list) else []}
    if skill_id=="skill.threat_intelligence.threat_intelligence_enrichment":
        return {"summary":"Intelligence enriched","target":target,"enrichment":p.get('enrichment',{}),"sources":p.get('sources',[]) if isinstance(p.get('sources'),list) else []}
    if skill_id=="skill.threat_hunting.hypothesis_driven_hunting":
        hyp=str(p.get('hypothesis','')); return {"summary":"Hunt hypothesis recorded","target":target,"hypothesis":hyp,"testable":bool(hyp.strip())}
    if skill_id=="skill.threat_hunting.behavioral_anomaly_detection":
        ev=p.get('events',[]); return {"summary":"Behavioral anomalies assessed","target":target,"events":len(ev) if isinstance(ev,list) else 0,"anomalies":[]}
    if skill_id=="skill.threat_hunting.lateral_movement_detection":
        return {"summary":"Lateral movement assessed","target":target,"signals":p.get('signals',[]) if isinstance(p.get('signals'),list) else []}
    if skill_id=="skill.threat_hunting.persistence_hunting":
        return {"summary":"Persistence hunting assessed","target":target,"artifacts":p.get('artifacts',[]) if isinstance(p.get('artifacts'),list) else []}
    if skill_id=="skill.threat_hunting.threat_pattern_correlation":
        return {"summary":"Threat patterns correlated","target":target,"patterns":p.get('patterns',[]) if isinstance(p.get('patterns'),list) else []}

    # IR / forensics / malware
    if skill_id=="skill.incident_response.evidence_preservation":
        return {"summary":"Evidence preservation plan","target":target,"actions":["snapshot","hash","chain-of-custody","read-only-copy"],"approved":bool(p.get('approved',False))}
    if skill_id=="skill.incident_response.incident_timeline_reconstruction":
        ev=p.get('events',[]); ev=ev if isinstance(ev,list) else []
        return {"summary":"Timeline reconstructed","target":target,"events":len(ev),"timeline":sorted([e for e in ev if isinstance(e,dict)], key=lambda x:str(x.get('ts','')) )[:200]}
    if skill_id=="skill.incident_response.recovery_coordination":
        return {"summary":"Recovery coordinated","target":target,"steps":["eradicate","restore","monitor","postmortem"],"requires_approval":True}
    if skill_id=="skill.malware_analysis.static_malware_analysis":
        h=str(p.get('sha256','')); return {"summary":"Static analysis recorded","target":target,"sha256":h,"valid_hash":bool(re.fullmatch(r"[a-fA-F0-9]{64}",h))}
    if skill_id=="skill.malware_analysis.dynamic_malware_analysis":
        return {"summary":"Dynamic analysis requires isolated sandbox","target":target,"sandbox_required":True,"executed":False}
    if skill_id=="skill.malware_analysis.behavioral_analysis":
        return {"summary":"Behavioral analysis","target":target,"behaviors":p.get('behaviors',[]) if isinstance(p.get('behaviors'),list) else []}
    if skill_id=="skill.malware_analysis.malware_family_classification":
        return {"summary":"Malware family classified","target":target,"family":str(p.get('family','unknown')),"confidence":0.5}
    if skill_id=="skill.malware_analysis.indicator_extraction":
        return handle_skill("skill.threat_intelligence.ioc_extraction", payload)
    if skill_id=="skill.digital_forensics.disk_forensics":
        return {"summary":"Disk forensics plan","target":target,"read_only":True,"acquisition_approved":bool(p.get('approved',False))}
    if skill_id=="skill.digital_forensics.memory_forensics":
        return {"summary":"Memory forensics plan","target":target,"read_only":True,"acquisition_approved":bool(p.get('approved',False))}
    if skill_id=="skill.digital_forensics.log_forensics":
        logs=str(p.get('logs','')); lines=logs.splitlines(); return {"summary":"Log forensics analyzed","target":target,"lines":len(lines),"suspicious":[l for l in lines if re.search(r'fail|denied|error|unauthorized',l,re.I)][:50]}
    if skill_id=="skill.digital_forensics.file_metadata_analysis":
        meta=p.get('metadata',{}); return {"summary":"File metadata analyzed","target":target,"metadata":meta if isinstance(meta,dict) else {}}
    if skill_id=="skill.digital_forensics.evidence_chain_of_custody":
        return {"summary":"Chain of custody recorded","target":target,"entries":p.get('entries',[]) if isinstance(p.get('entries'),list) else []}

    # Red/blue/pentest - planning/reporting only, no active exploitation
    if skill_id.startswith("skill.red_team.") or skill_id.startswith("skill.penetration_testing."):
        if any(k in skill_id for k in ["simulation","exploit","emulation","attack_path","proof_of_concept","validation"]):
            return {"summary":"Action requires explicit authorization and scope","target":target,"authorized":bool(p.get('authorized',False)),"executed":False,"mode":"planning-only"}
        return {"summary":"Security test plan/report generated","target":target,"authorized":bool(p.get('authorized',False)),"artifacts":[]}
    if skill_id.startswith("skill.blue_team."):
        return {"summary":"Defensive assessment generated","target":target,"controls":p.get('controls',[]) if isinstance(p.get('controls'),list) else [],"gaps":[]}

    # Identity/endpoint/container/cloud/web/api/network
    if skill_id.startswith("skill.identity_security."):
        return {"summary":"Identity security assessed","target":target,"findings":[],"requires_review":True}
    if skill_id.startswith("skill.endpoint_security."):
        return {"summary":"Endpoint security assessed","target":target,"findings":[],"isolation_required":False}
    if skill_id.startswith("skill.container_security."):
        return {"summary":"Container security assessed","target":target,"findings":[],"k8s":bool(p.get('kubernetes',False))}
    if skill_id.startswith("skill.cloud_security."):
        return {"summary":"Cloud security assessed","target":target,"provider":str(p.get('provider','unknown')),"findings":[]}
    if skill_id.startswith("skill.web_application_security."):
        return {"summary":"Web app security assessed","target":target,"authorized":bool(p.get('authorized',False)),"findings":[],"executed":False}
    if skill_id.startswith("skill.api_security."):
        return {"summary":"API security assessed","target":target,"authorized":bool(p.get('authorized',False)),"findings":[],"executed":False}
    if skill_id.startswith("skill.network_security."):
        return {"summary":"Network security assessed","target":target,"authorized":bool(p.get('authorized',False)),"findings":[],"executed":False}

    # MCP security
    if skill_id.startswith("skill.mcp_security."):
        return {"summary":"MCP security assessed","target":target,"server":str(p.get('server','unknown')),"findings":[]}

    # SOC analyst remaining
    if skill_id.startswith("skill.soc_analyst."):
        return {"summary":"SOC analysis completed","target":target,"severity":str(p.get('severity','medium')),"queue":"triage"}

    # Software engineering
    if skill_id.startswith(("skill.software_architect.","skill.backend_engineering.","skill.frontend_engineering.","skill.full_stack.","skill.python_engineering.","skill.javascript_and_typescript.","skill.database_engineering.","skill.api_engineering.","skill.software_testing.","skill.debugging.","skill.code_review.","skill.refactoring.","skill.performance_engineering.","skill.software_reliability.","skill.documentation_engineering.")):
        from pathlib import Path as _P
        from core.catalog.tools import h_code_analyzer, h_dependency_analyzer, h_test_generator, h_debugger
        evidence={"checks":["input-validated","deterministic-plan","no-destructive-actions"]}
        tp=_P(target) if target else None
        if tp and tp.exists() and tp.is_file():
            try:
                code=tp.read_text(encoding='utf-8',errors='replace')[:200000]
                evidence["code"]=h_code_analyzer({"code":code})
            except Exception: pass
        if tp and tp.exists():
            try: evidence["dependencies"]=h_dependency_analyzer({"path":str(tp if tp.is_dir() else tp.parent)})
            except Exception: pass
        if "testing" in skill_id:
            evidence["test_template"]=h_test_generator({"target":target or "module"})
        if "debugging" in skill_id:
            evidence["debug"]=h_debugger({"symptom":str(p.get('symptom',target or 'unspecified'))})
        return {"summary":"Software engineering task assessed","target":target,"domain":"software_engineering",**evidence}

    # Web
    if skill_id.startswith("skill.web_research.") or skill_id.startswith("skill.web_automation.") or skill_id.startswith("skill.web_scraping.") or skill_id.startswith("skill.seo.") or skill_id.startswith("skill.ui_ux.") or skill_id.startswith("skill.web_performance.") or skill_id.startswith("skill.e_commerce.") or skill_id.startswith("skill.web_infrastructure.") or skill_id.startswith("skill.content_intelligence.") or skill_id.startswith("skill.web_accessibility."):
        return {"summary":"Web task assessed","target":target,"domain":"web","authorized":bool(p.get('authorized',False)),"findings":[]}

    # Infrastructure / DevOps
    if skill_id.startswith(("skill.devops.","skill.cloud_infrastructure.","skill.kubernetes.","skill.linux_systems.","skill.windows_systems.","skill.ci_cd.","skill.observability.","skill.database_operations.","skill.network_infrastructure.","skill.disaster_recovery.")):
        from core.catalog.tools import h_docker_manager,h_kubernetes_manager,h_cloud_manager,h_ci_cd_manager
        evidence={"authorized":bool(p.get('authorized',False)),"changes_applied":False}
        if "kubernetes" in skill_id: evidence["k8s"]=h_kubernetes_manager({"action":"get"})
        if "cloud_infrastructure" in skill_id: evidence["cloud"]=h_cloud_manager({"provider":str(p.get('provider','aws')),"action":"status"})
        if "ci_cd" in skill_id or "devops" in skill_id: evidence["cicd"]=h_ci_cd_manager({"action":"status"})
        if "devops" in skill_id: evidence["docker"]=h_docker_manager({"action":"ps"})
        return {"summary":"Infrastructure task assessed","target":target,"domain":"infrastructure",**evidence}

    # AI / agents
    if skill_id.startswith(("skill.ai_architect.","skill.llm_engineering.","skill.multi_agent_orchestration.","skill.multi_orchestration.","skill.ai_security.","skill.rag_engineering.","skill.machine_learning.","skill.model_fine_tuning.","skill.ai_evaluation.","skill.ai_memory.","skill.ai_inference.")):
        from core.catalog.tools import h_llm_inference
        llm=h_llm_inference({"prompt":f"{skill_id}:{target or 'task'}"})
        return {"summary":"AI task assessed","target":target,"domain":"ai_agents","mode":llm.get("mode"),"llm_status":llm.get("status"),"model_runtime_attached":llm.get("status")=="ok" and llm.get("mode")=="platform"}

    # Reasoning
    if skill_id.startswith("skill.logical_reasoning.") or skill_id.startswith("skill.critical_thinking.") or skill_id.startswith("skill.strategic_planning.") or skill_id.startswith("skill.decision_intelligence.") or skill_id.startswith("skill.mathematical_reasoning.") or skill_id.startswith("skill.research_intelligence.") or skill_id.startswith("skill.problem_solving.") or skill_id.startswith("skill.knowledge_graph.") or skill_id.startswith("skill.predictive_intelligence.") or skill_id.startswith("skill.autonomous_planning."):
        return {"summary":"Reasoning task assessed","target":target,"domain":"reasoning","facts":[],"assumptions":[],"conclusion":"not-verified"}

    # Data / automation
    if skill_id.startswith("skill.data_engineering.") or skill_id.startswith("skill.data_science.") or skill_id.startswith("skill.business_intelligence.") or skill_id.startswith("skill.workflow_automation.") or skill_id.startswith("skill.digital_operations."):
        return {"summary":"Data/automation task assessed","target":target,"domain":"data_automation","rows":p.get('rows',0) if isinstance(p.get('rows',0),int) and not isinstance(p.get('rows',0),bool) else 0}

    return None
