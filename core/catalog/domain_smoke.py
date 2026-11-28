"""Domain smoke report: deterministic PASS/PARTIAL/FAIL per agent."""
from __future__ import annotations
import asyncio
from core.catalog.registries import AgentRegistry
from core.catalog.smoke import run_catalog_smoke

async def run_domain_smoke(*, domains:list[str]|None=None, limit_per_domain:int=1)->dict:
    ar=AgentRegistry(); report={"domains":{}, "summary":{"PASS":0,"PARTIAL":0,"FAIL":0}}
    by_domain:dict[str,list]= {}
    for a in ar.list_agents():
        if domains and a.domain not in domains: continue
        by_domain.setdefault(a.domain,[]).append(a)
    for dom,agents in sorted(by_domain.items()):
        dom_rows=[]; dom_status="PASS"
        for a in agents[:max(1,min(limit_per_domain,10))]:
            try:
                r=await run_catalog_smoke(a.agent_id)
                status="PASS" if r.get("status")=="succeeded" else "FAIL"
                # any denied active tool auth => PARTIAL (expected when not approved)
                auth=r.get("tool_auth",{})
                if status=="PASS" and any((not v.get("authorized")) for v in auth.values()):
                    status="PARTIAL"
                dom_rows.append({"agent_id":a.agent_id,"skill_id":r.get("skill_id"),"status":status,"tool_auth":auth,"error":r.get("error")})
            except Exception as e:
                status="FAIL"; dom_rows.append({"agent_id":a.agent_id,"status":"FAIL","error":f"{type(e).__name__}:{e}"})
            if status=="FAIL": dom_status="FAIL"
            elif status=="PARTIAL" and dom_status!="FAIL": dom_status="PARTIAL"
            report["summary"][status]+=1
        report["domains"][dom]={"status":dom_status,"agents":dom_rows}
    return report
