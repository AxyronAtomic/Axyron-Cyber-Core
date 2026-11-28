"""Deterministic PASS/PARTIAL/BLOCKED evidence for all 400 skills and 68 tools."""
from __future__ import annotations
import tempfile, os, json
from pathlib import Path
from typing import Any
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.catalog.skill_handlers import handle_skill
from core.catalog.tool_policy import tool_risk

def _safe_tool_args(tool_id:str, schema:dict)->dict[str,Any]:
    base={
        'web_search':{'query':'test'},'web_browser':{'url':'https://example.com','action':'snapshot'},
        'http_client':{'url':'https://example.com','method':'GET'},'web_scraper':{'html':'<html><title>x</title></html>'},
        'html_parser':{'html':'<div></div>'},'dom_inspector':{'html':'<div id="a"></div>','selector':'div'},
        'dns_lookup':{'host':'example.com'},'whois_lookup':{'query':'example.com'},'tls_inspector':{'host':'example.com','port':443},
        'url_analyzer':{'url':'https://example.com/path?q=1'},'asset_discovery':{'target':'example.com','authorized':True},
        'port_scanner':{'target':'127.0.0.1','authorized':True,'ports':[80]},'service_detector':{'target':'127.0.0.1','authorized':True},
        'vulnerability_scanner':{'target':'127.0.0.1','authorized':True},'cve_lookup':{'cve_id':'CVE-2024-0001'},
        'cvss_calculator':{'vector':'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N'},'nmap_adapter':{'target':'127.0.0.1','authorized':True},
        'http_security_tester':{'target':'https://example.com','authorized':True},'ssl_security_checker':{'target':'example.com','authorized':True},
        'ioc_analyzer':{'iocs':['1.2.3.4']},'log_analyzer':{'logs':'error happened'},'yara_scanner':{'content':'abc','rules':'rule x { condition: true }'},
        'code_reader':{'path':'README.md'},'code_search':{'root':'.','pattern':'def'},
        'code_analyzer':{'code':'def f():\n  return 1'},'static_analyzer':{'path':'.'},'test_runner':{'command':'python3 -m unittest'},
        'test_generator':{'target':'mod'},'debugger':{'symptom':'boom'},'profiler':{'target':'mod'},'dependency_analyzer':{'path':'.'},
        'package_manager':{'action':'list'},'git_manager':{'action':'status'},
        'shell_executor':{'command':'echo hi'},'file_manager':{'action':'exists','path':'README.md'},'process_manager':{'action':'list'},
        'docker_manager':{'action':'ps'},'kubernetes_manager':{'action':'get'},'cloud_manager':{'provider':'aws','action':'status'},
        'deployment_manager':{'action':'status'},'ci_cd_manager':{'action':'status'},'monitoring_client':{'query':'status'},
        'log_collector':{'source':'app'},'sql_executor':{'query':'SELECT 1'},'database_manager':{'action':'status'},
        'vector_search':{'query':'x'},'embedding_generator':{'text':'hello'},'document_parser':{'content':'doc'},
        'data_transformer':{'data':{'a':1},'operation':'keys'},'knowledge_graph':{'action':'stats'},'data_validator':{'schema':{'required':['a']},'data':{'a':1}},
        'llm_inference':{'prompt':'hello'},'model_registry':{'action':'list'},'model_evaluator':{'model':'m'},
        'reasoning_engine':{'problem':'x'},'planner_engine':{'goal':'g','task_id':'t','principal_id':'p'},
        'memory_manager':{'action':'stats'},'agent_orchestrator':{'task':'x'},'task_scheduler':{'action':'plan','goal':'g','task_id':'t','principal_id':'p'},
        'policy_engine':{'action':'check'},'permission_manager':{'action':'list'},'secret_vault':{'action':'list'},
        'audit_logger':{'event':'x'},'evidence_store':{'action':'list'},'approval_manager':{'action':'list'},
        'sandbox_executor':{'code':'print(1)'},'incident_manager':{'action':'list'},
    }
    if tool_id in base: return base[tool_id]
    # fallback from schema
    req=schema.get('required',[]) if isinstance(schema,dict) else []
    props=schema.get('properties',{}) if isinstance(schema,dict) else {}
    out={}
    for k in req:
        p=props.get(k,{}) if isinstance(props,dict) else {}
        t=p.get('type')
        if t=='string': out[k]='test'
        elif t=='integer': out[k]=1
        elif t=='boolean': out[k]=True
        elif t=='object': out[k]={}
        elif t=='array': out[k]=[]
        else: out[k]='test'
    return out

def build_runtime_matrix()->dict:
    ar=AgentRegistry(); tr=ToolCatalogRegistry()
    skill_rows=[]; tool_rows=[]
    for s in ar.list_skills():
        try:
            payload={'target':'example.com','parameters':{'authorized':False}}
            out=handle_skill(s.skill_id, payload)
            status='PASS' if isinstance(out,dict) and 'summary' in out else 'FAIL'
            skill_rows.append({'skill_id':s.skill_id,'domain':next((a.domain for a in ar.list_agents() if a.agent_id==s.agent_id),None),'status':status})
        except Exception as e:
            skill_rows.append({'skill_id':s.skill_id,'status':'FAIL','error':type(e).__name__})
    for t in tr.list_tools():
        risk=tool_risk(t.tool_id)
        try:
            args=_safe_tool_args(t.tool_id, t.args_schema)
            if t.tool_id=='code_writer':
                fd,path=tempfile.mkstemp(prefix='axm_', dir=os.getcwd())
                os.close(fd); os.unlink(path)
                args={'path':os.path.relpath(path, os.getcwd()),'content':'x'}
            if t.tool_id=='sandbox_executor':
                args={'command':'python -c "print(1)"'}
            out=t.handler(args) if t.handler else None
            if isinstance(out,dict) and out.get('status') in {'ok','unavailable'}:
                if out.get('status')=='unavailable':
                    status='BLOCKED'
                elif risk in {'mutating','active_external'} and out.get('executed') is True:
                    status='PARTIAL'
                else:
                    status='PASS'
            else:
                status='FAIL'
            tool_rows.append({'tool_id':t.tool_id,'risk':risk,'status':status,'mode':out.get('mode') if isinstance(out,dict) else None})
        except PermissionError:
            tool_rows.append({'tool_id':t.tool_id,'risk':risk,'status':'PASS','note':'deny-by-default'})
        except Exception as e:
            tool_rows.append({'tool_id':t.tool_id,'risk':risk,'status':'FAIL','error':type(e).__name__})
    return {
        'summary':{
            'skills':{'total':len(skill_rows),'PASS':sum(r['status']=='PASS' for r in skill_rows),'PARTIAL':sum(r['status']=='PARTIAL' for r in skill_rows),'BLOCKED':sum(r['status']=='BLOCKED' for r in skill_rows),'FAIL':sum(r['status']=='FAIL' for r in skill_rows)},
            'tools':{'total':len(tool_rows),'PASS':sum(r['status']=='PASS' for r in tool_rows),'PARTIAL':sum(r['status']=='PARTIAL' for r in tool_rows),'BLOCKED':sum(r['status']=='BLOCKED' for r in tool_rows),'FAIL':sum(r['status']=='FAIL' for r in tool_rows)},
        },
        'skills':skill_rows,'tools':tool_rows,
    }
