"""Legacy catalog facade.

Direct catalog skill execution is deliberately disabled. Skill handlers must be
invoked through CatalogTaskAgent -> AuthorizedToolExecutor -> Security Kernel.
This facade remains for schema validation and compatibility only.
"""
from __future__ import annotations

from typing import Any

from core.catalog.registries import AgentRegistry, ToolCatalogRegistry
from core.permissions.tool_schema import ToolSchemaError, validate_schema


class CatalogRuntime:
    def __init__(
        self,
        agent_registry: AgentRegistry | None = None,
        tool_registry: ToolCatalogRegistry | None = None,
    ):
        self.agents = agent_registry or AgentRegistry()
        self.tools = tool_registry or ToolCatalogRegistry()

    def execute_skill(
        self, *, agent_id: str, skill_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        agent = self.agents.get_agent(agent_id)
        if agent is None:
            raise ValueError("unknown agent")
        skill = self.agents.get_skill(skill_id)
        if skill is None or skill.agent_id != agent_id:
            raise ValueError("unknown skill for agent")
        if not isinstance(payload, dict):
            raise TypeError("payload must be dict")
        try:
            validate_schema(payload, skill.input_schema)
        except ToolSchemaError as exc:
            raise ValueError(f"skill input invalid: {exc}") from exc

        raise PermissionError(
            "direct-catalog-execution-disabled: "
            "use CatalogTaskAgent with AuthorizedToolExecutor and live auth context"
        )

    @staticmethod
    def _map_args(tool_id:str, target:str, params:dict[str,Any]) -> dict[str,Any] | None:
        p=dict(params)
        if tool_id in {"web_search"}: return {"query":p.get("query",target)}
        if tool_id in {"web_browser","http_client","url_analyzer"}: return {"url":p.get("url",target if target.startswith('http') else f'https://{target}')}
        if tool_id in {"web_scraper","html_parser"}: return {"html":p.get("html",p.get("content",f"<html><title>{target}</title></html>"))}
        if tool_id=="document_parser": return {"content":p.get("content",p.get("text",target))}
        if tool_id in {"dom_inspector"}: return {"html":p.get("html",f"<div>{target}</div>"),"selector":p.get("selector","div")}
        if tool_id in {"dns_lookup","tls_inspector"}: return {"host":p.get("host",target)}
        if tool_id in {"whois_lookup"}: return {"query":p.get("query",target)}
        if tool_id in {"asset_discovery","port_scanner","service_detector","vulnerability_scanner","nmap_adapter","http_security_tester","ssl_security_checker"}: return {"target":target,"authorized":bool(p.get("authorized",False))}
        if tool_id=="cve_lookup": return {"cve_id":p.get("cve_id","CVE-2024-0001")}
        if tool_id=="cvss_calculator": return {"vector":p.get("vector","CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N")}
        if tool_id=="ioc_analyzer": return {"iocs":p.get("iocs",[target])}
        if tool_id=="log_analyzer": return {"logs":p.get("logs","INFO ok\nERROR failed")}
        if tool_id=="yara_scanner": return {"content":p.get("content",target),"rules":p.get("rules","rule r { condition: false }")}
        if tool_id=="code_reader": return {"path":p.get("path","README.md")}
        if tool_id=="code_writer": return {"path":p.get("path","artifacts/axyron-out.txt"),"content":p.get("content",target)}
        if tool_id=="code_search": return {"pattern":p.get("pattern","TODO"),"root":p.get("root",".")}
        if tool_id=="code_analyzer": return {"code":p.get("code","print('ok')")}
        if tool_id in {"static_analyzer","dependency_analyzer"}: return {"path":p.get("path",".")}
        if tool_id=="test_runner": return {"command":p.get("command","python3 -m unittest discover -s tests -t . -p 'test_*.py'")}
        if tool_id=="test_generator": return {"target":p.get("target",target)}
        if tool_id=="debugger": return {"symptom":p.get("symptom",target)}
        if tool_id=="profiler": return {"target":p.get("target",target)}
        if tool_id == "evidence_store":
            # Caller may provide case/action/content, but never principal or task identity.
            return {key: p[key] for key in (
                "action", "case_id", "evidence_id", "content_base64",
                "kind", "classification", "media_type", "offset",
            ) if key in p}
        if tool_id == "memory_manager":
            # Principal and task identity are injected from ToolInvocation context.
            args={key: p[key] for key in ("action", "query", "case_id", "limit") if key in p}
            args.setdefault("action", "stats")
            return args
        if tool_id in {"package_manager","docker_manager","kubernetes_manager","deployment_manager","ci_cd_manager","model_registry","task_scheduler","permission_manager","approval_manager"}:
            return {"action":p.get("action","status")}
        if tool_id=="shell_executor": return {"command":p.get("command","echo ok")}
        if tool_id=="file_manager": return {"action":p.get("action","exists"),"path":p.get("path",".")}
        if tool_id=="git_manager":
            args={"action":p.get("action","status")}
            if "repo" in p: args["repo"]=p["repo"]
            return args
        if tool_id=="cloud_manager":
            target_project_id = target.removeprefix("railway:project:") if target.startswith("railway:project:") else None
            args = {
                "provider": p.get("provider", "railway"),
                "action": p.get("action", "status"),
                "project_id": p.get("project_id", target_project_id),
            }
            for key in ("environment_id", "service_id", "limit"):
                if key in p:
                    args[key] = p[key]
            return {key: value for key, value in args.items() if value is not None}
        if tool_id=="monitoring_client": return {"query":p.get("query","status")}
        if tool_id=="log_collector": return {"source":p.get("source","local")}
        if tool_id=="sql_executor":
            args={"query":p.get("query","SELECT 1")}
            if "db_path" in p: args["db_path"]=p["db_path"]
            return args
        if tool_id=="database_manager":
            args={"action":p.get("action","tables")}
            if "db_path" in p: args["db_path"]=p["db_path"]
            return args
        if tool_id=="vector_search": return {"query":p.get("query",target)}
        if tool_id=="embedding_generator": return {"text":p.get("text",target)}
        if tool_id=="data_transformer": return {"data":p.get("data",{"target":target}),"operation":p.get("operation","keys")}
        if tool_id=="data_validator": return {"schema":p.get("schema",{"type":"object","required":["target"]}),"data":p.get("data",{"target":target})}
        if tool_id=="llm_inference":
            return {
                "prompt": p.get("prompt", target),
                "max_output_tokens": p.get("max_output_tokens", 2048),
            }
        if tool_id=="model_evaluator":
            args={"model":p.get("model","local")}
            if "cases" in p: args["cases"]=p["cases"]
            return args
        if tool_id=="analytics_engine":
            args={"operation":p.get("operation","summary"),"values":p.get("values",[])}
            for key in ("x","horizon","threshold","scenarios"):
                if key in p: args[key]=p[key]
            return args
        if tool_id=="training_config_validator":
            return {"config":p.get("config",{})}
        if tool_id=="policy_engine":
            return {
                "action":p.get("action","preview"),
                "action_name":p.get("action_name",p.get("action","analyze")),
                "resource":p.get("resource",target),
                "principal_id":p.get("principal_id","catalog-preview"),
            }
        if tool_id=="knowledge_graph":
            args={"action":p.get("action","query")}
            for key in ("nodes","edges","node","goal"):
                if key in p: args[key]=p[key]
            return args
        if tool_id=="process_manager": return {"action":p.get("action","list")}
        if tool_id=="incident_manager":
            args={"action":p.get("action","list")}
            if "principal_id" in p: args["principal_id"]=p["principal_id"]
            return args
        if tool_id=="reasoning_engine": return {"problem":p.get("problem",target)}
        if tool_id=="planner_engine": return {"goal":p.get("goal",target)}
        if tool_id=="agent_orchestrator": return {"task":p.get("task",target)}
        if tool_id=="secret_vault": return {"action":"status"}
        if tool_id=="audit_logger": return {"event":p.get("event","skill.execute")}
        if tool_id=="sandbox_executor": return {"command":p.get("command","echo ok")}
        return None
