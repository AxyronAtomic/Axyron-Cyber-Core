"""Central registries for agents, skills, tools."""
from __future__ import annotations
from dataclasses import dataclass, replace
from typing import Any
from core.catalog.model import AgentSpec, SkillSpec, ToolSpec
from core.catalog.catalog_data import AGENT_CATALOG
from core.catalog.tools import build_tool_specs
from core.permissions.tool_registry import ToolManifest, ToolRegistry, handler_digest
from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED, SKILL_REQUIRED_TOOLS, validate_skill_tool_declarations

DOMAIN_TOOLS = {
    "cybersecurity": ("asset_discovery","port_scanner","vulnerability_scanner","cve_lookup","log_analyzer","policy_engine","audit_logger","evidence_store"),
    "software_engineering": ("code_reader","code_writer","code_search","code_analyzer","static_analyzer","test_runner","git_manager","shell_executor"),
    "web": ("web_search","http_client","web_scraper","html_parser","url_analyzer","log_analyzer","audit_logger","file_manager"),
    "infrastructure": ("shell_executor","file_manager","process_manager","docker_manager","kubernetes_manager","monitoring_client","log_collector","deployment_manager"),
    "ai_agents": ("llm_inference","model_registry","model_evaluator","reasoning_engine","planner_engine","memory_manager","agent_orchestrator","task_scheduler"),
    "reasoning": ("reasoning_engine","planner_engine","memory_manager","knowledge_graph","data_validator","audit_logger","evidence_store","agent_orchestrator"),
    "data_automation": ("sql_executor","database_manager","data_transformer","data_validator","embedding_generator","vector_search","knowledge_graph","task_scheduler"),
}

DOMAIN_PERMS = {
    "cybersecurity": ("security.read","security.assess","control.audit"),
    "software_engineering": ("code.read","code.write","code.test"),
    "web": ("web.read","web.analyze"),
    "infrastructure": ("infra.read","infra.operate","control.audit"),
    "ai_agents": ("ai.infer","ai.plan","ai.memory"),
    "reasoning": ("ai.reason","ai.plan","ai.memory"),
    "data_automation": ("data.read","data.transform","data.validate"),
}

INPUT_SCHEMA={"type":"object","required":["target"],"properties":{"target":{"type":"string"},"parameters":{"type":"object"}},"additionalProperties":True}
OUTPUT_SCHEMA={"type":"object","required":["status","agent_id","skill_id","result"],"properties":{"status":{"type":"string"},"agent_id":{"type":"string"},"skill_id":{"type":"string"},"result":{"type":"object"}},"additionalProperties":True}


def build_skill_specs() -> list[SkillSpec]:
    specs=[]
    skill_ids=set()
    for agent in AGENT_CATALOG:
        perms=DOMAIN_PERMS[agent["domain"]]
        for skill in agent["skills"]:
            skill_ids.add(skill["id"])
            required_tools=SKILL_REQUIRED_TOOLS.get(skill["id"])
            if required_tools is None and skill["id"] not in FALLBACK_REVIEW_REQUIRED:
                raise RuntimeError(f"skill has no explicit tool declaration or reviewed fallback state: {skill['id']}")
            if required_tools is None:
                required_tools=[]
            specs.append(SkillSpec(
                skill_id=skill["id"], name=skill["name"], description=f"{skill['name']} for {agent['name']}",
                agent_id=agent["id"], input_schema=INPUT_SCHEMA, output_schema=OUTPUT_SCHEMA,
                required_permissions=tuple(perms), allowed_tools=tuple(required_tools),
            ))
    validate_skill_tool_declarations(skill_ids)
    if len(specs)!=400: raise RuntimeError(f"expected 400 skills got {len(specs)}")
    return specs


def build_agent_specs() -> list[AgentSpec]:
    specs=[]
    for agent in AGENT_CATALOG:
        skills=tuple(s["id"] for s in agent["skills"])
        # The agent allowlist must cover every tool its skills are allowed to
        # invoke; otherwise a declared skill/tool mapping is dead and the
        # runtime correctly rejects it as tool_not_allowed_by_agent_manifest.
        skill_tools=set()
        for skill in agent["skills"]:
            skill_tools.update(SKILL_REQUIRED_TOOLS.get(skill["id"], ()))
        tools=tuple(sorted(set(DOMAIN_TOOLS[agent["domain"]]) | skill_tools))
        perms=tuple(DOMAIN_PERMS[agent["domain"]])
        specs.append(AgentSpec(
            agent_id=agent["id"], name=agent["name"], domain=agent["domain"],
            description=f"Specialized {agent['domain']} agent: {agent['name']}",
            skills=skills, supported_tasks=(f"agent.execute.{agent['id']}",),
            allowed_tools=tools, permissions=perms,
            input_schema={"type":"object","required":["skill_id","input"],"properties":{"skill_id":{"type":"string"},"input":{"type":"object"}},"additionalProperties":False},
            output_schema=OUTPUT_SCHEMA,
        ))
    if len(specs)!=80: raise RuntimeError(f"expected 80 agents got {len(specs)}")
    return specs


class AgentRegistry:
    def __init__(self):
        self._agents={s.agent_id:s for s in build_agent_specs()}
        self._skills={s.skill_id:s for s in build_skill_specs()}
        by_agent:dict[str,list[str]]={}
        for sk in self._skills.values(): by_agent.setdefault(sk.agent_id,[]).append(sk.skill_id)
        for aid,skills in by_agent.items():
            a=self._agents[aid]
            self._agents[aid]=replace(a, skills=tuple(sorted(skills)))

    def list_agents(self)->list[AgentSpec]: return [self._agents[k] for k in sorted(self._agents)]
    def get_agent(self, agent_id:str)->AgentSpec|None: return self._agents.get(agent_id)
    def list_skills(self, agent_id:str|None=None)->list[SkillSpec]:
        skills=self._skills.values()
        if agent_id is not None: skills=[s for s in skills if s.agent_id==agent_id]
        return sorted(skills,key=lambda s:s.skill_id)
    def get_skill(self, skill_id:str)->SkillSpec|None: return self._skills.get(skill_id)
    def find_agent_for_task(self, task_type:str)->AgentSpec|None:
        for a in self.list_agents():
            if task_type in a.supported_tasks: return a
        return None


class ToolCatalogRegistry:
    def __init__(self, *, evidence_handler=None, memory_handler=None):
        self._tools={
            spec.tool_id: spec
            for spec in build_tool_specs(
                evidence_handler=evidence_handler,
                memory_handler=memory_handler,
            )
        }

    def list_tools(self)->list[ToolSpec]: return [self._tools[k] for k in sorted(self._tools)]
    def get(self, tool_id:str)->ToolSpec|None: return self._tools.get(tool_id)

    def register_into(self, registry:ToolRegistry)->None:
        for spec in self.list_tools():
            if spec.handler is None: continue
            manifest=ToolManifest(tool_id=spec.tool_id,name=spec.name,version="1.0.0",provenance="core.catalog.tools",handler_digest=handler_digest(spec.handler),input_schema=spec.args_schema,output_schema=spec.output_schema)
            existing=registry.get(spec.tool_id)
            if existing is None:
                registry.register(manifest,spec.handler)
