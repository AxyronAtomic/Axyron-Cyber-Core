""""Runtime adapter: expose catalog agents through the core Agent protocol."""
from __future__ import annotations
import re
from typing import Any
from core.contracts import AgentManifest, TaskRequest
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from core.permissions.tool_schema import ToolSchemaError, validate_schema
from core.catalog.model import AgentSpec, SkillSpec
from core.platform.capabilities import PlatformCapabilitySet
from core.catalog.registries import AgentRegistry, ToolCatalogRegistry

class CatalogTaskAgent:
    """Execute a catalog skill only through the kernel-authorized tool boundary.

    Skill handlers are metadata/legacy helpers, not an execution authority. A
    skill may never execute its Python handler directly because that would
    bypass the Policy Engine, tool permissions, audit receipts and revocation.
    """

    def __init__(self, spec: AgentSpec, *, agents: AgentRegistry, tools: ToolCatalogRegistry, executor: AuthorizedToolExecutor, platform_capabilities: PlatformCapabilitySet | None = None):
        if not isinstance(spec, AgentSpec):
            raise TypeError("spec must be AgentSpec")
        self._spec = spec
        self._agents = agents
        self._tools = tools
        self._executor = executor
        self._platform_capabilities = platform_capabilities
        self._manifest = AgentManifest(
            agent_id=spec.agent_id,
            name=spec.name,
            supported_task_types=frozenset(spec.supported_tasks),
        )

    @property
    def manifest(self) -> AgentManifest:
        return self._manifest

    async def execute(self, task: TaskRequest) -> dict[str, Any]:
        return await self._execute_with_auth(task, auth_context=None)

    async def execute_with_context(self, task: TaskRequest, context) -> dict[str, Any]:
        auth_context = getattr(context, "auth_context", None)
        return await self._execute_with_auth(task, auth_context=auth_context)

    async def _execute_with_auth(self, task: TaskRequest, *, auth_context=None) -> dict[str, Any]:
        if task.task_type not in self._manifest.supported_task_types:
            raise ValueError("unsupported task type for agent")

        skill_id = task.parameters.get("skill_id")
        if not isinstance(skill_id, str) or not skill_id.strip():
            # Never silently select a skill: that would turn the agent into a
            # capability chooser with an implicit default privilege.
            raise PermissionError("explicit authorized skill_id is required")

        skill = self._agents.get_skill(skill_id)
        if skill is None or skill.agent_id != self._spec.agent_id:
            raise PermissionError("unknown or unauthorized skill for agent")

        # Plan entitlement is checked before schema handling or any skill/tool
        # execution. Per-tool Platform grants remain an additional mandatory gate.
        if self._platform_capabilities is not None:
            self._platform_capabilities.require_subject(
                subject_type="agent", subject_id=self._spec.agent_id,
                principal_id=task.requested_by,
            )
            self._platform_capabilities.require_subject(
                subject_type="skill", subject_id=skill.skill_id,
                principal_id=task.requested_by,
            )

        payload = task.parameters.get(
            "input",
            {"target": task.target, "parameters": dict(task.parameters)},
        )
        if not isinstance(payload, dict):
            raise TypeError("skill input must be object")
        try:
            validate_schema(payload, skill.input_schema)
        except ToolSchemaError as exc:
            raise ValueError(f"skill input invalid: {exc}") from exc

        usage_reservation_id = None
        if self._platform_capabilities is not None:
            usage_reservation_id = await self._platform_capabilities.reserve_execution(
                agent_id=self._spec.agent_id,
                skill_id=skill.skill_id,
                principal_id=task.requested_by,
            )
        try:
            result = self._execute_skill(task, skill, payload, auth_context=auth_context)
        except BaseException:
            if usage_reservation_id is not None and self._platform_capabilities is not None:
                await self._platform_capabilities.settle_execution(
                    reservation_id=usage_reservation_id, outcome="failed",
                    principal_id=task.requested_by,
                )
            raise
        else:
            if usage_reservation_id is not None and self._platform_capabilities is not None:
                await self._platform_capabilities.settle_execution(
                    reservation_id=usage_reservation_id, outcome="completed",
                    principal_id=task.requested_by,
                )
        result_status = result.get("status") if isinstance(result, dict) else None
        # Preserve the actual tool outcome. In particular, never turn an
        # unavailable/partial tool response into an outer "ok" agent result.
        valid_statuses = {"ok", "partial", "unavailable", "planned", "blocked", "error"}
        outer_status = result_status if result_status in valid_statuses else "error"
        out = {
            "status": outer_status,
            "agent_id": self._spec.agent_id,
            "skill_id": skill.skill_id,
            "result": result,
        }
        validate_schema(out, skill.output_schema)
        return out

    def _execute_skill(
        self,
        task: TaskRequest,
        skill: SkillSpec,
        payload: dict[str, Any],
        *,
        auth_context=None,
    ) -> dict[str, Any]:
        supplied_target = payload.get("target", task.target)
        if not isinstance(supplied_target, str) or supplied_target != task.target:
            # Reject without executing any tool, but keep the denial structured
            # and auditable instead of raising past the orchestrator.
            return {
                "summary": f"{skill.name} rejected: skill target must exactly match the authorized task target",
                "target": task.target,
                "errors": [{
                    "tool": None,
                    "error": "target-mismatch",
                    "reason": "skill target must exactly match the authorized task target",
                }],
                "status": "blocked",
            }
        target = task.target
        params = payload.get("parameters", {}) if isinstance(payload.get("parameters"), dict) else {}
        if not skill.allowed_tools:
            return {
                "status": "unavailable",
                "summary": f"{skill.name} has no approved executable tool mapping",
                "target": target,
                "reason": "skill-tool-mapping-requires-capability-review",
            }

        # No direct skill-handler execution is permitted here. Every effective
        # capability must cross AuthorizedToolExecutor -> Policy Engine.
        errors = []
        agent_tool_allowlist = frozenset(self._spec.allowed_tools)
        for tool_id in skill.allowed_tools:
            if tool_id not in agent_tool_allowlist:
                errors.append({
                    "tool": tool_id,
                    "error": "tool_not_allowed_by_agent_manifest",
                })
                continue
            spec = self._tools.get(tool_id)
            if spec is None:
                errors.append({"tool": tool_id, "error": "tool_not_registered"})
                continue
            if spec.handler is None:
                errors.append({"tool": tool_id, "error": "tool_handler_unavailable"})
                continue

            args = self._map_args(tool_id, target, params, payload)
            if args is None:
                # Generic catalog tools may define their own object schema; the executor
                # remains the mandatory authorization and schema-validation boundary.
                args = {"target": target, **params}

            try:
                tool_resource = target
                capability_resource = target
                from core.catalog.tool_policy import tool_risk
                risk = tool_risk(tool_id)
                if risk in {"mutating", "active_external"}:
                    # Local tool permissions are provisioned under the approved:
                    # namespace; the exact target remains part of the resource
                    # and is separately bound by task scope and human approval.
                    tool_resource = f"approved:{target}"
                if tool_id == "evidence_store":
                    case_id = args.get("case_id")
                    if not isinstance(case_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", case_id):
                        raise PermissionError("evidence-case-scope-required")
                    tool_resource = f"approved:case:{case_id}"
                    capability_resource = f"case:{case_id}"
                if self._platform_capabilities is not None and tool_id == "llm_inference":
                    provider = getattr(self._executor, "_inference_provider", None)
                    model_id = getattr(provider, "model_id", None)
                    if not isinstance(model_id, str) or not model_id.strip():
                        raise PermissionError("platform-capability-denied:model-id-required")
                    capability_resource = f"model:nanogpt:{model_id}"
                # AuthorizedToolExecutor is the sole capability-enforcement point.
                # Do not call require() here: it consumes max_calls before the
                # kernel decision and would double-count a single invocation.
                invocation = ToolInvocation(
                    agent_id=self._spec.agent_id,
                    agent_manifest=self._manifest,
                    tool_id=tool_id,
                    action="execute",
                    resource=tool_resource,
                    platform_resource=capability_resource,
                    task_id=task.task_id,
                    principal_id=task.requested_by,
                    skill_id=skill.skill_id,
                    approval_id=task.parameters.get("approval_id") if isinstance(task.parameters.get("approval_id"), str) else None,
                    auth_context=auth_context,
                    arguments=args,
                )
                result = self._executor.execute(invocation)
                tool_status = result.get("status") if isinstance(result, dict) else None
                valid_tool_statuses = {"ok", "partial", "unavailable", "planned", "blocked", "error"}
                if tool_status not in valid_tool_statuses:
                    tool_status = "error"
                return {
                    "status": tool_status,
                    "tool": tool_id,
                    "tool_result": result,
                    "summary": (
                        f"{skill.name} completed via {tool_id}"
                        if tool_status == "ok"
                        else f"{skill.name} returned {tool_status} via {tool_id}"
                    ),
                }
            except PermissionError as exc:
                errors.append({
                    "tool": tool_id,
                    "error": "permission_denied",
                    "reason": str(exc),
                })
            except Exception as exc:
                errors.append({
                    "tool": tool_id,
                    "error": type(exc).__name__,
                })

        return {
            "summary": f"{skill.name} could not execute through an authorized tool",
            "target": target,
            "errors": errors[:5],
            "status": "blocked" if errors else "planned",
        }

    @staticmethod
    def _map_args(
        tool_id: str, target: str, params: dict[str, Any], payload: dict[str, Any]
    ) -> dict[str, Any] | None:
        from core.catalog.runtime import CatalogRuntime
        return CatalogRuntime._map_args(tool_id, target, params)


def build_catalog_runtime_agents(
    *, agents: AgentRegistry, tools: ToolCatalogRegistry, executor: AuthorizedToolExecutor,
    platform_capabilities: PlatformCapabilitySet | None = None,
) -> list[CatalogTaskAgent]:
    return [
        CatalogTaskAgent(spec, agents=agents, tools=tools, executor=executor, platform_capabilities=platform_capabilities)
        for spec in agents.list_agents()
    ]
