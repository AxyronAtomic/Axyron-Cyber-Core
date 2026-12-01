"""Tool execution boundary: registry + Security Kernel authorization are mandatory."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from core.contracts import AgentManifest
from core.identity.models import AuthContext
from core.policy_engine.decision import PolicyDecision
from core.permissions.tool_registry import ToolRegistry
from core.permissions.tool_schema import ToolSchemaError, sanitize_output, validate_schema
from core.evidence.execution import ExecutionReceiptStore, build_execution_receipt
from core.platform.capabilities import PlatformCapabilitySet

@dataclass(frozen=True, slots=True)
class ToolInvocation:
    agent_id: str
    agent_manifest: AgentManifest
    tool_id: str
    action: str
    resource: str = "*"
    platform_resource: str | None = None
    task_id: str | None = None
    principal_id: str | None = None
    skill_id: str | None = None
    approval_id: str | None = None
    auth_context: AuthContext | None = None
    arguments: dict[str, Any] | None = None

class AuthorizedToolExecutor:
    def __init__(self, *, authorizer: Any, registry: ToolRegistry | None = None,
                 receipt_store: ExecutionReceiptStore | None = None,
                 platform_capabilities: PlatformCapabilitySet | None = None,
                 inference_provider: Any | None = None) -> None:
        self._authorizer = authorizer
        self._registry = registry or ToolRegistry()
        self._receipt_store = receipt_store
        self._platform_capabilities = platform_capabilities
        self._inference_provider = inference_provider

    def register(self, manifest: Any, handler: Any) -> None:
        self._registry.register(manifest, handler)

    def _risk(self, tool_id:str)->str:
        try:
            from core.catalog.tool_policy import tool_risk
            return tool_risk(tool_id)
        except Exception:
            return 'unknown'

    def _authorize(
        self,
        invocation: ToolInvocation,
        registered,
        *,
        approval_required: bool = False,
    ) -> PolicyDecision:
        risk = self._risk(invocation.tool_id)
        resource = invocation.resource
        if risk == "unknown":
            return PolicyDecision(False, "tool-risk-unclassified")
        if risk in {"mutating", "active_external"}:
            if not isinstance(resource, str) or not resource.strip() or resource == "*" or resource.endswith(":*"):
                return PolicyDecision(False, "tool-resource-scope-required")
        return self._authorizer.authorize_tool(
            agent_id=invocation.agent_id, agent_manifest=invocation.agent_manifest,
            tool_id=invocation.tool_id, action=invocation.action,
            resource=resource, tool_version=registered.manifest.version,
            tool_digest=registered.manifest.handler_digest,
            principal_id=invocation.principal_id,
            task_id=invocation.task_id,
            approval_id=invocation.approval_id,
            auth_context=invocation.auth_context,
            approval_required=approval_required,
        )

    def _platform_grant_for(self, invocation: ToolInvocation):
        if self._platform_capabilities is None:
            return None, False
        if not isinstance(invocation.skill_id, str) or not invocation.skill_id.strip():
            raise PermissionError("platform-capability-denied:skill-id-required")
        risk = self._risk(invocation.tool_id)
        if risk == "unknown":
            raise PermissionError("platform-capability-denied:unclassified-tool-risk")
        grant = self._platform_capabilities.matching_grant(
            agent_id=invocation.agent_id,
            skill_id=invocation.skill_id,
            tool_id=invocation.tool_id,
            action="tool.execute",
            resource=invocation.platform_resource or invocation.resource,
            principal_id=invocation.principal_id,
        )
        if grant is None:
            raise PermissionError("platform-capability-denied")
        if grant.risk_level in {"read_only", "proposal"} and risk != "read_only":
            raise PermissionError("platform-capability-risk-mismatch")
        if grant.risk_level == "controlled_write" and risk not in {"mutating", "active_external"}:
            raise PermissionError("platform-capability-risk-mismatch")
        approval_required = bool(grant.approval_required) or risk in {"mutating", "active_external"}
        return grant, approval_required

    def authorize(self, invocation: ToolInvocation) -> PolicyDecision:
        registered = self._registry.get(invocation.tool_id)
        if registered is None or not self._registry.verify(invocation.tool_id):
            return PolicyDecision(False, "tool-missing-revoked-or-integrity-failed")
        try:
            _, approval_required = self._platform_grant_for(invocation)
        except PermissionError as exc:
            return PolicyDecision(False, str(exc))
        return self._authorize(
            invocation, registered, approval_required=approval_required
        )

    def execute(self, invocation: ToolInvocation, *args: Any, **kwargs: Any) -> Any:
        if invocation.arguments is not None and not isinstance(invocation.arguments, dict):
            raise TypeError("invocation.arguments must be a dict when provided")
        if invocation.arguments is not None and (args or kwargs):
            raise ValueError("provide either invocation.arguments or positional/keyword args, not both")

        def authorize_and_dispatch(registered) -> Any:
            # Validate shape before consuming any Platform call quota. Invalid
            # payloads must not be able to exhaust a user's authorized budget.
            call_args = args
            call_kwargs = kwargs
            if registered.manifest.input_schema is not None:
                payload = invocation.arguments if invocation.arguments is not None else kwargs
                if args:
                    raise ToolSchemaError("positional args are not allowed for schema-validated tools")
                try:
                    validate_schema(payload, registered.manifest.input_schema)
                except ToolSchemaError as exc:
                    raise ValueError(f"tool input schema validation failed: {exc}") from exc
                call_args = ()
                call_kwargs = payload

            if self._platform_capabilities is not None:
                _, approval_required = self._platform_grant_for(invocation)
                # Consume once after schema validation but before Security Kernel
                # approval, so an exhausted Platform grant cannot consume a
                # single-use human approval.
                self._platform_capabilities.require(
                    agent_id=invocation.agent_id,
                    skill_id=invocation.skill_id,
                    tool_id=invocation.tool_id,
                    action="tool.execute",
                    resource=invocation.platform_resource or invocation.resource,
                    principal_id=invocation.principal_id,
                )
            else:
                approval_required = self._risk(invocation.tool_id) in {"mutating", "active_external"}
            decision = self._authorize(
                invocation,
                registered,
                approval_required=approval_required,
            )
            if not decision.allowed:
                raise PermissionError(f"Tool invocation denied: {decision.reason}")
            started_at = datetime.now(timezone.utc)
            if callable(getattr(registered.handler, "execute_authorized", None)):
                if call_args:
                    raise ToolSchemaError("context-aware tools do not accept positional args")
                result = registered.handler.execute_authorized(invocation, call_kwargs)
            else:
                result = registered.handler(*call_args, **call_kwargs)
            if registered.manifest.output_schema is not None:
                try:
                    validate_schema(result, registered.manifest.output_schema)
                except ToolSchemaError as exc:
                    raise ValueError(f"tool output schema validation failed: {exc}") from exc
                result = sanitize_output(result)
            if self._receipt_store is not None:
                receipt = build_execution_receipt(
                    invocation=invocation, registered_tool=registered, result=result,
                    started_at=started_at, completed_at=datetime.now(timezone.utc),
                )
                self._receipt_store.append(receipt)
            return result
        return self._registry.execute_guarded(invocation.tool_id, authorize_and_dispatch)

    def revoke(self, tool_id: str) -> None:
        self._registry.revoke(tool_id)
