"""Security Kernel authorization: identity -> capability -> risk -> approval -> audit."""
from __future__ import annotations

from datetime import datetime

from core.agent_runtime.trust import (
    AgentTrustRecord,
    AgentTrustRegistry,
    InMemoryAgentTrustRegistry,
    manifest_digest,
)
from core.audit.trail import AuditEvent, AuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.identity.models import AuthContext
from core.identity.store import IdentityStore
from core.permissions.capability import CapabilitySet
from core.permissions.tool import ToolPermissionSet
from .approval import ApprovalGate
from .decision import PolicyDecision
from .risk import RiskClassifier


class SecurityKernelAuthorizer:
    def __init__(
        self,
        *,
        identities: IdentityStore,
        capabilities: CapabilitySet,
        audit: AuditTrail,
        risk: RiskClassifier | None = None,
        approvals: ApprovalGate | None = None,
        agent_trust: AgentTrustRegistry | None = None,
        tool_permissions: ToolPermissionSet | None = None,
    ) -> None:
        self._identities = identities
        self._capabilities = capabilities
        self._audit = audit
        self._risk = risk or RiskClassifier()
        self._approvals = approvals
        self._agent_trust = agent_trust or InMemoryAgentTrustRegistry()
        self._tool_permissions = tool_permissions or ToolPermissionSet()

    def register_agent(
        self,
        manifest: AgentManifest,
        *,
        provenance: str = "runtime:registration",
    ) -> None:
        self._agent_trust.register(
            AgentTrustRecord(
                manifest.agent_id,
                manifest_digest(manifest),
                provenance,
            )
        )
        self._audit.append(
            AuditEvent(
                "",
                "agent.lifecycle",
                None,
                "agent.register",
                f"agent:{manifest.agent_id}",
                True,
                f"agent-registered:{provenance}",
            )
        )

    def revoke_agent(self, agent_id: str) -> None:
        self._agent_trust.revoke(agent_id)
        self._audit.append(
            AuditEvent(
                "",
                "agent.lifecycle",
                None,
                "agent.revoke",
                f"agent:{agent_id}",
                True,
                "agent-revoked",
            )
        )

    def authorize_tool(
        self,
        *,
        agent_id: str,
        agent_manifest: AgentManifest,
        tool_id: str,
        action: str,
        resource: str = "*",
        tool_version: str | None = None,
        tool_digest: str | None = None,
        principal_id: str | None = None,
        auth_context: AuthContext | None = None,
        task_id: str | None = None,
        approval_id: str | None = None,
        approval_required: bool = False,
    ) -> PolicyDecision:
        """Authorize one tool call, including an exact single-use human approval when required."""
        if not isinstance(task_id, str) or not task_id.strip():
            task_id = f"tool:{agent_id}:{tool_id}:{resource}"
        task = TaskRequest(
            task_type="tool.invoke",
            target=resource,
            requested_by=principal_id or agent_id,
            task_id=task_id,
        )
        tool_resource = f"tool:{tool_id}:{resource}"
        # Tool execution always requires a live credential-bound identity.
        # Omitting both fields must never create an anonymous authorization path.
        if (
            not isinstance(principal_id, str)
            or not principal_id.strip()
            or auth_context is None
            or not self.validate_auth_context(auth_context, principal_id)
        ):
            return self._deny(
                task, "tool.invoke", tool_resource, "tool-auth-context-invalid"
            )
        if not self._trusted_agent(agent_id):
            return self._deny(
                task, "tool.invoke", tool_resource, "unknown-or-revoked-agent"
            )
        if not self._agent_manifest_trusted(agent_id, agent_manifest):
            return self._deny(
                task, "tool.invoke", tool_resource, "agent-manifest-integrity-failed"
            )
        allows = getattr(self._tool_permissions, "allows")
        try:
            ok = allows(
                agent_id,
                tool_id,
                action,
                resource,
                tool_version,
                tool_digest,
                now=datetime.now().astimezone(),
            )
        except TypeError:
            ok = allows(
                agent_id, tool_id, action, resource, tool_version, tool_digest
            )
        if not ok:
            return self._deny(
                task, "tool.invoke", tool_resource, "tool-permission-denied"
            )

        if approval_required:
            if self._approvals is None:
                return self._deny(
                    task, "tool.execute", tool_resource, "human-approval-required"
                )
            if principal_id is None or not principal_id.strip():
                return self._deny(
                    task, "tool.execute", tool_resource, "approval-principal-required"
                )

            approval_action = "tool.execute"
            if approval_id is None:
                pending = self._approvals.find_pending(
                    task_id=task.task_id,
                    principal_id=principal_id,
                    action=approval_action,
                    resource=tool_resource,
                )
                if pending is None:
                    pending = self._approvals.request(
                        task.task_id,
                        principal_id,
                        approval_action,
                        tool_resource,
                        "platform-capability",
                    )
                    self._record(
                        task,
                        "tool.execute",
                        tool_resource,
                        False,
                        f"human-approval-requested:{pending.approval_id}",
                    )
                    return PolicyDecision(
                        False,
                        f"Human approval required: {pending.approval_id}",
                    )
                return self._deny(
                    task,
                    "tool.execute",
                    tool_resource,
                    f"human-approval-pending:{pending.approval_id}",
                )

            decision = self._approvals.decision(approval_id)
            if decision is None:
                return self._deny(
                    task,
                    "tool.execute",
                    tool_resource,
                    "approval-decision-missing",
                )

            approver_id = decision.decided_by
            approver = self._identities.get(approver_id) if isinstance(approver_id, str) else None
            if approver is None or not approver.enabled:
                return self._deny(
                    task,
                    "tool.execute",
                    tool_resource,
                    "approval-approver-unknown-or-disabled",
                )
            if approver_id == principal_id:
                return self._deny(
                    task,
                    "tool.execute",
                    tool_resource,
                    "approver-must-differ-from-requester",
                )
            if not self._capabilities.allows(
                approver_id,
                "task.approve",
                f"approval:{approval_id}",
            ) and not self._capabilities.allows(
                approver_id,
                "task.approve",
                tool_resource,
            ):
                return self._deny(
                    task,
                    "tool.execute",
                    tool_resource,
                    "approver-lacks-approval-capability",
                )
            if decision.expires_at <= datetime.now(decision.expires_at.tzinfo):
                return self._deny(
                    task,
                    "tool.execute",
                    tool_resource,
                    "approval-expired",
                )
            if (
                decision.action != approval_action
                or decision.resource != tool_resource
                or decision.task_id != task.task_id
                or decision.principal_id != principal_id
            ):
                return self._deny(
                    task,
                    "tool.execute",
                    tool_resource,
                    "approval-scope-mismatch",
                )
            if not decision.approved:
                return self._deny(
                    task,
                    "tool.execute",
                    tool_resource,
                    "approval-not-approved",
                )
            try:
                self._approvals.consume(
                    approval_id,
                    task_id=task.task_id,
                    principal_id=principal_id,
                    action=approval_action,
                    resource=tool_resource,
                    approver_id=approver_id,
                )
            except ValueError as exc:
                return self._deny(task, "tool.execute", tool_resource, str(exc))
            return self._record(
                task,
                "tool.execute",
                tool_resource,
                True,
                "authorized-after-human-approval",
            )

        return self._record(task, "tool.invoke", tool_resource, True, "tool-authorized")

    def validate_auth_context(self, context: AuthContext, principal_id: str) -> bool:
        """Validate an authenticated context and bind it to the requested principal."""
        if not isinstance(context, AuthContext) or not isinstance(principal_id, str):
            return False
        if context.principal.principal_id != principal_id or not context.principal.enabled:
            return False
        return self._identities.validate_context(context)

    def capabilities_allows(self, principal_id: str, action: str, resource: str) -> bool:
        """Check one exact capability scope through the Security Kernel boundary."""
        return self._capabilities.allows(principal_id, action, resource)

    def _trusted_agent(self, agent_id: str) -> bool:
        record = self._agent_trust.get(agent_id)
        return bool(record and record.enabled)

    def _agent_manifest_trusted(
        self,
        agent_id: str,
        manifest: AgentManifest,
    ) -> bool:
        if manifest.agent_id != agent_id:
            return False
        return self._agent_trust.verify(
            agent_id,
            manifest_digest(manifest),
        )

    async def authorize(
        self,
        task: TaskRequest,
        agent_id: str,
        *,
        auth_context: AuthContext | None = None,
        approval_id: str | None = None,
        agent_manifest: AgentManifest | None = None,
    ) -> PolicyDecision:
        action = "task.execute"
        resource = f"task:{task.task_type}:{task.target}"

        principal = self._identities.get(task.requested_by)
        if principal is None:
            return self._deny(
                task, action, resource, "unknown-or-disabled-principal"
            )

        if auth_context is None or not self.validate_auth_context(auth_context, task.requested_by):
            return self._deny(task, action, resource, "live-authenticated-context-required")

        if not isinstance(agent_id, str) or not agent_id.strip():
            return self._deny(
                task, action, resource, "missing-agent-identity"
            )

        if not self._trusted_agent(agent_id):
            return self._deny(
                task, action, resource, "unknown-or-revoked-agent"
            )

        if (
            agent_manifest is not None
            and not self._agent_manifest_trusted(agent_id, agent_manifest)
        ):
            return self._deny(
                task, action, resource, "agent-manifest-integrity-failed"
            )

        if not self._capabilities.allows(
            principal.principal_id,
            action,
            resource,
            agent_id=agent_id,
        ):
            return self._deny(
                task, action, resource, "missing-or-invalid-capability"
            )

        risk = self._risk.classify(action, resource)
        if not risk.approval_required:
            return self._record(task, action, resource, True, "authorized")

        if self._approvals is None:
            return self._deny(
                task, action, resource, "human-approval-required"
            )

        if approval_id is None:
            req = self._approvals.find_pending(
                task_id=task.task_id,
                principal_id=principal.principal_id,
                action=action,
                resource=resource,
            )
            if req is None:
                req = self._approvals.request(
                    task.task_id,
                    principal.principal_id,
                    action,
                    resource,
                    risk.level.value,
                )
                self._record(
                    task,
                    action,
                    resource,
                    False,
                    f"human-approval-requested:{req.approval_id}",
                )
                return PolicyDecision(
                    False,
                    f"Human approval required: {req.approval_id}",
                )
            return self._deny(
                task,
                action,
                resource,
                f"human-approval-pending:{req.approval_id}",
            )

        decision = self._approvals.decision(approval_id)
        if decision is None:
            return self._deny(
                task,
                action,
                resource,
                "approval-decision-missing",
            )

        approver_id = decision.decided_by
        if not isinstance(approver_id, str) or not approver_id.strip():
            return self._deny(task, action, resource, "approval-approver-missing")
        if approver_id == principal.principal_id:
            return self._deny(task, action, resource, "approver-must-differ-from-requester")

        approver = self._identities.get(approver_id)
        if approver is None or not approver.enabled:
            return self._deny(
                task, action, resource, "approval-approver-unknown-or-disabled"
            )

        approval_resource = f"approval:{approval_id}"
        if not self._capabilities.allows(
            approver_id,
            "task.approve",
            approval_resource,
        ):
            if not self._capabilities.allows(
                approver_id,
                "task.approve",
                resource,
            ):
                return self._deny(
                    task,
                    action,
                    resource,
                    "approver-lacks-approval-capability",
                )

        if decision.expires_at <= datetime.now(decision.expires_at.tzinfo):
            return self._deny(
                task,
                action,
                resource,
                "approval-expired",
            )

        if (
            decision.action != action
            or decision.resource != resource
            or decision.task_id != task.task_id
        ):
            return self._deny(
                task,
                action,
                resource,
                "approval-scope-mismatch",
            )

        if decision.principal_id != principal.principal_id:
            return self._deny(
                task,
                action,
                resource,
                "approval-principal-mismatch",
            )

        if not decision.approved:
            return self._deny(
                task,
                action,
                resource,
                "approval-not-approved",
            )

        try:
            self._approvals.consume(
                approval_id,
                task_id=task.task_id,
                principal_id=principal.principal_id,
                action=action,
                resource=resource,
                approver_id=approver_id,
            )
        except ValueError as exc:
            return self._deny(task, action, resource, str(exc))

        return self._record(
            task,
            action,
            resource,
            True,
            "authorized-after-human-approval",
        )

    async def revalidate(
        self,
        task: TaskRequest,
        agent_id: str,
        *,
        agent_manifest: AgentManifest | None = None,
        auth_context: AuthContext | None = None,
    ) -> PolicyDecision:
        """Re-check identity, trust and execution capability immediately before dispatch."""
        action = "task.execute"
        resource = f"task:{task.task_type}:{task.target}"

        principal = self._identities.get(task.requested_by)
        if principal is None:
            return self._deny(
                task, action, resource, "unknown-or-disabled-principal"
            )

        if auth_context is None or not self.validate_auth_context(auth_context, task.requested_by):
            return self._deny(task, action, resource, "authenticated-context-revoked-before-dispatch")

        if not isinstance(agent_id, str) or not agent_id.strip():
            return self._deny(
                task, action, resource, "missing-agent-identity"
            )

        if not self._trusted_agent(agent_id):
            return self._deny(
                task,
                action,
                resource,
                "agent-revoked-or-untrusted-before-dispatch",
            )

        if (
            agent_manifest is not None
            and not self._agent_manifest_trusted(agent_id, agent_manifest)
        ):
            return self._deny(
                task,
                action,
                resource,
                "agent-manifest-integrity-failed-before-dispatch",
            )

        if not self._capabilities.allows(
            principal.principal_id,
            action,
            resource,
            agent_id=agent_id,
        ):
            return self._deny(
                task,
                action,
                resource,
                "capability-revoked-or-expired-before-dispatch",
            )

        return self._record(
            task,
            action,
            resource,
            True,
            "dispatch-revalidated",
        )

    def _deny(
        self,
        task: TaskRequest,
        action: str,
        resource: str,
        reason: str,
    ) -> PolicyDecision:
        return self._record(task, action, resource, False, reason)

    def _record(
        self,
        task: TaskRequest,
        action: str,
        resource: str,
        allowed: bool,
        reason: str,
    ) -> PolicyDecision:
        self._audit.append(
            AuditEvent(
                "",
                "authorization.decision",
                task.requested_by,
                action,
                resource,
                allowed,
                reason,
            )
        )
        return PolicyDecision(allowed, reason)
