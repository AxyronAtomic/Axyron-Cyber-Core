"""Authenticated local security composition: durable identity -> kernel -> audit."""
from __future__ import annotations

from core.audit.trail import AuditEvent, AuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.identity.models import AuthContext
from core.identity.store import IdentityStore
from core.permissions.capability import CapabilitySet
from core.permissions.tool import ToolPermissionSet
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.decision import PolicyDecision
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.policy_engine.risk import RiskClassifier


class LocalSecurityRuntime:
    """Bind every local control decision to a currently valid bearer context.

    All dependencies are explicit. No identity, capability or audit defaults
    are generated here. Invalid identity attempts are themselves audited.
    """

    def __init__(
        self,
        *,
        identities: IdentityStore,
        capabilities: CapabilitySet,
        audit: AuditTrail,
        risk: RiskClassifier | None = None,
        approvals: ApprovalGate | None = None,
        tool_permissions: ToolPermissionSet | None = None,
    ) -> None:
        if identities is None or capabilities is None or audit is None:
            raise TypeError("identity store, capabilities and audit trail are required")
        self.identities = identities
        self.audit = audit
        self.authorizer = SecurityKernelAuthorizer(
            identities=identities,
            capabilities=capabilities,
            audit=audit,
            risk=risk,
            approvals=approvals,
            tool_permissions=tool_permissions,
        )

    def authenticate(self, bearer_token: str) -> AuthContext | None:
        """Authenticate an opaque bearer token; never log or return the token."""
        return self.identities.authenticate(bearer_token)

    def validate_context(self, context: AuthContext, principal_id: str) -> bool:
        return self.authorizer.validate_auth_context(context, principal_id)

    def allows_capability(self, principal_id: str, action: str, resource: str) -> bool:
        """Expose the Kernel capability check without exposing its mutable store."""
        return self.authorizer.capabilities_allows(principal_id, action, resource)

    def _deny_identity(self, task: TaskRequest, action: str, reason: str) -> PolicyDecision:
        self.audit.append(AuditEvent(
            "", "authorization.identity", task.requested_by, action,
            f"task:{task.task_type}:{task.target}", False, reason,
        ))
        return PolicyDecision(False, reason)

    async def authorize(
        self,
        task: TaskRequest,
        agent_id: str,
        *,
        auth_context: AuthContext | None,
        approval_id: str | None = None,
        agent_manifest: AgentManifest | None = None,
    ) -> PolicyDecision:
        if auth_context is None or not self.validate_context(auth_context, task.requested_by):
            return self._deny_identity(task, "task.execute", "live-principal-bound-context-required")
        return await self.authorizer.authorize(
            task, agent_id, auth_context=auth_context,
            approval_id=approval_id, agent_manifest=agent_manifest,
        )

    async def revalidate(
        self,
        task: TaskRequest,
        agent_id: str,
        *,
        auth_context: AuthContext | None,
        agent_manifest: AgentManifest | None = None,
    ) -> PolicyDecision:
        if auth_context is None or not self.validate_context(auth_context, task.requested_by):
            return self._deny_identity(task, "task.execute", "identity-revoked-or-mismatched-before-dispatch")
        return await self.authorizer.revalidate(
            task, agent_id, auth_context=auth_context,
            agent_manifest=agent_manifest,
        )
