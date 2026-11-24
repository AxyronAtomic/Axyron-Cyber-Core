"""Security Kernel authorization pipeline: identity -> capability -> policy -> audit."""
from __future__ import annotations
from core.audit.trail import AuditEvent, AuditTrail
from core.contracts import TaskRequest
from core.identity.store import IdentityStore
from core.permissions.capability import CapabilitySet
from .decision import PolicyDecision

class SecurityKernelAuthorizer:
    def __init__(self, *, identities: IdentityStore, capabilities: CapabilitySet, audit: AuditTrail) -> None:
        self._identities, self._capabilities, self._audit = identities, capabilities, audit

    async def authorize(self, task: TaskRequest, agent_id: str) -> PolicyDecision:
        action = "task.execute"
        resource = f"task:{task.task_type}:{task.target}"
        principal = self._identities.get(task.requested_by)
        if principal is None:
            return self._deny(task, action, resource, "unknown-or-disabled-principal")
        if not isinstance(agent_id, str) or not agent_id.strip():
            return self._deny(task, action, resource, "missing-agent-identity")
        if not self._capabilities.allows(principal.principal_id, action, resource):
            return self._deny(task, action, resource, "missing-or-invalid-capability")
        return self._record(task, action, resource, True, "authorized")

    def _deny(self, task: TaskRequest, action: str, resource: str, reason: str) -> PolicyDecision:
        self._record(task, action, resource, False, reason)
        return PolicyDecision(False, reason)

    def _record(self, task: TaskRequest, action: str, resource: str, allowed: bool, reason: str) -> PolicyDecision:
        self._audit.append(AuditEvent("", "authorization.decision", task.requested_by, action, resource, allowed, reason))
        return PolicyDecision(allowed, reason)
