"""Security Kernel authorization: identity -> capability -> risk -> approval -> audit."""
from __future__ import annotations
from core.audit.trail import AuditEvent, AuditTrail
from core.contracts import TaskRequest
from core.identity.store import IdentityStore
from core.permissions.capability import CapabilitySet
from .approval import ApprovalGate
from .decision import PolicyDecision
from .risk import RiskClassifier

class SecurityKernelAuthorizer:
    def __init__(self, *, identities: IdentityStore, capabilities: CapabilitySet, audit: AuditTrail,
                 risk: RiskClassifier | None = None, approvals: ApprovalGate | None = None) -> None:
        self._identities, self._capabilities, self._audit = identities, capabilities, audit
        self._risk, self._approvals = risk or RiskClassifier(), approvals

    async def authorize(self, task: TaskRequest, agent_id: str) -> PolicyDecision:
        action, resource = "task.execute", f"task:{task.task_type}:{task.target}"
        principal = self._identities.get(task.requested_by)
        if principal is None:
            return self._deny(task, action, resource, "unknown-or-disabled-principal")
        if not isinstance(agent_id, str) or not agent_id.strip():
            return self._deny(task, action, resource, "missing-agent-identity")
        if not self._capabilities.allows(principal.principal_id, action, resource):
            return self._deny(task, action, resource, "missing-or-invalid-capability")
        risk = self._risk.classify(action, resource)
        if risk.approval_required:
            if self._approvals is None:
                return self._deny(task, action, resource, "human-approval-required")
            approved = self._approvals.find_approved(task_id=task.task_id, principal_id=principal.principal_id,
                                                     action=action, resource=resource, approver_id=principal.principal_id)
            if approved is None:
                pending = self._approvals.request(task.task_id, principal.principal_id, action, resource, risk.level.value)
                self._record(task, action, resource, False, f"human-approval-requested:{pending.approval_id}")
                return PolicyDecision(False, f"Human approval required: {pending.approval_id}")
            try:
                self._approvals.consume(approved)
            except ValueError:
                return self._deny(task, action, resource, "approval-replay-or-race")
        return self._record(task, action, resource, True, "authorized")

    def _deny(self, task, action, resource, reason):
        return self._record(task, action, resource, False, reason)

    def _record(self, task, action, resource, allowed, reason):
        self._audit.append(AuditEvent("", "authorization.decision", task.requested_by,
                                      action, resource, allowed, reason))
        return PolicyDecision(allowed, reason)
