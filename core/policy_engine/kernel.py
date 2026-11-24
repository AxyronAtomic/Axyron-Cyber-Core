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
            return self._authorize_high_risk(task, principal.principal_id, action, resource, risk.level.value)
        return self._record(task, action, resource, True, "authorized")

    async def _authorize_high_risk(self, task, principal_id, action, resource, risk_level):
        if self._approvals is None:
            return self._deny(task, action, resource, "human-approval-required")
        pending = [x for x in self._approvals._pending.values()
                   if x.task_id == task.task_id and x.principal_id == principal_id
                   and x.action == action and x.resource == resource]
        if not pending:
            request = self._approvals.request(task.task_id, principal_id, action, resource, risk_level)
            self._record(task, action, resource, False, f"human-approval-requested:{request.approval_id}")
            return PolicyDecision(False, f"Human approval required: {request.approval_id}")
        request = pending[0]
        decision = self._approvals.decision(request.approval_id)
        if decision is None:
            return self._deny(task, action, resource, "human-approval-pending")
        # Approval decisions are single-use and cannot be replayed through the kernel.
        if decision.decided_by == principal_id:
            return self._deny(task, action, resource, "self-approval-forbidden")
        if not decision.approved:
            return self._deny(task, action, resource, "human-approval-denied")
        return self._deny(task, action, resource, "approval-consumed-requires-fresh-request")

    def _deny(self, task, action, resource, reason):
        return self._record(task, action, resource, False, reason)

    def _record(self, task, action, resource, allowed, reason):
        self._audit.append(AuditEvent("", "authorization.decision", task.requested_by,
                                      action, resource, allowed, reason))
        return PolicyDecision(allowed, reason)
