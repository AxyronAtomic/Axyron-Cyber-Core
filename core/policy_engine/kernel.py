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
        self._identities,self._capabilities,self._audit=identities,capabilities,audit
        self._risk,self._approvals=risk or RiskClassifier(),approvals
    async def authorize(self, task: TaskRequest, agent_id: str) -> PolicyDecision:
        action,resource="task.execute",f"task:{task.task_type}:{task.target}"
        principal=self._identities.get(task.requested_by)
        if principal is None: return self._deny(task,action,resource,"unknown-or-disabled-principal")
        if not isinstance(agent_id,str) or not agent_id.strip(): return self._deny(task,action,resource,"missing-agent-identity")
        if not self._capabilities.allows(principal.principal_id,action,resource): return self._deny(task,action,resource,"missing-or-invalid-capability")
        risk=self._risk.classify(action,resource)
        if not risk.approval_required: return self._record(task,action,resource,True,"authorized")
        if self._approvals is None: return self._deny(task,action,resource,"human-approval-required")
        req=self._find_pending(task.task_id,principal.principal_id,action,resource)
        if req is None:
            req=self._approvals.request(task.task_id,principal.principal_id,action,resource,risk.level.value)
            self._record(task,action,resource,False,f"human-approval-requested:{req.approval_id}")
            return PolicyDecision(False,f"Human approval required: {req.approval_id}")
        decision=self._approvals.decision(req.approval_id)
        if decision is None: return self._deny(task,action,resource,"human-approval-pending")
        try:
            self._approvals.consume(req.approval_id,task_id=task.task_id,principal_id=principal.principal_id,action=action,resource=resource,approver_id=principal.principal_id)
        except ValueError as exc: return self._deny(task,action,resource,str(exc))
        return self._record(task,action,resource,True,"authorized-after-human-approval")
    def _find_pending(self,task_id,principal_id,action,resource):
        # Persistence boundary intentionally exposes lookup through store later; no authorization decision relies on memory-only state.
        store=getattr(self._approvals,"_store",None)
        if store is None: return None
        for candidate in (getattr(store,"_requests",{}) or {}).values():
            if candidate.task_id==task_id and candidate.principal_id==principal_id and candidate.action==action and candidate.resource==resource:
                if datetime.now(candidate.expires_at.tzinfo) < candidate.expires_at: return candidate
        return None
    def _deny(self,task,action,resource,reason): return self._record(task,action,resource,False,reason)
    def _record(self,task,action,resource,allowed,reason):
        self._audit.append(AuditEvent("", "authorization.decision", task.requested_by,action,resource,allowed,reason))
        return PolicyDecision(allowed,reason)
