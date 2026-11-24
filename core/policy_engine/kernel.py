"""Security Kernel authorization: identity -> capability -> risk -> approval -> audit."""
from __future__ import annotations
from datetime import datetime
from core.audit.trail import AuditEvent, AuditTrail
from core.contracts import TaskRequest
from core.identity.models import AuthContext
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

    async def authorize(self, task: TaskRequest, agent_id: str, *,
                        auth_context: AuthContext | None = None,
                        approval_id: str | None = None) -> PolicyDecision:
        action,resource="task.execute",f"task:{task.task_type}:{task.target}"
        principal=self._identities.get(task.requested_by)
        if principal is None: return self._deny(task,action,resource,"unknown-or-disabled-principal")
        if not isinstance(agent_id,str) or not agent_id.strip(): return self._deny(task,action,resource,"missing-agent-identity")
        if not self._capabilities.allows(principal.principal_id,action,resource):
            return self._deny(task,action,resource,"missing-or-invalid-capability")
        risk=self._risk.classify(action,resource)
        if not risk.approval_required: return self._record(task,action,resource,True,"authorized")
        if self._approvals is None: return self._deny(task,action,resource,"human-approval-required")

        if approval_id is None:
            req=self._find_pending(task.task_id,principal.principal_id,action,resource)
            if req is None:
                req=self._approvals.request(task.task_id,principal.principal_id,action,resource,risk.level.value)
                self._record(task,action,resource,False,f"human-approval-requested:{req.approval_id}")
                return PolicyDecision(False,f"Human approval required: {req.approval_id}")
            return self._deny(task,action,resource,f"human-approval-pending:{req.approval_id}")

        if auth_context is None or not auth_context.principal.enabled:
            return self._deny(task,action,resource,"authenticated-approver-required")
        approver_id=auth_context.principal.principal_id
        approval_resource=f"approval:{approval_id}"
        if not self._capabilities.allows(approver_id,"task.approve",approval_resource):
            # Fallback to immutable task scope for pre-provisioned approval authority.
            if not self._capabilities.allows(approver_id,"task.approve",resource):
                return self._deny(task,action,resource,"approver-lacks-approval-capability")
        try:
            self._approvals.consume(approval_id,task_id=task.task_id,principal_id=principal.principal_id,
                                    action=action,resource=resource,approver_id=approver_id)
        except ValueError as exc:
            return self._deny(task,action,resource,str(exc))
        return self._record(task,action,resource,True,"authorized-after-human-approval")

    def _find_pending(self,task_id,principal_id,action,resource):
        store=getattr(self._approvals,"_store",None)
        if store is None: return None
        request=getattr(store,"get_request",None)
        if request is None: return None
        for approval_id in self._approval_ids_for_scope(task_id,principal_id,action,resource,store):
            candidate=request(approval_id)
            if candidate and datetime.now(candidate.expires_at.tzinfo) < candidate.expires_at:
                return candidate
        return None

    def _approval_ids_for_scope(self,task_id,principal_id,action,resource,store):
        ids=getattr(store,"approval_ids",None)
        return ids(task_id=task_id,principal_id=principal_id,action=action,resource=resource) if ids else ()

    def _deny(self,task,action,resource,reason): return self._record(task,action,resource,False,reason)

    def _record(self,task,action,resource,allowed,reason):
        self._audit.append(AuditEvent("", "authorization.decision", task.requested_by,
                                      action, resource, allowed, reason))
        return PolicyDecision(allowed,reason)
