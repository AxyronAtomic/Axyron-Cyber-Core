"""Capability-gated approval decisions for trusted local GUI/CLI hosts."""
from __future__ import annotations

from datetime import datetime
from typing import Callable
from core.audit.trail import AuditEvent
from core.identity.models import AuthContext
from core.policy_engine.approval import ApprovalDecision, ApprovalGate
from core.service.security_runtime import LocalSecurityRuntime


class LocalApprovalDecisionService:
    """Mediate approval decisions through live identity and exact Kernel grants."""

    def __init__(self, *, runtime: LocalSecurityRuntime, approvals: ApprovalGate) -> None:
        if runtime is None or approvals is None:
            raise TypeError("security runtime and approval gate are required")
        self._runtime = runtime
        self._approvals = approvals

    def decide(self, *, context: AuthContext, approval_id: str, approved: bool, reason: str) -> ApprovalDecision:
        if not isinstance(context, AuthContext):
            raise TypeError("a live authenticated context is required")
        if not isinstance(approved, bool):
            raise TypeError("approved must be a boolean")
        if not isinstance(approval_id, str) or not approval_id.strip():
            raise ValueError("approval_id is required")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("decision reason is required")

        principal_id = context.principal.principal_id
        if not self._runtime.validate_context(context, principal_id):
            self._audit_denial(principal_id, approval_id, "live-authenticated-context-required")
            raise PermissionError("live authenticated context is required")

        request = next(
            (item for item in self._approvals.recover() if item.approval_id == approval_id),
            None,
        )
        if request is None:
            raise ValueError("approval unknown, expired, or already decided")
        if self._approvals.decision(approval_id) is not None:
            raise ValueError("approval unknown, expired, or already decided")
        if request.expires_at <= datetime.now(request.expires_at.tzinfo):
            raise ValueError("approval unknown, expired, or already decided")
        if request.principal_id == principal_id:
            self._audit_denial(principal_id, approval_id, "self-approval-denied")
            raise PermissionError("the task principal cannot approve its own request")

        if not self._runtime.allows_capability(principal_id, "task.approve", f"approval:{approval_id}") and not self._runtime.allows_capability(principal_id, "task.approve", request.resource):
            self._audit_denial(principal_id, approval_id, "approver-lacks-approval-capability")
            raise PermissionError("approver lacks approval capability")

        return self._approvals.decide(
            approval_id=approval_id,
            decided_by=principal_id,
            approved=approved,
            reason=reason,
        )

    def bearer_decider(self, token_provider: Callable[[], str]) -> Callable[[str, bool, str], ApprovalDecision]:
        """Build the GUI/CLI boundary from an opaque bearer-token provider."""
        if not callable(token_provider):
            raise TypeError("token_provider must be callable")

        def decide(approval_id: str, approved: bool, reason: str) -> ApprovalDecision:
            token = token_provider()
            context = self._runtime.authenticate(token)
            if context is None:
                self._audit_denial("", approval_id, "bearer-authentication-failed")
                raise PermissionError("live authenticated context is required")
            return self.decide(
                context=context,
                approval_id=approval_id,
                approved=approved,
                reason=reason,
            )

        return decide

    def _audit_denial(self, principal_id: str, approval_id: str, reason: str) -> None:
        self._runtime.audit.append(
            AuditEvent("", "authorization.approval", principal_id, "task.approve",
                       f"approval:{approval_id}", False, reason)
        )
