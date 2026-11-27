from unittest.mock import Mock

import pytest

from core.contracts import AgentManifest
from core.gui.controller import AuthorizationForm, AuthorizationViewModel
from core.service.local_client import LocalAuthorizationResult


def _manifest() -> AgentManifest:
    return AgentManifest(
        agent_id="gui-agent",
        name="GUI agent",
        supported_task_types=frozenset({"status"}),
        version="0.1.0",
        retry_safe=False,
    )


def test_gui_controller_routes_authorization_without_exposing_token() -> None:
    client = Mock()
    client.authorize.return_value = LocalAuthorizationResult(True, "allowed")
    provider = Mock(return_value="secret-token")
    view_model = AuthorizationViewModel(client=client, bearer_token_provider=provider)

    result = view_model.authorize(
        AuthorizationForm("status", "local", "principal-1", {}, _manifest())
    )

    assert result == LocalAuthorizationResult(True, "allowed")
    provider.assert_called_once_with()
    client.authorize.assert_called_once()
    assert client.authorize.call_args.kwargs["bearer_token"] == "secret-token"


def test_gui_controller_rejects_missing_bearer_before_client_call() -> None:
    client = Mock()
    view_model = AuthorizationViewModel(client=client, bearer_token_provider=lambda: "")

    with pytest.raises(PermissionError):
        view_model.authorize(AuthorizationForm("status", "local", "principal-1", {}, _manifest()))

    client.authorize.assert_not_called()


def test_gui_controller_routes_approval_decision_to_authorized_host_service() -> None:
    client = Mock()
    decider = Mock(return_value=object())
    view_model = AuthorizationViewModel(
        client=client, bearer_token_provider=lambda: "secret-token", approval_decider=decider,
    )

    result = view_model.decide_approval("approval-1", approved=True, reason="Reviewed scope and impact")

    assert result is decider.return_value
    decider.assert_called_once_with("approval-1", True, "Reviewed scope and impact")


def test_gui_controller_fails_closed_when_approval_service_is_missing() -> None:
    view_model = AuthorizationViewModel(client=Mock(), bearer_token_provider=lambda: "secret-token")
    with pytest.raises(PermissionError, match="approval decision service"):
        view_model.decide_approval("approval-1", approved=True, reason="reviewed")


from datetime import datetime, timedelta, timezone

from core.audit.trail import InMemoryAuditTrail
from core.identity.models import AuthContext, PrincipalType, SecurityPrincipal
from core.identity.store import InMemoryIdentityStore
from core.permissions.capability import Capability
from core.permissions.capability import CapabilitySet
from core.policy_engine.approval import ApprovalGate, ApprovalRequest, ApprovalDecision
from core.service.approval_decision import LocalApprovalDecisionService
from core.service.security_runtime import LocalSecurityRuntime


class _ApprovalStore:
    def __init__(self):
        self.requests = {}
        self.decisions = {}

    def put_request(self, request, audit_event=None):
        self.requests[request.approval_id] = request

    def put_decision(self, decision, audit_event=None):
        if decision.approval_id in self.decisions:
            raise ValueError("approval decision already exists")
        self.decisions[decision.approval_id] = decision

    def get_request(self, approval_id):
        return self.requests.get(approval_id)

    def get_decision(self, approval_id):
        return self.decisions.get(approval_id)

    def approval_ids(self, **scope):
        return tuple(
            approval_id for approval_id, request in self.requests.items()
            if all(getattr(request, key) == value for key, value in scope.items())
        )

    def consume(self, approval_id, **scope):
        decision = self.decisions.get(approval_id)
        if decision is None or not decision.approved:
            return None
        if any(getattr(decision, key) != value for key, value in scope.items() if key != "approver_id"):
            return None
        self.decisions.pop(approval_id)
        return decision

    def recover(self):
        return tuple(self.requests.values())


def _approval_fixture():
    identities = InMemoryIdentityStore()
    identities.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
    identities.register(SecurityPrincipal("bob", PrincipalType.LOCAL_USER))
    alice_token = identities.issue_credential("alice")
    bob_token = identities.issue_credential("bob")
    audit = InMemoryAuditTrail()
    capabilities = CapabilitySet()
    capabilities.grant(Capability("cap-bob-approval", "bob", "task.approve", "approval:approval-1"))
    store = _ApprovalStore()
    approvals = ApprovalGate(store, audit=audit)
    runtime = LocalSecurityRuntime(
        identities=identities, capabilities=capabilities, audit=audit, approvals=approvals,
    )
    return identities, alice_token, bob_token, audit, capabilities, approvals, runtime


def test_approval_service_requires_exact_capability_and_denies_adjacent_scope():
    identities, _alice_token, bob_token, audit, capabilities, approvals, runtime = _approval_fixture()
    bob = identities.authenticate(bob_token)
    request = approvals.request("task-1", "alice", "task.execute", "task:status:local", "high")
    capabilities.grant(Capability("cap-bob-adjacent", "bob", "task.approve", "approval:other"))
    service = LocalApprovalDecisionService(runtime=runtime, approvals=approvals)

    with pytest.raises(PermissionError, match="approval capability"):
        service.decide(context=bob, approval_id=request.approval_id, approved=True, reason="reviewed")

    assert any(
        not event.allowed and event.reason == "approver-lacks-approval-capability"
        for event in audit.events()
    )


def test_approval_service_allows_granted_scope_and_rejects_replay():
    identities, _alice_token, bob_token, audit, capabilities, approvals, runtime = _approval_fixture()
    bob = identities.authenticate(bob_token)
    request = approvals.request("task-1", "alice", "task.execute", "task:status:local", "high")
    capabilities.grant(Capability("cap-bob-request", "bob", "task.approve", f"approval:{request.approval_id}"))
    service = LocalApprovalDecisionService(runtime=runtime, approvals=approvals)

    decision = service.decide(
        context=bob, approval_id=request.approval_id, approved=True, reason="scope reviewed",
    )
    assert decision.approved is True

    with pytest.raises(ValueError, match="already decided"):
        service.decide(
            context=bob, approval_id=request.approval_id, approved=True, reason="replay",
        )


def test_approval_service_denies_self_approval():
    identities, alice_token, _bob_token, audit, capabilities, approvals, runtime = _approval_fixture()
    alice = identities.authenticate(alice_token)
    request = approvals.request("task-1", "alice", "task.execute", "task:status:local", "high")
    capabilities.grant(
        Capability("cap-alice-approval", "alice", "task.approve", f"approval:{request.approval_id}")
    )
    service = LocalApprovalDecisionService(runtime=runtime, approvals=approvals)

    with pytest.raises(PermissionError, match="own request"):
        service.decide(context=alice, approval_id=request.approval_id, approved=True, reason="self")

    assert not any(event.allowed for event in audit.events() if event.action == "task.approve")


def test_approval_service_rejects_revoked_context():
    identities, _alice_token, bob_token, _audit, _capabilities, approvals, runtime = _approval_fixture()
    bob = identities.authenticate(bob_token)
    request = approvals.request("task-1", "alice", "task.execute", "task:status:local", "high")
    identities.revoke_credential(bob_token)
    service = LocalApprovalDecisionService(runtime=runtime, approvals=approvals)

    with pytest.raises(PermissionError, match="live authenticated context"):
        service.decide(context=bob, approval_id=request.approval_id, approved=True, reason="reviewed")


def test_approval_service_bearer_adapter_authenticates_before_decision():
    from core.identity.models import PrincipalType, SecurityPrincipal
    from core.permissions.capability import Capability
    from core.policy_engine.approval import ApprovalGate
    from core.audit.trail import InMemoryAuditTrail
    from core.identity.store import InMemoryIdentityStore
    from core.permissions.capability import CapabilitySet
    from core.service.approval_decision import LocalApprovalDecisionService
    from core.service.security_runtime import LocalSecurityRuntime

    identities = InMemoryIdentityStore()
    identities.register(SecurityPrincipal("alice", PrincipalType.LOCAL_USER))
    identities.register(SecurityPrincipal("bob", PrincipalType.LOCAL_USER))
    alice_token = identities.issue_credential("alice")
    bob_token = identities.issue_credential("bob")
    audit = InMemoryAuditTrail()
    capabilities = CapabilitySet()
    store = _ApprovalStore()
    approvals = ApprovalGate(store, audit=audit)
    runtime = LocalSecurityRuntime(identities=identities, capabilities=capabilities, audit=audit, approvals=approvals)
    request = approvals.request("task-1", "alice", "task.execute", "task:status:local", "high")
    capabilities.grant(Capability("cap-bob", "bob", "task.approve", f"approval:{request.approval_id}"))

    service = LocalApprovalDecisionService(runtime=runtime, approvals=approvals)
    decider = service.bearer_decider(lambda: bob_token)

    decision = decider(request.approval_id, True, "reviewed")
    assert decision.approved is True
