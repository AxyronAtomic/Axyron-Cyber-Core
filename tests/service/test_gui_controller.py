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
    view_model = AuthorizationViewModel(client=client, bearer_token_provider=lambda: "secret-token")
    view_model._approval_decider = decider

    result = view_model.decide_approval("approval-1", approved=True, reason="Reviewed scope and impact")

    assert result is decider.return_value
    decider.assert_called_once_with("approval-1", True, "Reviewed scope and impact")


def test_gui_controller_fails_closed_when_approval_service_is_missing() -> None:
    view_model = AuthorizationViewModel(client=Mock(), bearer_token_provider=lambda: "secret-token")
    with pytest.raises(PermissionError, match="approval decision service"):
        view_model.decide_approval("approval-1", approved=True, reason="reviewed")
