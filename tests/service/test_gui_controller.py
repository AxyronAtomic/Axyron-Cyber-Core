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
