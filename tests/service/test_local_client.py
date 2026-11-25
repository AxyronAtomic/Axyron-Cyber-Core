from __future__ import annotations

from unittest.mock import patch
from urllib.error import HTTPError, URLError
from io import BytesIO

import pytest

from core.contracts import AgentManifest, TaskRequest
from core.service.local_client import LocalAuthorizationClient, LocalAuthorizationResult


def _task() -> TaskRequest:
    return TaskRequest(
        task_type="scan",
        target="asset-1",
        requested_by="principal-1",
        parameters={"depth": "quick"},
    )


def _manifest() -> AgentManifest:
    return AgentManifest(
        agent_id="agent-1",
        name="scanner",
        supported_task_types=frozenset({"scan"}),
    )


def test_authorize_requires_bearer_credential():
    client = LocalAuthorizationClient()

    with pytest.raises(PermissionError, match="bearer credential"):
        client.authorize(bearer_token=" ", task=_task(), agent_manifest=_manifest())


def test_authorize_decodes_allowed_response():
    client = LocalAuthorizationClient()

    response = type("Response", (), {
        "__enter__": lambda self: self,
        "__exit__": lambda self, exc_type, exc, tb: None,
        "read": lambda self: b'{"allowed":true,"reason":"authorized"}',
    })()

    with patch("core.service.local_client.urlopen", return_value=response):
        result = client.authorize(
            bearer_token="secret",
            task=_task(),
            agent_manifest=_manifest(),
        )

    assert result == LocalAuthorizationResult(True, "authorized")


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (401, b'{"error":"bearer-authentication-required"}'),
        (403, b'{"allowed":false,"reason":"capability-denied"}'),
    ],
)
def test_authorize_maps_authentication_and_authorization_denials(status, body):
    client = LocalAuthorizationClient()
    error = HTTPError(
        url="http://127.0.0.1:8765/v1/authorize",
        code=status,
        msg="denied",
        hdrs=None,
        fp=BytesIO(body),
    )

    with patch("core.service.local_client.urlopen", side_effect=error):
        result = client.authorize(
            bearer_token="secret",
            task=_task(),
            agent_manifest=_manifest(),
        )

    assert result.allowed is False
    assert result.reason in {"bearer-authentication-required", "capability-denied"}


def test_authorize_maps_network_failure():
    client = LocalAuthorizationClient()

    with patch(
        "core.service.local_client.urlopen",
        side_effect=URLError("connection refused"),
    ):
        with pytest.raises(RuntimeError, match="unavailable"):
            client.authorize(
                bearer_token="secret",
                task=_task(),
                agent_manifest=_manifest(),
            )


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"port": 0}, "port"),
        ({"port": 65536}, "port"),
        ({"port": True}, "port"),
        ({"timeout": 0.01}, "timeout"),
        ({"timeout": 31}, "timeout"),
        ({"timeout": True}, "timeout"),
    ],
)
def test_client_rejects_invalid_transport_configuration(kwargs, message):
    with pytest.raises(ValueError, match=message):
        LocalAuthorizationClient(**kwargs)
