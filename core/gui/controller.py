"""Security-preserving GUI view model for local authorization operations."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from core.contracts import AgentManifest, TaskRequest
from core.service.local_client import LocalAuthorizationClient, LocalAuthorizationResult, LocalServiceStatus


@dataclass(frozen=True, slots=True)
class AuthorizationForm:
    task_type: str
    target: str
    requested_by: str
    parameters: dict
    agent_manifest: AgentManifest


class AuthorizationViewModel:
    """Keep GUI state separate from widgets and route operations through the client."""

    def __init__(self, *, client: LocalAuthorizationClient, bearer_token_provider: Callable[[], str]) -> None:
        self._client = client
        self._bearer_token_provider = bearer_token_provider

    def health(self) -> LocalServiceStatus:
        return self._client.health()

    def authorize(self, form: AuthorizationForm) -> LocalAuthorizationResult:
        if not isinstance(form, AuthorizationForm):
            raise TypeError("authorization form is required")
        token = self._bearer_token_provider()
        if not isinstance(token, str) or not token.strip():
            raise PermissionError("local bearer credential is required")
        task = TaskRequest(
            task_type=form.task_type,
            target=form.target,
            requested_by=form.requested_by,
            parameters=dict(form.parameters),
        )
        return self._client.authorize(
            bearer_token=token,
            task=task,
            agent_manifest=form.agent_manifest,
        )
