"""Security-preserving GUI view model for local authorization and read-only views."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from core.contracts import AgentManifest, TaskRequest
from core.service.local_client import (
    LocalAuthorizationClient,
    LocalAuthorizationResult,
    LocalServiceStatus,
)

from .data import EmptyGuiDataProvider, GuiApproval, GuiDataProvider, GuiEvidence, GuiSettings, GuiTask


@dataclass(frozen=True, slots=True)
class AuthorizationForm:
    task_type: str
    target: str
    requested_by: str
    parameters: dict
    agent_manifest: AgentManifest


class AuthorizationViewModel:
    """Keep GUI state separate from widgets and route operations through clients."""

    def __init__(
        self,
        *,
        client: LocalAuthorizationClient,
        bearer_token_provider: Callable[[], str],
        data_provider: GuiDataProvider | None = None,
        approval_decider: Callable[[str, bool, str], object] | None = None,
    ) -> None:
        self._client = client
        self._bearer_token_provider = bearer_token_provider
        self._data_provider = data_provider or EmptyGuiDataProvider()
        self._approval_decider = approval_decider

    def health(self) -> LocalServiceStatus:
        return self._client.health()

    def tasks(self) -> tuple[GuiTask, ...]:
        return tuple(self._data_provider.tasks())

    def pending_approvals(self) -> tuple[GuiApproval, ...]:
        return tuple(self._data_provider.pending_approvals())

    def evidence_for_task(self, task_id: str) -> tuple[GuiEvidence, ...]:
        return tuple(self._data_provider.evidence_for_task(task_id))

    def settings(self) -> GuiSettings:
        return self._data_provider.settings()

    def decide_approval(self, approval_id: str, *, approved: bool, reason: str):
        if self._approval_decider is None:
            raise PermissionError("authorized approval decision service is not configured")
        if not isinstance(approval_id, str) or not approval_id.strip():
            raise ValueError("approval_id is required")
        return self._approval_decider(approval_id, approved, reason)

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
