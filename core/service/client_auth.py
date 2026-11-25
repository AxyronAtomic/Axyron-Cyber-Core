"""Authenticated local GUI/CLI client sessions; no network endpoint is enabled here."""
from __future__ import annotations

from dataclasses import dataclass

from core.contracts import AgentManifest, TaskRequest
from core.identity.models import AuthContext
from core.service.security_runtime import LocalSecurityRuntime


@dataclass(frozen=True, slots=True)
class LocalClientSession:
    """A credential-backed context; every operation rechecks live identity state."""

    _runtime: LocalSecurityRuntime
    context: AuthContext

    @property
    def principal_id(self) -> str:
        return self.context.principal.principal_id

    async def authorize(
        self,
        task: TaskRequest,
        manifest: AgentManifest,
    ):
        if not isinstance(task, TaskRequest) or not isinstance(manifest, AgentManifest):
            raise TypeError("validated task and agent manifest are required")
        if task.requested_by != self.principal_id:
            raise PermissionError("task principal does not match authenticated client")
        return await self._runtime.authorize(
            task, manifest.agent_id, auth_context=self.context,
            agent_manifest=manifest,
        )

    async def revalidate(
        self,
        task: TaskRequest,
        manifest: AgentManifest,
    ):
        if not isinstance(task, TaskRequest) or not isinstance(manifest, AgentManifest):
            raise TypeError("validated task and agent manifest are required")
        if task.requested_by != self.principal_id:
            raise PermissionError("task principal does not match authenticated client")
        return await self._runtime.revalidate(
            task, manifest.agent_id, auth_context=self.context,
            agent_manifest=manifest,
        )


class LocalClientAuthenticator:
    """Authenticate local GUI/CLI bearer credentials without exposing HTTP routes.

    Sessions are not long-lived authorization grants: the Security Kernel checks
    the credential and exact capabilities on every authorize/revalidate call.
    """

    def __init__(self, runtime: LocalSecurityRuntime) -> None:
        if not isinstance(runtime, LocalSecurityRuntime):
            raise TypeError("a LocalSecurityRuntime is required")
        self._runtime = runtime

    def authenticate(self, bearer_token: str) -> LocalClientSession:
        if not isinstance(bearer_token, str) or not bearer_token:
            raise PermissionError("invalid local client credential")
        context = self._runtime.authenticate(bearer_token)
        if context is None or not self._runtime.validate_context(
            context, context.principal.principal_id,
        ):
            raise PermissionError("invalid local client credential")
        return LocalClientSession(self._runtime, context)
