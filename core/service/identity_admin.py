"""Capability-gated identity administration for trusted local callers."""
from __future__ import annotations
from hashlib import sha256
from core.audit.trail import AuditEvent, AuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.identity.models import AuthContext, PrincipalType, SecurityPrincipal
from core.identity.sqlite_store import SQLiteIdentityStore
from core.service.security_runtime import LocalSecurityRuntime

class IdentityAdministrationService:
    """Mediate identity mutations through live identity and exact Kernel grants.

    Deliberately not exposed by the local HTTP API. A trusted composition
    boundary must provide an authenticated context, registered agent manifest,
    and exact task.execute capabilities.
    """
    def __init__(self, *, identities: SQLiteIdentityStore, runtime: LocalSecurityRuntime, audit: AuditTrail) -> None:
        if identities is None or runtime is None or audit is None:
            raise TypeError("identity store, security runtime and audit trail are required")
        self._identities, self._runtime, self._audit = identities, runtime, audit

    async def _authorize(self, *, context: AuthContext, manifest: AgentManifest, task_type: str, target: str) -> TaskRequest:
        if not isinstance(context, AuthContext):
            raise TypeError("a live authenticated context is required")
        if not isinstance(manifest, AgentManifest):
            raise TypeError("a trusted agent manifest is required")
        if task_type not in manifest.supported_task_types:
            raise PermissionError("identity administration agent does not declare this task type")
        task = TaskRequest(task_type=task_type, target=target, requested_by=context.principal.principal_id)
        decision = await self._runtime.authorize(task, manifest.agent_id, auth_context=context, agent_manifest=manifest)
        if not decision.allowed:
            raise PermissionError(f"identity administration denied: {decision.reason}")
        dispatch = await self._runtime.revalidate(
            task, manifest.agent_id, auth_context=context, agent_manifest=manifest,
        )
        if not dispatch.allowed:
            raise PermissionError(f"identity administration dispatch denied: {dispatch.reason}")
        return task

    def _record(self, task: TaskRequest, action: str, resource: str, allowed: bool, reason: str) -> None:
        self._audit.append(AuditEvent("", "identity.administration", task.requested_by, action, resource, allowed, reason))

    async def create_principal(self, *, context: AuthContext, manifest: AgentManifest, principal_id: str, principal_type: PrincipalType) -> SecurityPrincipal:
        if not isinstance(principal_type, PrincipalType):
            raise TypeError("principal_type must be a PrincipalType")
        principal = SecurityPrincipal(principal_id, principal_type)
        target = f"principal:{principal.principal_id}"
        task = await self._authorize(context=context, manifest=manifest, task_type="identity.principal.create", target=target)
        self._record(task, "identity.principal.create", target, True, "mutation-started")
        try:
            self._identities.register(principal)
        except Exception as exc:
            self._record(task, "identity.principal.create", target, False, type(exc).__name__)
            raise
        self._record(task, "identity.principal.create", target, True, "principal-created")
        return principal

    async def issue_credential(self, *, context: AuthContext, manifest: AgentManifest, principal_id: str) -> str:
        target = f"principal:{principal_id}"
        task = await self._authorize(context=context, manifest=manifest, task_type="identity.credential.issue", target=target)
        self._record(task, "identity.credential.issue", target, True, "mutation-started")
        try:
            token = self._identities.issue_credential(principal_id)
        except Exception as exc:
            self._record(task, "identity.credential.issue", target, False, type(exc).__name__)
            raise
        self._record(task, "identity.credential.issue", target, True, "credential-issued; token-returned-once")
        return token

    async def revoke_credential(self, *, context: AuthContext, manifest: AgentManifest, credential: str) -> None:
        if not isinstance(credential, str) or not credential:
            raise ValueError("credential is required")
        target = f"credential:{sha256(credential.encode('utf-8')).hexdigest()}"
        task = await self._authorize(context=context, manifest=manifest, task_type="identity.credential.revoke", target=target)
        self._record(task, "identity.credential.revoke", target, True, "mutation-started")
        try:
            self._identities.revoke_credential(credential)
        except Exception as exc:
            self._record(task, "identity.credential.revoke", target, False, type(exc).__name__)
            raise
        self._record(task, "identity.credential.revoke", target, True, "credential-revoked")

    async def set_principal_enabled(self, *, context: AuthContext, manifest: AgentManifest, principal_id: str, enabled: bool) -> bool:
        if not isinstance(enabled, bool):
            raise TypeError("enabled must be a boolean")
        target = f"principal:{principal_id}"
        action = "identity.principal.enable" if enabled else "identity.principal.disable"
        task = await self._authorize(context=context, manifest=manifest, task_type=action, target=target)
        self._record(task, action, target, True, "mutation-started")
        try:
            changed = self._identities.set_enabled(principal_id, enabled)
        except Exception as exc:
            self._record(task, action, target, False, type(exc).__name__)
            raise
        self._record(task, action, target, changed, "principal-state-updated" if changed else "principal-not-found")
        return changed
