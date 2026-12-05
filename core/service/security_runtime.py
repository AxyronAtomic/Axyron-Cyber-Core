"""Authenticated local security composition: durable identity -> kernel -> audit."""
from __future__ import annotations

from pathlib import Path

from core.audit.trail import AuditEvent, AuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.identity.models import AuthContext
from core.identity.store import IdentityStore
from core.permissions.capability import CapabilitySet
from core.permissions.tool import ToolPermissionSet
from core.policy_engine.approval import ApprovalGate
from core.policy_engine.decision import PolicyDecision
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.policy_engine.risk import RiskClassifier
from core.platform.capabilities import PlatformCapabilitySet
from core.protection.state_machine import ARPSState


class _LicenseGuardedAuthorizer:
    """Preserve the kernel API while rechecking license at authorize and dispatch."""

    def __init__(self, delegate, runtime: "LocalSecurityRuntime") -> None:
        self._delegate = delegate
        self._runtime = runtime

    def __getattr__(self, name):
        return getattr(self._delegate, name)

    async def authorize(self, task, agent_id, **kwargs) -> PolicyDecision:
        if not self._runtime._arps_valid():
            return self._runtime._deny_arps(task, "task.execute")
        if not self._runtime._integrity_valid():
            return self._runtime._deny_integrity(task, "task.execute")
        if not self._runtime._license_valid():
            return self._runtime._deny_license(task, "task.execute")
        return await self._delegate.authorize(task, agent_id, **kwargs)

    async def revalidate(self, task, agent_id, **kwargs) -> PolicyDecision:
        if not self._runtime._arps_valid():
            return self._runtime._deny_arps(task, "task.execute")
        if not self._runtime._integrity_valid():
            return self._runtime._deny_integrity(task, "task.execute")
        if not self._runtime._license_valid():
            return self._runtime._deny_license(task, "task.execute")
        return await self._delegate.revalidate(task, agent_id, **kwargs)


class LocalSecurityRuntime:
    """Bind every local control decision to a currently valid bearer context.

    All dependencies are explicit. No identity, capability or audit defaults
    are generated here. Invalid identity attempts are themselves audited.
    """

    def __init__(
        self,
        *,
        identities: IdentityStore,
        capabilities: CapabilitySet,
        audit: AuditTrail,
        risk: RiskClassifier | None = None,
        approvals: ApprovalGate | None = None,
        tool_permissions: ToolPermissionSet | None = None,
        license_guard=None,
        integrity_guard=None,
        inference_provider=None,
        cloud_manager_handler=None,
        platform_capabilities: PlatformCapabilitySet | None = None,
        state_db_path: str | Path | None = None,
        arps_state_store=None,
    ) -> None:
        if identities is None or capabilities is None or audit is None:
            raise TypeError("identity store, capabilities and audit trail are required")
        if license_guard is not None and (
            not callable(getattr(license_guard, "verify", None))
            or not callable(getattr(license_guard, "verify_startup", None))
        ):
            raise TypeError("license_guard must provide verify() and verify_startup()")
        if inference_provider is not None and not callable(getattr(inference_provider, "generate", None)):
            raise TypeError("inference_provider must implement async generate(InferenceRequest)")
        if inference_provider is not None and platform_capabilities is None:
            raise TypeError("platform_capabilities are required when inference_provider is configured")
        if state_db_path is not None and not isinstance(state_db_path, (str, Path)):
            raise TypeError("state_db_path must be a string or Path")
        self.state_db_path = Path(state_db_path).expanduser() if state_db_path is not None else None
        if arps_state_store is not None and not hasattr(arps_state_store, "state"):
            raise TypeError("arps_state_store must expose a readable state property")
        self.arps_state_store = arps_state_store
        self.inference_provider = inference_provider
        self.cloud_manager_handler = cloud_manager_handler
        self.platform_capabilities = platform_capabilities
        self.license_guard = license_guard
        if integrity_guard is not None and (
            not callable(getattr(integrity_guard, "verify", None))
            or not callable(getattr(integrity_guard, "verify_startup", None))
            or not callable(getattr(integrity_guard, "verify_runtime", None))
        ):
            raise TypeError("integrity_guard must provide verify(), verify_startup() and verify_runtime()")
        self.integrity_guard = integrity_guard
        self._integrity_startup_clean = True
        self._integrity_startup_report = None
        if integrity_guard is not None:
            try:
                self._integrity_startup_report = integrity_guard.verify_startup()
                self._integrity_startup_clean = self._integrity_startup_report.clean
            except Exception:
                self._integrity_startup_clean = False
        self.identities = identities
        self.audit = audit
        if self._integrity_startup_report is not None:
            for finding in self._integrity_startup_report.findings:
                self.audit.append(AuditEvent(
                    "", "integrity.startup", "system", "integrity.verify",
                    f"file:{finding.path}", False, finding.reason,
                ))
        elif integrity_guard is not None and not self._integrity_startup_clean:
            self.audit.append(AuditEvent(
                "", "integrity.startup", "system", "integrity.verify",
                "installation", False, "INTEGRITY_VERIFICATION_ERROR",
            ))
        kernel_authorizer = SecurityKernelAuthorizer(
            identities=identities,
            capabilities=capabilities,
            audit=audit,
            risk=risk,
            approvals=approvals,
            tool_permissions=tool_permissions,
        )
        self.authorizer = (
            _LicenseGuardedAuthorizer(kernel_authorizer, self)
            if license_guard is not None or integrity_guard is not None or arps_state_store is not None else kernel_authorizer
        )

    def authenticate(self, bearer_token: str) -> AuthContext | None:
        """Authenticate an opaque bearer token; never log or return the token."""
        return self.identities.authenticate(bearer_token)

    def validate_context(self, context: AuthContext, principal_id: str) -> bool:
        return self.authorizer.validate_auth_context(context, principal_id)

    def allows_capability(self, principal_id: str, action: str, resource: str) -> bool:
        """Expose the Kernel capability check without exposing its mutable store."""
        return self.authorizer.capabilities_allows(principal_id, action, resource)

    def _deny_identity(self, task: TaskRequest, action: str, reason: str) -> PolicyDecision:
        self.audit.append(AuditEvent(
            "", "authorization.identity", task.requested_by, action,
            f"task:{task.task_type}:{task.target}", False, reason,
        ))
        return PolicyDecision(False, reason)

    def _arps_valid(self) -> bool:
        """Fail closed unless durable ARPS state explicitly permits protected work."""
        if self.arps_state_store is None:
            return True
        try:
            return self.arps_state_store.state in {
                ARPSState.NORMAL, ARPSState.OFFLINE_LEASE, ARPSState.RECOVERED,
            }
        except Exception:
            return False

    def _deny_arps(self, task: TaskRequest, action: str) -> PolicyDecision:
        reason = "arps-protection-state-blocks-operation"
        self.audit.append(AuditEvent(
            "", "authorization.arps", task.requested_by, action,
            f"task:{task.task_type}:{task.target}", False, reason,
        ))
        return PolicyDecision(False, reason)

    def _integrity_valid(self) -> bool:
        if self.integrity_guard is None:
            return True
        try:
            return self._integrity_startup_clean and self.integrity_guard.verify_runtime().clean
        except Exception:
            return False

    def _deny_integrity(self, task: TaskRequest, action: str) -> PolicyDecision:
        reason = "core-integrity-verification-failed"
        self.audit.append(AuditEvent(
            "", "authorization.integrity", task.requested_by, action,
            f"task:{task.task_type}:{task.target}", False, reason,
        ))
        return PolicyDecision(False, reason)

    def _license_valid(self) -> bool:
        if self.license_guard is None:
            return True
        try:
            self.license_guard.verify()
            return True
        except Exception:
            return False

    def _deny_license(self, task: TaskRequest, action: str) -> PolicyDecision:
        reason = "valid-core-license-required"
        self.audit.append(AuditEvent(
            "", "authorization.license", task.requested_by, action,
            f"task:{task.task_type}:{task.target}", False, reason,
        ))
        return PolicyDecision(False, reason)

    async def authorize(
        self,
        task: TaskRequest,
        agent_id: str,
        *,
        auth_context: AuthContext | None,
        approval_id: str | None = None,
        agent_manifest: AgentManifest | None = None,
    ) -> PolicyDecision:
        if auth_context is None or not self.validate_context(auth_context, task.requested_by):
            return self._deny_identity(task, "task.execute", "live-principal-bound-context-required")
        return await self.authorizer.authorize(
            task, agent_id, auth_context=auth_context,
            approval_id=approval_id, agent_manifest=agent_manifest,
        )

    async def revalidate(
        self,
        task: TaskRequest,
        agent_id: str,
        *,
        auth_context: AuthContext | None,
        agent_manifest: AgentManifest | None = None,
    ) -> PolicyDecision:
        if auth_context is None or not self.validate_context(auth_context, task.requested_by):
            return self._deny_identity(task, "task.execute", "identity-revoked-or-mismatched-before-dispatch")
        return await self.authorizer.revalidate(
            task, agent_id, auth_context=auth_context,
            agent_manifest=agent_manifest,
        )

    async def submit_catalog_task(self, *, principal_id: str, auth_context: AuthContext, task: TaskRequest, approval_id: str | None = None) -> dict:
        if not self._arps_valid():
            self._deny_arps(task, "task.execute")
            return {"task_id": task.task_id, "status": "failed", "error": "arps-protection-state-blocks-operation"}
        if not self._integrity_valid():
            self._deny_integrity(task, "task.execute")
            return {"task_id": task.task_id, "status": "failed", "error": "core-integrity-verification-failed"}
        if not self._license_valid():
            self._deny_license(task, "task.execute")
            return {"task_id": task.task_id, "status": "failed", "error": "valid-core-license-required"}
        if not self.validate_context(auth_context, principal_id) or principal_id != task.requested_by:
            return {"task_id": task.task_id, "status": "failed", "error": "live-principal-bound-context-required"}
        # fail-closed: catalog execution is in-process and only through kernel-authorized orchestrator path
        from core.catalog.service import wire_catalog
        from core.event_bus.bus import EventBus
        from core.orchestrator.engine import Orchestrator
        from core.state.paths import default_state_db_path, default_evidence_db_path, default_memory_db_path, prepare_state_directory
        from core.state.sqlite_store import SQLiteStateStore
        from core.evidence.sqlite_store import SQLiteEvidenceStore
        from core.memory.store import SQLiteOperationalMemoryStore
        state_store = SQLiteStateStore(prepare_state_directory(self.state_db_path or default_state_db_path()))
        evidence_store = None
        memory_store = None
        try:
            evidence_store = SQLiteEvidenceStore(prepare_state_directory(default_evidence_db_path()))
            memory_store = SQLiteOperationalMemoryStore(
                prepare_state_directory(default_memory_db_path())
            )
            orch=Orchestrator(authorizer=self.authorizer, state=state_store, events=EventBus())
            wire_catalog(
                orchestrator=orch,
                authorizer=self.authorizer,
                inference_provider=self.inference_provider,
                platform_capabilities=self.platform_capabilities,
                evidence_store=evidence_store,
                audit_trail=self.audit,
                memory_store=memory_store,
                cloud_manager_handler=self.cloud_manager_handler,
            )
            res=await orch.submit(task, auth_context=auth_context, approval_id=approval_id)
            return {"task_id": res.task_id, "status": res.status.value, "output": res.output, "error": res.error}
        finally:
            if memory_store is not None:
                await memory_store.close()
            if evidence_store is not None:
                evidence_store.close()
            state_store.close()
