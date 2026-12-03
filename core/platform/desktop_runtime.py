"""Desktop composition for licensed inference and encrypted pending-job recovery."""
from __future__ import annotations

from dataclasses import dataclass
from threading import RLock

from core.platform.connection import CorePlatformConnection
from core.platform.pending import CompletedInferenceStore, PendingInferenceStore, SubmissionIntentStore
from core.secrets.store import EncryptedFileSecretStore
from core.state.paths import default_secret_key_path, default_secrets_db_path
from core.service.local_api import LocalSecurityRuntimeHandle, initialize_local_security_runtime
from core.catalog.provision import provision_catalog_access


@dataclass(slots=True)
class DesktopSecurityRuntime:
    """Own the local Security Kernel stores and encrypted pending-job index."""

    handle: LocalSecurityRuntimeHandle
    pending_inferences: PendingInferenceStore
    submission_intents: SubmissionIntentStore
    completed_inferences: CompletedInferenceStore
    secret_store: EncryptedFileSecretStore
    operation_lock: RLock

    @property
    def runtime(self):
        return self.handle.runtime

    def close(self) -> None:
        """Close every owned resource even if an earlier close operation fails."""
        with self.operation_lock:
            self._close_locked()

    def _close_locked(self) -> None:
        first_error = None
        for resource in (
            self.pending_inferences,
            self.submission_intents,
            self.completed_inferences,
            self.secret_store,
            self.handle,
        ):
            try:
                resource.close()
            except Exception as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise RuntimeError("one or more desktop runtime resources failed to close") from first_error


def build_desktop_security_runtime(
    connection: CorePlatformConnection, provider, *, owner_id: str,
) -> DesktopSecurityRuntime:
    """Open durable local security stores and bind the selected provider."""
    if not isinstance(connection, CorePlatformConnection):
        raise TypeError("an authenticated CorePlatformConnection is required")
    if not isinstance(owner_id, str) or not owner_id.strip():
        raise ValueError("the authenticated local principal ID is required")
    if not callable(getattr(provider, "generate", None)):
        raise TypeError("a selected Platform inference provider is required")

    cloud_manager_handler = connection.cloud_manager_tool()
    # Provision only the Cloud Manager agent/tool pair needed by this desktop integration.
    # Fingerprint the exact context-aware handler that the runtime will register.
    provision_catalog_access(
        principal_id=owner_id,
        agent_ids=["agent.cloud_infrastructure_agent"],
        tool_ids=["cloud_manager"],
        tool_handlers={"cloud_manager": cloud_manager_handler},
    )

    handle = initialize_local_security_runtime(
        license_guard=connection.license_guard,
        use_default_capability_db=True,
        use_default_tool_permission_db=True,
        inference_provider=provider,
        cloud_manager_handler=cloud_manager_handler,
        # Bind Platform grants to exactly this authenticated local principal:
        # the connection snapshot re-resolves the binder on every read.
        platform_capabilities=connection.capabilities_for_principal(owner_id),
    )
    opened = []
    operation_lock = RLock()
    set_observer = getattr(provider, "set_submission_observer", None)
    try:
        secret_store = EncryptedFileSecretStore(
            default_secrets_db_path(), key_path=default_secret_key_path(),
        )
        opened.append(secret_store)
        # Share one SQLite connection across the three durable indexes. This
        # avoids independent connections racing through the same local DB and
        # gives the runtime one explicit lifecycle owner for the encrypted store.
        pending = PendingInferenceStore(secret_store)
        intents = SubmissionIntentStore(secret_store)
        completed = CompletedInferenceStore(secret_store)
        opened.extend((pending, intents, completed))
        if not callable(set_observer):
            raise TypeError("the Platform provider must support durable submission journaling")

        def persist_submission(record):
            with operation_lock:
                if record.get("stage") == "terminal":
                    completed_record = {
                        key: record[key] for key in (
                            "task_id", "request_id", "conversation_id", "content",
                            "job_id", "message_id",
                        ) if key in record
                    }
                    completed.save(owner_id, completed_record)
                    # Delete the intent only after the encrypted result is durable.
                    intents.remove(owner_id, record["request_id"])
                    return
                intents.save(owner_id, record)

        # Synchronous persistence must finish before a remote side effect or
        # successful return is allowed to proceed.
        set_observer(persist_submission)
    except Exception:
        if callable(set_observer):
            try:
                set_observer(None)
            except Exception:
                pass
        for resource in reversed(opened):
            try:
                resource.close()
            except Exception:
                pass
        handle.close()
        raise

    return DesktopSecurityRuntime(
        handle=handle, pending_inferences=pending, submission_intents=intents,
        completed_inferences=completed, secret_store=secret_store,
        operation_lock=operation_lock,
    )
