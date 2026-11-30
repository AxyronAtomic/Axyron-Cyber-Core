"""Desktop composition for licensed inference and encrypted pending-job recovery."""
from __future__ import annotations

from dataclasses import dataclass

from core.platform.connection import CorePlatformConnection
from core.platform.pending import PendingInferenceStore, SubmissionIntentStore
from core.service.local_api import LocalSecurityRuntimeHandle, initialize_local_security_runtime


@dataclass(slots=True)
class DesktopSecurityRuntime:
    """Own the local Security Kernel stores and encrypted pending-job index."""

    handle: LocalSecurityRuntimeHandle
    pending_inferences: PendingInferenceStore
    submission_intents: SubmissionIntentStore

    @property
    def runtime(self):
        return self.handle.runtime

    def close(self) -> None:
        try:
            self.pending_inferences.close()
            self.submission_intents.close()
        finally:
            self.handle.close()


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
    handle = initialize_local_security_runtime(
        license_guard=connection.license_guard,
        use_default_capability_db=True,
        use_default_tool_permission_db=True,
        inference_provider=provider,
    )
    try:
        pending = PendingInferenceStore()
        intents = SubmissionIntentStore()
        set_observer = getattr(provider, "set_submission_observer", None)
        if not callable(set_observer):
            raise TypeError("the Platform provider must support durable submission journaling")
        # The callback is synchronous: encrypted persistence must finish before
        # the provider is allowed to send the next remote side effect.
        set_observer(lambda record: intents.save(owner_id, record))
    except Exception:
        handle.close()
        raise
    return DesktopSecurityRuntime(
        handle=handle, pending_inferences=pending, submission_intents=intents,
    )
