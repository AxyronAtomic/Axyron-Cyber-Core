"""Desktop-only composition for licensed, kernel-governed Platform inference."""
from __future__ import annotations

from core.platform.connection import CorePlatformConnection
from core.service.local_api import initialize_local_security_runtime


def build_desktop_security_runtime(connection: CorePlatformConnection, provider):
    """Open the user's durable local security stores and bind the selected provider.

    No identity or capability is created here. Existing local grants remain
    mandatory, and every inference task is dispatched by LocalSecurityRuntime.
    """
    if not isinstance(connection, CorePlatformConnection):
        raise TypeError("an authenticated CorePlatformConnection is required")
    if not callable(getattr(provider, "generate", None)):
        raise TypeError("a selected Platform inference provider is required")
    handle = initialize_local_security_runtime(
        license_guard=connection.license_guard,
        use_default_capability_db=True,
        use_default_tool_permission_db=True,
    )
    handle.runtime.inference_provider = provider
    return handle
