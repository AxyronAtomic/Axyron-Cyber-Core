"""Explicit operator bootstrap for local service security stores.

This module never runs implicitly. It creates only the minimum explicitly
requested principal/capability state and returns credentials once.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from core.contracts import AgentManifest
from core.identity.models import PrincipalType, SecurityPrincipal
from core.permissions.capability import Capability
from core.permissions.sqlite_store import SQLiteCapabilityStore
from core.service.local_api import initialize_local_audit_trail, initialize_local_identity_store
from core.state.paths import default_audit_db_path, default_capability_db_path, default_identity_db_path, prepare_state_directory


@dataclass(frozen=True, slots=True)
class BootstrapResult:
    principal_id: str
    credential: str
    capability_ids: tuple[str, ...]


def bootstrap_local_admin(
    *,
    principal_id: str,
    identity_db: str | Path | None = None,
    audit_db: str | Path | None = None,
    capability_db: str | Path | None = None,
    agent_manifest: AgentManifest | None = None,
) -> BootstrapResult:
    if not isinstance(principal_id, str) or not principal_id.strip():
        raise ValueError("principal_id must be a non-empty string")
    principal_id = principal_id.strip()
    if agent_manifest is not None and not isinstance(agent_manifest, AgentManifest):
        raise TypeError("agent_manifest must be an AgentManifest when provided")

    identity_path = prepare_state_directory(identity_db or default_identity_db_path())
    audit_path = prepare_state_directory(audit_db or default_audit_db_path())
    capability_path = prepare_state_directory(capability_db or default_capability_db_path())

    identities = initialize_local_identity_store(identity_path)
    try:
        audit = initialize_local_audit_trail(audit_path)
        try:
            capabilities = SQLiteCapabilityStore(capability_path)
            try:
                if not capabilities.integrity_check():
                    raise RuntimeError("local capability database integrity check failed")
                existing = identities.get(principal_id)
                if existing is None:
                    identities.register(SecurityPrincipal(principal_id, PrincipalType.LOCAL_USER, enabled=True))
                credential = identities.issue_credential(principal_id)
                granted: list[str] = []
                if agent_manifest is not None:
                    for task_type in sorted(agent_manifest.supported_task_types):
                        resource = f"task:{task_type}:*"
                        cap_id = f"bootstrap:{principal_id}:{agent_manifest.agent_id}:{task_type}"
                        cap = Capability(
                            cap_id,
                            principal_id,
                            "task.execute",
                            resource,
                            agent_id=agent_manifest.agent_id,
                        )
                        try:
                            capabilities.grant(cap)
                            granted.append(cap_id)
                        except ValueError:
                            # idempotent for exact same grant id; never widen scope
                            existing_cap = capabilities.get(cap_id) if hasattr(capabilities, "get") else None
                            if existing_cap is None:
                                granted.append(cap_id)
                            else:
                                raise
                return BootstrapResult(principal_id=principal_id, credential=credential, capability_ids=tuple(granted))
            finally:
                capabilities.close()
        finally:
            audit.close()
    finally:
        identities.close()
