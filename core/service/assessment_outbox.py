"""Explicit composition for assessment outbox persistence/runtime.

No implicit identity, credential, authorizer, capability, store or alert sink is
created here. Callers must provide already-governed dependencies.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from core.evidence.sqlite_store import SQLiteEvidenceStore
from core.identity.models import AuthContext
from core.policy_engine.kernel import SecurityKernelAuthorizer
from core.service.security_runtime import LocalSecurityRuntime, LocalSecurityRuntimeHandle
from security.soc.cases import SQLiteSOCCaseStore
from security.vulnerability_assessment.persistence import (
    AssessmentOutboxWorker,
    AssessmentPersistenceAdapter,
)


def _require_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def build_assessment_outbox_runtime(
    *,
    authorizer: Any,
    agent_id: str,
    evidence_store: Any,
    case_store: Any,
    auth_context: AuthContext,
    on_alert: Callable[[dict[str, Any]], None] | None = None,
    alert_sink_path: str | Path | None = None,
    interval_seconds: float = 15.0,
    alert_oldest_pending_seconds: float = 300.0,
):
    """Build an AssessmentOutboxService from explicit, authenticated dependencies."""
    from core.service.local_api import AssessmentOutboxService, build_assessment_outbox_service

    _require_non_empty_str(agent_id, "agent_id")
    if not isinstance(auth_context, AuthContext):
        raise TypeError("auth_context must be an AuthContext")
    if not hasattr(authorizer, "authorize") or not hasattr(authorizer, "validate_auth_context"):
        raise TypeError("authorizer must implement validate_auth_context and authorize")
    if evidence_store is None or case_store is None:
        raise TypeError("evidence_store and case_store are required")
    return build_assessment_outbox_service(
        authorizer=authorizer,
        agent_id=agent_id,
        evidence_store=evidence_store,
        case_store=case_store,
        auth_context=auth_context,
        interval_seconds=interval_seconds,
        on_alert=on_alert,
        alert_oldest_pending_seconds=alert_oldest_pending_seconds,
        alert_sink_path=alert_sink_path,
    )


def build_assessment_outbox_runtime_from_security_handle(
    *,
    security: LocalSecurityRuntimeHandle | LocalSecurityRuntime,
    auth_context: AuthContext,
    agent_id: str,
    soc_db_path: str | Path,
    evidence_db_path: str | Path | None = None,
    on_alert: Callable[[dict[str, Any]], None] | None = None,
    alert_sink_path: str | Path | None = None,
    interval_seconds: float = 15.0,
    alert_oldest_pending_seconds: float = 300.0,
) -> dict[str, Any]:
    """Compose assessment persistence/outbox from an explicit security runtime.

    The caller owns security runtime lifecycle, SOC/evidence DB paths, and the
    authenticated principal context. Returned stores must be closed by caller.
    """
    runtime = security.runtime if isinstance(security, LocalSecurityRuntimeHandle) else security
    if not isinstance(runtime, LocalSecurityRuntime):
        raise TypeError("security must be LocalSecurityRuntimeHandle or LocalSecurityRuntime")
    if not isinstance(auth_context, AuthContext):
        raise TypeError("auth_context must be an AuthContext")
    agent_id = _require_non_empty_str(agent_id, "agent_id")
    principal_id = auth_context.principal.principal_id
    if not runtime.validate_context(auth_context, principal_id):
        raise PermissionError("live-principal-bound-context-required")

    evidence_path = Path(evidence_db_path).expanduser() if evidence_db_path is not None else Path(soc_db_path).expanduser().with_name("evidence.sqlite3")
    evidence_store = SQLiteEvidenceStore(evidence_path)
    try:
        case_store = SQLiteSOCCaseStore(Path(soc_db_path).expanduser(), evidence_store=evidence_store)
    except Exception:
        evidence_store.close()
        raise
    try:
        adapter = AssessmentPersistenceAdapter(
            authorizer=runtime.authorizer,
            agent_id=agent_id,
            evidence_store=evidence_store,
            case_store=case_store,
            auth_context=auth_context,
        )
        service = build_assessment_outbox_runtime(
            authorizer=runtime.authorizer,
            agent_id=agent_id,
            evidence_store=evidence_store,
            case_store=case_store,
            auth_context=auth_context,
            on_alert=on_alert,
            alert_sink_path=alert_sink_path,
            interval_seconds=interval_seconds,
            alert_oldest_pending_seconds=alert_oldest_pending_seconds,
        )
    except Exception:
        case_store.close()
        evidence_store.close()
        raise
    return {
        "adapter": adapter,
        "service": service,
        "evidence_store": evidence_store,
        "case_store": case_store,
        "principal_id": principal_id,
        "agent_id": agent_id,
    }
