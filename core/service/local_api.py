"""Authenticated loopback security API and lifecycle-managed local workers."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit
from uuid import uuid4

from core.audit.sqlite_trail import SQLiteAuditTrail
from core.contracts import AgentManifest, TaskRequest
from core.identity.sqlite_store import SQLiteIdentityStore
from core.permissions.capability import CapabilitySet
from core.permissions.sqlite_store import SQLiteCapabilityStore
from core.permissions.sqlite_tool_store import SQLiteToolPermissionStore
from core.permissions.tool import ToolPermissionSet
from core.service.security_runtime import LocalSecurityRuntime
from core.service.assessment_outbox import build_assessment_outbox_runtime
from core.service.client_auth import LocalClientAuthenticator
from core.service.identity_admin import IdentityAdministrationService
from core.state.paths import (
    default_audit_db_path, default_capability_db_path, default_identity_db_path, default_state_db_path, default_tool_permission_db_path, prepare_state_directory,
)
from core.state.sqlite_store import SQLiteStateStore
from core.protection.sqlite_store import ARPSStateStore
from core.protection.assessment import ARPSAssessor
from core.protection.bootstrap import assess_and_record_startup

_LOG = logging.getLogger(__name__)


def _strict_json_object(pairs):
    """Reject duplicate JSON keys so security-sensitive fields are unambiguous."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


class _Handler(BaseHTTPRequestHandler):
    server_version = "AxyronCoreLocal/0.1"
    runtime: LocalSecurityRuntime | None = None
    catalog_enabled: bool = False
    _rate_lock = threading.Lock()
    _rate: dict[str, list[float]] = {}


    def _json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _bearer(self) -> str | None:
        value = self.headers.get("Authorization", "")
        if not value.startswith("Bearer "):
            return None
        token = value[7:].strip()
        return token if token else None

    def _audit_http(self, runtime: LocalSecurityRuntime, *, principal_id: str | None, action: str, resource: str, allowed: bool, reason: str) -> bool:
        audit = getattr(runtime, "audit", None)
        if audit is None:
            return False
        try:
            from core.audit.trail import AuditEvent
            audit.append(AuditEvent.create(
                event_type="http.request",
                principal_id=principal_id,
                action=action,
                resource=resource,
                allowed=allowed,
                reason=reason,
            ))
            return True
        except Exception:
            _LOG.error("local api audit append failed", exc_info=True)
            return False

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path not in {"/v1/authorize", "/v1/catalog/submit"}:
            self.send_error(404)
            return
        runtime = self.runtime
        if runtime is None:
            self._json(503, {"error": "security-runtime-unavailable"})
            return
        ip = self.client_address[0] if self.client_address else 'unknown'
        now_t=time.time()
        srv=self.server
        if not hasattr(srv,'_rate'):
            with self._rate_lock:
                if not hasattr(srv,'_rate'):
                    srv._rate={}
                    srv._rate_lock_local=threading.Lock()
        with srv._rate_lock_local:
            q=srv._rate.setdefault(ip,[])
            q[:] = [t for t in q if now_t-t < 60]
            if len(q) >= 300:
                self._json(429, {"error": "rate-limit-exceeded"})
                return
            q.append(now_t)
        if path == "/v1/catalog/submit" and not self.catalog_enabled:
            if not self._audit_http(
                runtime, principal_id=None, action="http.catalog.submit",
                resource=path, allowed=False, reason="catalog-disabled",
            ):
                self._json(503, {"error": "audit-unavailable"})
                return
            self._json(404, {"error": "catalog-disabled"})
            return
        token = self._bearer()
        if token is None:
            if not self._audit_http(runtime, principal_id=None, action="http.authenticate", resource=path, allowed=False, reason="bearer-authentication-required"):
                self._json(503, {"error": "audit-unavailable"})
                return
            self._json(401, {"error": "bearer-authentication-required"})
            return
        content_lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding") is not None or len(content_lengths) != 1:
            if not self._audit_http(runtime, principal_id=None, action="http.authorize", resource=path, allowed=False, reason="invalid-request-framing"):
                self._json(503, {"error": "audit-unavailable"})
                return
            self._json(400, {"error": "invalid-request-framing"})
            return
        try:
            size = int(content_lengths[0])
        except (TypeError, ValueError):
            size = -1
        if size < 0 or size > 64 * 1024:
            if not self._audit_http(runtime, principal_id=None, action="http.authorize", resource=path, allowed=False, reason="request-body-too-large"):
                self._json(503, {"error": "audit-unavailable"})
                return
            self._json(413, {"error": "request-body-too-large"})
            return
        try:
            payload = json.loads(self.rfile.read(size), object_pairs_hook=_strict_json_object)
            if not isinstance(payload, dict):
                raise ValueError("request must be an object")
            task_data = payload.get("task")
            if not isinstance(task_data, dict):
                raise ValueError("task must be object")
            task = TaskRequest(
                task_type=task_data["task_type"], target=task_data["target"],
                requested_by=task_data["requested_by"], parameters=task_data.get("parameters", {}),
                task_id=task_data.get("task_id", str(uuid4())),
            )
            session = LocalClientAuthenticator(runtime).authenticate(token)
            if path == "/v1/catalog/submit":
                result = asyncio.run(runtime.submit_catalog_task(
                    principal_id=session.principal_id,
                    auth_context=session.context,
                    task=task, approval_id=payload.get("approval_id"),
                ))
                ok = result.get("status") == "succeeded"
                if not self._audit_http(runtime, principal_id=task.requested_by, action="http.catalog.submit", resource=f"/v1/catalog/submit:{task.task_id}", allowed=ok, reason=str(result.get("error") or result.get("status"))):
                    self._json(503, {"error": "audit-unavailable"})
                    return
                self._json(200 if ok else 403, result)
                return
            manifest_data = payload.get("agent_manifest")
            if not isinstance(manifest_data, dict):
                raise ValueError("agent_manifest must be object")
            manifest = AgentManifest(
                agent_id=manifest_data["agent_id"], name=manifest_data["name"],
                supported_task_types=frozenset(manifest_data["supported_task_types"]),
                version=manifest_data.get("version", "0.1.0"),
                retry_safe=manifest_data.get("retry_safe", False),
            )
            decision = asyncio.run(session.authorize(task, manifest))
            if not self._audit_http(runtime, principal_id=task.requested_by, action="http.authorize", resource="/v1/authorize", allowed=bool(decision.allowed), reason=str(decision.reason)):
                self._json(503, {"error": "audit-unavailable"})
                return
            self._json(200 if decision.allowed else 403, {"allowed": decision.allowed, "reason": decision.reason})
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            if not self._audit_http(runtime, principal_id=None, action="http.authorize", resource=path, allowed=False, reason="invalid-authorize-request"):
                self._json(503, {"error": "audit-unavailable"})
                return
            self._json(400, {"error": f"invalid-authorize-request:{exc}"})
        except PermissionError as exc:
            if not self._audit_http(runtime, principal_id=None, action="http.authenticate", resource=path, allowed=False, reason=str(exc)):
                self._json(503, {"error": "audit-unavailable"})
                return
            self._json(401, {"error": str(exc)})

    def do_GET(self) -> None:
        if self.path != "/health":
            self.send_error(404)
            return
        try:
            from importlib.metadata import PackageNotFoundError, version
            try:
                running_version = version("axyron-core")
            except PackageNotFoundError:
                running_version = "unknown"
        except Exception:
            running_version = "unknown"
        body = json.dumps({
            "service": "axyron-core",
            "status": "ok",
            "api": "v1",
            "version": running_version,
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        return


def initialize_local_state(database_path: str | Path | None = None) -> SQLiteStateStore:
    """Open and validate local state; fail startup rather than serving corrupt state."""
    path = prepare_state_directory(database_path or default_state_db_path())
    store = SQLiteStateStore(path)
    try:
        if not asyncio.run(store.integrity_check()):
            raise RuntimeError("local state database integrity check failed")
        asyncio.run(store.recover_interrupted_tasks())
        return store
    except Exception:
        store.close()
        raise


def initialize_local_identity_store(
    database_path: str | Path | None = None,
) -> SQLiteIdentityStore:
    """Open and integrity-check the durable identity registry before serving."""
    path = prepare_state_directory(database_path or default_identity_db_path())
    store = SQLiteIdentityStore(path)
    try:
        if not store.integrity_check():
            raise RuntimeError("local identity database integrity check failed")
        return store
    except Exception:
        store.close()
        raise


def initialize_local_audit_trail(database_path: str | Path | None = None) -> SQLiteAuditTrail:
    """Open and verify the durable local audit chain before enabling security decisions."""
    path = prepare_state_directory(database_path or default_audit_db_path())
    trail = SQLiteAuditTrail(path)
    try:
        if not trail.integrity_check():
            raise RuntimeError("local security audit database integrity check failed")
        return trail
    except Exception:
        trail.close()
        raise


class LocalSecurityRuntimeHandle:
    """Own the durable stores backing one explicitly provisioned security runtime."""

    def __init__(
        self,
        identities: SQLiteIdentityStore,
        audit: SQLiteAuditTrail,
        runtime: LocalSecurityRuntime,
        capabilities: CapabilitySet | SQLiteCapabilityStore,
        owns_capabilities: bool = False,
        tool_permissions: ToolPermissionSet | SQLiteToolPermissionStore | None = None,
        owns_tool_permissions: bool = False,
        arps_state_store: ARPSStateStore | None = None,
    ) -> None:
        self.identities = identities
        self.audit = audit
        self.capabilities = capabilities
        self.tool_permissions = tool_permissions
        self.arps_state_store = arps_state_store
        self.runtime = runtime
        # Trusted in-process composition only; deliberately not attached to HTTP/CLI handlers.
        self.identity_admin = IdentityAdministrationService(
            identities=identities, runtime=runtime, audit=audit,
        )
        self._owns_capabilities = owns_capabilities
        self._owns_tool_permissions = owns_tool_permissions
        self._closed = False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.audit.close()
        finally:
            try:
                self.identities.close()
            finally:
                try:
                    if self._owns_capabilities:
                        self.capabilities.close()
                finally:
                    if self._owns_tool_permissions and self.tool_permissions is not None:
                        self.tool_permissions.close()
                    if self.arps_state_store is not None:
                        self.arps_state_store.close()

    def __enter__(self) -> "LocalSecurityRuntimeHandle":
        if self._closed:
            raise RuntimeError("local security runtime handle is closed")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def initialize_local_security_runtime(
    *,
    capabilities: CapabilitySet | None = None,
    tool_permissions: ToolPermissionSet | SQLiteToolPermissionStore | None = None,
    identity_db: str | Path | None = None,
    audit_db: str | Path | None = None,
    capability_db: str | Path | None = None,
    tool_permission_db: str | Path | None = None,
    arps_db: str | Path | None = None,
    state_db: str | Path | None = None,
    use_default_capability_db: bool = False,
    use_default_tool_permission_db: bool = False,
    license_guard=None,
    integrity_guard=None,
    inference_provider=None,
    cloud_manager_handler=None,
    platform_capabilities=None,
) -> LocalSecurityRuntimeHandle:
    """Compose a durable local runtime; caller must provision every capability.

    No principal, credential, capability or approval is created automatically.
    The caller owns grants and must keep them narrowly scoped and current.
    """
    if not isinstance(use_default_capability_db, bool) or not isinstance(use_default_tool_permission_db, bool):
        raise TypeError("use_default capability db flags must be boolean")
    durable_requested = capability_db is not None or use_default_capability_db
    if (capabilities is None) == (not durable_requested):
        raise ValueError("provide exactly one of capabilities or a durable capability database")
    if capability_db is not None and use_default_capability_db:
        raise ValueError("choose a custom capability_db or use_default_capability_db, not both")
    if capabilities is not None and not isinstance(capabilities, CapabilitySet):
        raise TypeError("capabilities must be an explicit CapabilitySet")
    durable_capabilities = durable_requested
    if durable_capabilities:
        path = prepare_state_directory(capability_db or default_capability_db_path())
        active_capabilities = SQLiteCapabilityStore(path)
        if not active_capabilities.integrity_check():
            active_capabilities.close()
            raise RuntimeError("local capability database integrity check failed")
    else:
        active_capabilities = capabilities
    durable_tool_requested = tool_permission_db is not None or use_default_tool_permission_db
    if tool_permissions is not None and durable_tool_requested:
        raise ValueError("provide tool_permissions or a durable tool permission database, not both")
    if tool_permissions is not None and not isinstance(tool_permissions, (ToolPermissionSet, SQLiteToolPermissionStore)):
        raise TypeError("tool_permissions must be a ToolPermissionSet or SQLiteToolPermissionStore")
    if durable_tool_requested:
        tpath = prepare_state_directory(tool_permission_db or default_tool_permission_db_path())
        active_tool_permissions = SQLiteToolPermissionStore(tpath)
        if not active_tool_permissions.integrity_check():
            active_tool_permissions.close()
            if durable_capabilities: active_capabilities.close()
            raise RuntimeError("local tool permission database integrity check failed")
        owns_tool_permissions = True
    else:
        active_tool_permissions = tool_permissions or ToolPermissionSet()
        owns_tool_permissions = False
    try:
        identities = initialize_local_identity_store(identity_db)
    except Exception:
        if owns_tool_permissions: active_tool_permissions.close()
        if durable_capabilities: active_capabilities.close()
        raise
    try:
        audit = initialize_local_audit_trail(audit_db)
    except Exception:
        identities.close()
        if owns_tool_permissions: active_tool_permissions.close()
        if durable_capabilities: active_capabilities.close()
        raise
    arps_state_store = None
    if arps_db is not None:
        try:
            arps_state_store = ARPSStateStore(prepare_state_directory(arps_db))
            arps_state_store.verify()
            assess_and_record_startup(
                arps_state_store,
                ARPSAssessor(
                    integrity_guard=integrity_guard,
                    license_guard=license_guard,
                ),
            )
        except Exception:
            if arps_state_store is not None:
                arps_state_store.close()
            audit.close()
            identities.close()
            if owns_tool_permissions: active_tool_permissions.close()
            if durable_capabilities: active_capabilities.close()
            raise
    try:
        runtime = LocalSecurityRuntime(
            identities=identities,
            capabilities=active_capabilities,
            audit=audit,
            tool_permissions=active_tool_permissions,
            license_guard=license_guard,
            integrity_guard=integrity_guard,
            inference_provider=inference_provider,
            cloud_manager_handler=cloud_manager_handler,
            platform_capabilities=platform_capabilities,
            state_db_path=state_db,
            arps_state_store=arps_state_store,
        )
        return LocalSecurityRuntimeHandle(
            identities, audit, runtime, active_capabilities,
            owns_capabilities=durable_capabilities,
            tool_permissions=active_tool_permissions,
            owns_tool_permissions=owns_tool_permissions,
            arps_state_store=arps_state_store,
        )
    except Exception:
        audit.close()
        identities.close()
        if owns_tool_permissions: active_tool_permissions.close()
        if durable_capabilities: active_capabilities.close()
        if arps_state_store is not None: arps_state_store.close()
        raise


def build_jsonl_alert_sink(path: str | Path) -> Callable[[dict[str, Any]], None]:
    """Create a payload-free JSONL alert sink for external/local collection.

    The sink appends only operator-supplied metric dicts; callers must not pass
    payloads, secrets or evidence content. Writes are best-effort per alert and
    never raise into the service loop.
    """
    target = Path(path).expanduser()
    prepare_state_directory(target)

    def _sink(metrics: dict[str, Any]) -> None:
        try:
            record = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "event": "assessment_outbox_alert",
                "metrics": dict(metrics),
            }
            line = json.dumps(record, separators=(",", ":"), sort_keys=True, default=str)
            with target.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            if os.name == "posix":
                os.chmod(target, 0o600)
        except Exception:
            _LOG.exception("assessment outbox alert sink failed")

    return _sink


class AssessmentOutboxService:
    """Lifecycle-managed periodic runner for an already-authorized worker.

    Construction requires an explicitly configured worker. This service never
    creates identities, authorizers or evidence stores and therefore cannot
    silently bypass the application's Security Kernel boundary.
    """

    def __init__(
        self,
        worker: Any,
        *,
        interval_seconds: float = 15.0,
        on_alert: Callable[[dict[str, Any]], None] | None = None,
        alert_oldest_pending_seconds: float = 300.0,
        alert_sink_path: str | Path | None = None,
    ) -> None:
        if worker is None or not callable(getattr(worker, "run_once", None)):
            raise TypeError("worker with async run_once() is required")
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float)) or not 1 <= interval_seconds <= 3600:
            raise ValueError("interval_seconds must be between 1 and 3600")
        if isinstance(alert_oldest_pending_seconds, bool) or not isinstance(alert_oldest_pending_seconds, (int, float)) or alert_oldest_pending_seconds < 1:
            raise ValueError("alert_oldest_pending_seconds must be at least 1")
        if on_alert is not None and not callable(on_alert):
            raise TypeError("on_alert must be callable when provided")
        if alert_sink_path is not None and (not isinstance(alert_sink_path, (str, Path)) or not str(alert_sink_path).strip()):
            raise ValueError("alert_sink_path must be a non-empty path when provided")
        self._worker = worker
        self._interval = float(interval_seconds)
        sink = build_jsonl_alert_sink(alert_sink_path) if alert_sink_path is not None else None
        if on_alert is not None and sink is not None:
            def _combined(metrics: dict[str, Any]) -> None:
                sink(metrics)
                try:
                    on_alert(metrics)
                except Exception:
                    _LOG.exception("assessment outbox alert callback failed")
            self._on_alert = _combined
        else:
            self._on_alert = on_alert or sink
        self._alert_age = float(alert_oldest_pending_seconds)
        self._last_alert_signature: tuple[int, bool] | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="axyron-assessment-outbox", daemon=True,
        )
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                result = asyncio.run(self._worker.run_once())
                metrics = result.get("outbox_metrics", {})
                dead_letters = int(metrics.get("dead_letter", 0))
                overdue = (
                    metrics.get("oldest_pending_age_seconds") is not None
                    and float(metrics["oldest_pending_age_seconds"]) >= self._alert_age
                )
                signature = (dead_letters, overdue) if dead_letters > 0 or overdue else None
                if signature is None:
                    self._last_alert_signature = None
                elif self._on_alert is not None and signature != self._last_alert_signature:
                    # Edge-triggered and payload-free to avoid paging on every tick.
                    try:
                        self._on_alert(dict(metrics))
                    except Exception:
                        _LOG.exception("assessment outbox alert callback failed")
                    self._last_alert_signature = signature
            except Exception:
                _LOG.exception("assessment outbox service tick failed")
            self._stop.wait(self._interval)

    def stop(self, *, timeout: float = 10.0) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 <= timeout <= 60:
            raise ValueError("timeout must be between 0 and 60 seconds")
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout)
            if thread.is_alive():
                raise TimeoutError("assessment outbox worker did not stop within timeout")
            self._thread = None



def build_assessment_outbox_service(
    *,
    authorizer: Any,
    agent_id: str,
    evidence_store: Any,
    case_store: Any,
    auth_context: Any,
    interval_seconds: float = 15.0,
    on_alert: Callable[[dict[str, Any]], None] | None = None,
    alert_oldest_pending_seconds: float = 300.0,
    alert_sink_path: str | Path | None = None,
) -> AssessmentOutboxService:
    """Compose the worker only from caller-supplied, already-governed dependencies.

    The caller owns identity authentication, Security Kernel configuration,
    capability grants, store lifetimes and credential refresh/revocation.
    No service principal or permissive fallback is created here.
    """
    from core.identity.models import AuthContext
    from security.vulnerability_assessment.persistence import (
        AssessmentOutboxWorker, AssessmentPersistenceAdapter,
    )

    if not isinstance(agent_id, str) or not agent_id.strip():
        raise ValueError("agent_id must be a non-empty string")
    if not isinstance(auth_context, AuthContext):
        raise TypeError("auth_context must be an authenticated AuthContext")
    if not hasattr(authorizer, "validate_auth_context") or not hasattr(authorizer, "authorize"):
        raise TypeError("authorizer must implement validate_auth_context and authorize")
    if evidence_store is None or case_store is None:
        raise TypeError("evidence_store and case_store are required")

    adapter = AssessmentPersistenceAdapter(
        authorizer=authorizer, agent_id=agent_id,
        evidence_store=evidence_store, case_store=case_store,
        auth_context=auth_context,
    )
    worker = AssessmentOutboxWorker(adapter)
    return AssessmentOutboxService(
        worker, interval_seconds=interval_seconds, on_alert=on_alert,
        alert_oldest_pending_seconds=alert_oldest_pending_seconds,
        alert_sink_path=alert_sink_path,
    )

def serve(
    host: str = "127.0.0.1",
    port: int = 8765,
    state_db: str | Path | None = None,
    *,
    identity_db: str | Path | None = None,
    audit_db: str | Path | None = None,
    capability_db: str | Path | None = None,
    tool_permission_db: str | Path | None = None,
    arps_db: str | Path | None = None,
    security_runtime: LocalSecurityRuntimeHandle | None = None,
    assessment_outbox_service: AssessmentOutboxService | None = None,
    assessment_outbox_alert_path: str | Path | None = None,
    catalog: bool = False,
    license_guard=None,
    integrity_guard=None,
    require_license: bool = False,
) -> None:
    # Structured JSON logging on stderr: every service run produces incident-
    # usable records without payload or secret content.
    from .logging_setup import configure_logging
    configure_logging()
    if not isinstance(require_license, bool):
        raise TypeError("require_license must be a boolean")
    if security_runtime is not None and not isinstance(security_runtime, LocalSecurityRuntimeHandle):
        raise TypeError("security_runtime must be a LocalSecurityRuntimeHandle")
    if require_license and license_guard is None and security_runtime is None:
        raise RuntimeError("license enforcement is required but no trusted license gate was configured")
    if license_guard is not None and security_runtime is not None:
        raise ValueError("provide license_guard through the supplied security_runtime or let serve compose it, not both")
    if security_runtime is not None and require_license and security_runtime.runtime.license_guard is None:
        raise RuntimeError("supplied security runtime has no license enforcement gate")
    if not isinstance(catalog, bool):
        raise TypeError("catalog must be a boolean")
    if host != "127.0.0.1":
        raise ValueError("The control service may bind only to loopback by default.")
    if assessment_outbox_service is not None and not isinstance(assessment_outbox_service, AssessmentOutboxService):
        raise TypeError("assessment_outbox_service must be an AssessmentOutboxService")
    if security_runtime is not None and any(v is not None for v in (identity_db, audit_db, capability_db, tool_permission_db, arps_db)):
        raise ValueError("security_runtime is mutually exclusive with identity_db/audit_db/capability_db/tool_permission_db/arps_db")
    if assessment_outbox_alert_path is not None and assessment_outbox_service is None:
        raise ValueError("assessment_outbox_alert_path requires an explicit assessment_outbox_service")
    if assessment_outbox_alert_path is not None:
        if not isinstance(assessment_outbox_alert_path, (str, Path)) or not str(assessment_outbox_alert_path).strip():
            raise ValueError("assessment_outbox_alert_path must be a non-empty path")
        sink = build_jsonl_alert_sink(assessment_outbox_alert_path)
        existing = assessment_outbox_service._on_alert

        def _combined(metrics: dict[str, Any]) -> None:
            sink(metrics)
            if existing is not None:
                try:
                    existing(metrics)
                except Exception:
                    _LOG.exception("assessment outbox alert callback failed")

        assessment_outbox_service._on_alert = _combined
    effective_state_db = state_db
    if security_runtime is not None:
        configured_state_db = security_runtime.runtime.state_db_path
        if state_db is not None:
            if configured_state_db is None or Path(state_db).expanduser().resolve() != configured_state_db.resolve():
                raise ValueError("state_db must match the supplied security runtime's configured state database")
        elif configured_state_db is not None:
            effective_state_db = configured_state_db
    store = initialize_local_state(effective_state_db)
    owns_security = security_runtime is None
    security = None
    server = None
    try:
        security = security_runtime or initialize_local_security_runtime(
            identity_db=identity_db,
            audit_db=audit_db,
            capability_db=capability_db,
            tool_permission_db=tool_permission_db,
            arps_db=arps_db,
            state_db=state_db,
            use_default_capability_db=capability_db is None,
            use_default_tool_permission_db=tool_permission_db is None,
            license_guard=license_guard,
            integrity_guard=integrity_guard,
        )
        active_license_guard = security.runtime.license_guard
        if require_license and active_license_guard is None:
            raise RuntimeError("license enforcement is required but the security runtime has no license gate")
        if active_license_guard is not None:
            active_license_guard.verify_startup()
        _Handler.runtime = security.runtime
        _Handler.catalog_enabled = catalog
        server = ThreadingHTTPServer((host, port), _Handler)
        if assessment_outbox_service is not None:
            assessment_outbox_service.start()
        server.serve_forever()
    finally:
        try:
            if assessment_outbox_service is not None:
                assessment_outbox_service.stop()
        finally:
            if server is not None:
                server.server_close()
            _Handler.catalog_enabled = False
            if owns_security and security is not None:
                security.close()
            store.close()
            _Handler.runtime = None
