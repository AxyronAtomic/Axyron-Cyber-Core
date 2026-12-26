"""Remote MCP (Model Context Protocol) endpoint over streamable HTTP.

Exposes the same control-plane operations as the versioned REST API as MCP
tools. Requests are authenticated with the same bearer tokens and every tool
call runs through the identical entitlement, quota, policy and audit path as
the REST handlers. JSON-RPC 2.0 is implemented directly on the stdlib HTTP
framework; there is no SDK dependency and no server-side session state: the
``Mcp-Session-Id`` issued at initialize is an opaque correlation id that the
client echoes back, while authorization always comes from the request token.

This module is imported from :meth:`core.server.app.ServerApp.__init__`
(deferred), so importing module-level helpers from ``core.server.app`` here
is safe: the app module is fully loaded by the time this file is imported.
"""
from __future__ import annotations

import json
import re
import secrets
from typing import Any

from core.server import __version__
from core.server.ai_advisory import (
    AdvisoryInputError,
    build_finding_explanation,
    build_report_summary,
    build_risk_interpretation,
)
from core.server.app import _public_artifact, _public_job, safe_filename
from core.server.catalog import CatalogError, list_agents, list_tools, show_agent
from core.server.db import DatabaseUnavailable
from core.server.http import HTTPError, Request, Response
from core.server.logging import log_event
from core.server.store import QuotaExceeded, StoreError

_SESSION_RE = re.compile(r"^[a-f0-9]{32}$")
_PROTOCOL_VERSION_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_FALLBACK_PROTOCOL_VERSION = "2025-06-18"
_PARSE_ERROR = -32700
_INVALID_REQUEST = -32600
_METHOD_NOT_FOUND = -32601
_INVALID_PARAMS = -32602
_INTERNAL_ERROR = -32603

_NOTIFICATIONS = {"notifications/initialized", "notifications/cancelled"}

_JOB_STATUSES = {
    "pending_approval", "queued", "running", "succeeded", "failed", "cancelled",
}
_APPROVAL_STATUSES = {"pending", "approved", "rejected", "expired", "consumed"}


def _rpc_result(rpc_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "result": result}


def _rpc_error(rpc_id: Any, code: int, message: str,
               data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": rpc_id, "error": error}


def _object_schema(properties: dict[str, Any],
                   required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return schema


def _text_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    text = json.dumps(payload, sort_keys=True, default=str)
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": is_error,
    }


def _arg_str(arguments: dict[str, Any], name: str, *, high: int, low: int = 1,
             optional: bool = False) -> str | None:
    value = arguments.get(name)
    if value is None:
        if optional:
            return None
        raise HTTPError(400, "invalid-field",
                        f"{name} must be a string of {low}-{high} characters")
    if not isinstance(value, str) or not (low <= len(value.strip()) <= high):
        raise HTTPError(400, "invalid-field",
                        f"{name} must be a string of {low}-{high} characters")
    return value.strip()


def _arg_int(arguments: dict[str, Any], name: str, default: int, *,
             low: int, high: int) -> int:
    value = arguments.get(name, default)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise HTTPError(400, "invalid-field", f"{name} must be an integer")
    if not low <= value <= high:
        raise HTTPError(400, "invalid-field", f"{name} is out of range")
    return value


def _media_type_for(filename: str) -> str:
    lowered = filename.lower()
    if lowered.endswith(".zip"):
        return "application/zip"
    if lowered.endswith((".tar.gz", ".tgz")):
        return "application/gzip"
    if lowered.endswith(".tar"):
        return "application/x-tar"
    return "application/octet-stream"


class McpApi:
    """JSON-RPC 2.0 handler bound to a :class:`core.server.app.ServerApp`."""

    def __init__(self, app: Any) -> None:
        self._app = app

    # -- dispatch -------------------------------------------------------
    def handle(self, request: Request) -> Response:
        session = request.headers.get("mcp-session-id", "")
        if session and not _SESSION_RE.fullmatch(session):
            raise HTTPError(400, "invalid-session-id")
        settings = self._app.settings
        body_limit = settings.upload_max_bytes + settings.upload_max_bytes // 2 \
            + 2 * 1024 * 1024
        if len(request.body) > body_limit:
            return self._error_response(None, _PARSE_ERROR,
                                        "request body is too large", status=400)
        try:
            value = json.loads(request.body.decode("utf-8")) if request.body else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._error_response(None, _PARSE_ERROR,
                                        "request body is not valid JSON", status=400)
        if (not isinstance(value, dict) or value.get("jsonrpc") != "2.0"
                or not isinstance(value.get("method"), str)):
            return self._error_response(None, _INVALID_REQUEST,
                                        "a JSON-RPC 2.0 request object is required",
                                        status=400)
        method = value["method"]
        rpc_id = value.get("id")
        if rpc_id is None:
            return Response.empty(status=202)
        try:
            if method == "initialize":
                result = self._initialize(value.get("params"))
                response = Response.json(_rpc_result(rpc_id, result))
                response.headers["Mcp-Session-Id"] = secrets.token_hex(16)
                return response
            if method in _NOTIFICATIONS:
                return Response.empty(status=202)
            if method == "ping":
                return Response.json(_rpc_result(rpc_id, {}))
            if method == "tools/list":
                return Response.json(_rpc_result(rpc_id, {"tools": TOOLS}))
            if method == "tools/call":
                return Response.json(
                    _rpc_result(rpc_id, self._tools_call(value.get("params"),
                                                         request.principal)))
            return self._error_response(
                rpc_id, _METHOD_NOT_FOUND, f"unknown method: {method[:60]}")
        except HTTPError as exc:
            code = _INVALID_PARAMS if exc.status == 400 else _INTERNAL_ERROR
            return self._error_response(rpc_id, code, exc.message, {"code": exc.code})
        except (QuotaExceeded, StoreError) as exc:
            data: dict[str, Any] = {"code": exc.code}
            if isinstance(exc, QuotaExceeded):
                data["reset_at"] = exc.reset_at
            else:
                detail = getattr(exc, "detail", None)
                if detail is not None:
                    data["detail"] = detail
            return self._error_response(rpc_id, _INTERNAL_ERROR, exc.code, data)
        except DatabaseUnavailable as exc:
            log_event(self._app.logger, 40, "database-unavailable",
                      request_id=request.request_id, method=request.method,
                      path=request.path,
                      error_type=type(exc.__cause__).__name__ if exc.__cause__ else type(exc).__name__)
            return self._error_response(
                rpc_id, _INTERNAL_ERROR, "service-unavailable",
                {"code": "service-unavailable"})
        except Exception as exc:  # noqa: BLE001 - mapped to a safe JSON-RPC error
            log_event(self._app.logger, 40, "mcp-request-failure",
                      request_id=request.request_id, method=request.method,
                      path=request.path, error_type=type(exc).__name__)
            return self._error_response(rpc_id, _INTERNAL_ERROR, "internal-error")

    def _error_response(self, rpc_id: Any, code: int, message: str,
                        data: Any = None, *, status: int = 200) -> Response:
        return Response.json(_rpc_error(rpc_id, code, message, data), status=status)

    # -- protocol methods ------------------------------------------------
    def _initialize(self, params: Any) -> dict[str, Any]:
        version = _FALLBACK_PROTOCOL_VERSION
        if isinstance(params, dict):
            client_version = params.get("protocolVersion")
            if isinstance(client_version, str) \
                    and _PROTOCOL_VERSION_RE.fullmatch(client_version):
                version = client_version
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "axyron-cyber-core", "version": __version__},
            "instructions": (
                "Cyber Core control plane. Authenticate with the same bearer "
                "token as the REST API. Upload a project archive with "
                "artifacts_upload, then create jobs with jobs_create. The "
                "ai_* tools return bounded advisory text from supplied "
                "redacted finding/report context and never execute tools."
            ),
        }

    # -- tools -----------------------------------------------------------
    def _tools_call(self, params: Any, principal: Any) -> dict[str, Any]:
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            raise HTTPError(400, "invalid-field", "params.name must be a string")
        name = params["name"]
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise HTTPError(400, "invalid-field", "params.arguments must be an object")
        handler = _TOOL_HANDLERS.get(name)
        if handler is None:
            raise HTTPError(400, "unknown-tool", f"unknown tool: {name[:60]}")
        try:
            payload = handler(self, self._app, principal, arguments)
        except HTTPError as exc:
            if exc.status == 400:
                raise  # schema-level validation: JSON-RPC invalid-params
            return _text_result(
                {"code": exc.code, "message": exc.message, "status": exc.status},
                is_error=True)
        except CatalogError as exc:
            return _text_result({"code": exc.code, "status": exc.status},
                                is_error=True)
        except (QuotaExceeded, StoreError) as exc:
            body: dict[str, Any] = {"code": exc.code}
            if isinstance(exc, QuotaExceeded):
                body["reset_at"] = exc.reset_at
            else:
                detail = getattr(exc, "detail", None)
                if detail is not None:
                    body["detail"] = detail
            return _text_result(body, is_error=True)
        return _text_result(payload)

    # -- tool operations ---------------------------------------------------
    def _agents_list(self, app: Any, principal: Any,
                     arguments: dict[str, Any]) -> dict[str, Any]:
        entitlement = app._entitlement(principal)
        domain = _arg_str(arguments, "domain", high=64, optional=True)
        return {
            "plan_id": entitlement.plan_id,
            "agents": list_agents(entitlement, domain=domain),
        }

    def _agents_show(self, app: Any, principal: Any,
                     arguments: dict[str, Any]) -> dict[str, Any]:
        entitlement = app._entitlement(principal)
        agent_id = _arg_str(arguments, "agent_id", high=120)
        return show_agent(entitlement, agent_id)

    def _tools_catalog(self, app: Any, principal: Any,
                       arguments: dict[str, Any]) -> dict[str, Any]:
        entitlement = app._entitlement(principal)
        return {
            "plan_id": entitlement.plan_id,
            "tool_access": entitlement.tool_access,
            "tools": list_tools(entitlement),
        }

    def _artifacts_upload(self, app: Any, principal: Any,
                          arguments: dict[str, Any]) -> dict[str, Any]:
        import base64
        import binascii

        filename = safe_filename(_arg_str(arguments, "filename", high=200))
        raw = arguments.get("content_base64")
        if not isinstance(raw, str) or not raw:
            raise HTTPError(400, "invalid-field",
                            "content_base64 must be a non-empty string")
        try:
            data = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPError(400, "invalid-field",
                            "content_base64 is not valid base64") from None
        artifact = app._store_project_artifact(
            principal, data=data, filename=filename,
            media_type=_media_type_for(filename))
        return {"artifact": _public_artifact(artifact)}

    def _jobs_create(self, app: Any, principal: Any,
                     arguments: dict[str, Any]) -> dict[str, Any]:
        job, created, execution = app._admit_job(
            principal,
            agent_id=arguments.get("agent_id"), skill_id=arguments.get("skill_id"),
            mode=arguments.get("mode"), target=arguments.get("target"),
            params=arguments.get("params", {}),
            input_artifact_id=arguments.get("input_artifact_id"),
            idempotency_key=arguments.get("idempotency_key"), request=None)
        return {
            "job": _public_job(job),
            "created": created,
            "execution": {
                "agent_id": execution.agent_id, "skill_id": execution.skill_id,
                "tools": list(execution.tools),
                "timeout_seconds": execution.timeout_seconds,
            },
        }

    def _jobs_list(self, app: Any, principal: Any,
                   arguments: dict[str, Any]) -> dict[str, Any]:
        status = arguments.get("status")
        if status is not None and status not in _JOB_STATUSES:
            raise HTTPError(400, "invalid-status")
        jobs = app.store.list_jobs(
            principal.tenant_id,
            user_id=None if principal.is_admin else principal.user_id,
            limit=_arg_int(arguments, "limit", 50, low=1, high=200),
            offset=_arg_int(arguments, "offset", 0, low=0, high=1_000_000),
            status=status,
        )
        return {"jobs": [_public_job(job) for job in jobs]}

    def _jobs_status(self, app: Any, principal: Any,
                     arguments: dict[str, Any]) -> dict[str, Any]:
        job = app._job_or_404(principal, _arg_str(arguments, "job_id", high=80))
        return {
            "job": _public_job(job),
            "events": app.store.job_events(principal.tenant_id, job["id"]),
            "artifacts": [_public_artifact(item) for item in
                          app.store.list_artifacts(principal.tenant_id, job_id=job["id"])],
        }

    def _jobs_cancel(self, app: Any, principal: Any,
                     arguments: dict[str, Any]) -> dict[str, Any]:
        job = app._job_or_404(principal, _arg_str(arguments, "job_id", high=80))
        updated = app.store.request_cancel(
            principal.tenant_id, "*" if principal.is_admin else principal.user_id, job["id"])
        app._audit(principal, action="job.cancel", resource=f"job:{job['id']}",
                   decision="allow", reason=f"state:{updated['status']}",
                   job_id=job["id"])
        return {"job": _public_job(updated)}

    def _artifacts_download(self, app: Any, principal: Any,
                            arguments: dict[str, Any]) -> dict[str, Any]:
        artifact = app.store.get_artifact(
            principal.tenant_id, _arg_str(arguments, "artifact_id", high=80))
        if artifact is None:
            raise HTTPError(404, "artifact-not-found")
        token = app.downloads.issue(
            tenant_id=principal.tenant_id, artifact_id=str(artifact["id"]), ttl_seconds=300)
        return {
            "token": token,
            "expires_in": 300,
            "url": f"{app.settings.public_base_url}/api/v1/downloads/{token}",
        }

    def _approvals_list(self, app: Any, principal: Any,
                        arguments: dict[str, Any]) -> dict[str, Any]:
        status = arguments.get("status")
        if status is not None and status not in _APPROVAL_STATUSES:
            raise HTTPError(400, "invalid-status")
        return {"approvals": app.store.list_approvals(
            principal.tenant_id, status=status,
            limit=_arg_int(arguments, "limit", 50, low=1, high=200),
            offset=_arg_int(arguments, "offset", 0, low=0, high=1_000_000),
        )}

    def _approvals_decide(self, app: Any, principal: Any,
                          arguments: dict[str, Any]) -> dict[str, Any]:
        approved = arguments.get("approved")
        if not isinstance(approved, bool):
            raise HTTPError(400, "invalid-field", "approved must be a boolean")
        approval = app.store.decide_approval(
            tenant_id=principal.tenant_id, approver_id=principal.user_id,
            approval_id=_arg_str(arguments, "approval_id", high=80),
            approved=approved,
            reason=_arg_str(arguments, "reason", high=300),
        )
        app._audit(principal, action="approval.decide",
                   resource=f"approval:{approval['id']}",
                   decision="allow" if approved else "deny",
                   reason=str(approval.get("reason") or "")[:200],
                   job_id=approval.get("job_id"))
        return {"approval": approval}


    # -- AI advisory tools ------------------------------------------------
    @staticmethod
    def _ai_payload(app: Any, principal: Any, arguments: dict[str, Any],
                    builder: Any) -> dict[str, Any]:
        app._entitlement(principal)
        try:
            return builder(arguments)
        except AdvisoryInputError as exc:
            raise HTTPError(400, "invalid-field", str(exc)) from None

    def _ai_explain_finding(self, app: Any, principal: Any,
                            arguments: dict[str, Any]) -> dict[str, Any]:
        payload = self._ai_payload(
            app, principal, arguments, build_finding_explanation)
        app._audit(principal, action="ai.explain_finding",
                   resource=f"finding:{payload['finding_id']}",
                   decision="allow", reason="bounded-advisory")
        return payload

    def _ai_interpret_risk(self, app: Any, principal: Any,
                           arguments: dict[str, Any]) -> dict[str, Any]:
        payload = self._ai_payload(
            app, principal, arguments, build_risk_interpretation)
        app._audit(principal, action="ai.interpret_risk",
                   resource=f"finding:{payload['finding_id']}",
                   decision="allow", reason="bounded-advisory")
        return payload

    def _ai_summarize_report(self, app: Any, principal: Any,
                             arguments: dict[str, Any]) -> dict[str, Any]:
        payload = self._ai_payload(
            app, principal, arguments, build_report_summary)
        app._audit(principal, action="ai.summarize_report",
                   resource=f"report:{payload['total_findings']}-findings",
                   decision="allow", reason="bounded-advisory")
        return payload


TOOLS: list[dict[str, Any]] = [
    {
        "name": "ai_explain_finding",
        "description": (
            "Return a bounded explanatory advisory for one redacted finding "
            "context. The output is untrusted advice, never an action."
        ),
        "inputSchema": _object_schema({
            "finding": {
                "type": "object",
                "description": "Redacted finding context from a scan report.",
            },
            "max_output_tokens": {
                "type": "integer", "minimum": 1, "maximum": 8192, "default": 800,
            },
        }, required=["finding"]),
    },
    {
        "name": "ai_interpret_risk",
        "description": (
            "Return a bounded risk interpretation and contributing factors for "
            "one redacted finding context. The output is untrusted advice."
        ),
        "inputSchema": _object_schema({
            "finding": {
                "type": "object",
                "description": "Redacted finding context from a scan report.",
            },
            "max_output_tokens": {
                "type": "integer", "minimum": 1, "maximum": 8192, "default": 800,
            },
        }, required=["finding"]),
    },
    {
        "name": "ai_summarize_report",
        "description": (
            "Summarize a scan report from bounded finding contexts or aggregate "
            "severity counts. The output is untrusted advice, never an action."
        ),
        "inputSchema": _object_schema({
            "findings": {
                "type": "array", "maxItems": 1000,
                "items": {"type": "object"},
                "description": "Redacted finding contexts from the scan report.",
            },
            "total_findings": {"type": "integer", "minimum": 0},
            "critical_count": {"type": "integer", "minimum": 0},
            "high_count": {"type": "integer", "minimum": 0},
            "max_output_tokens": {
                "type": "integer", "minimum": 1, "maximum": 8192, "default": 800,
            },
        }),
    },
    {
        "name": "agents_list",
        "description": "List the agents this subscription may run, optionally filtered by domain.",
        "inputSchema": _object_schema({
            "domain": {"type": "string", "maxLength": 64},
        }),
    },
    {
        "name": "agents_show",
        "description": "Show one agent's catalog entry, skills and modes.",
        "inputSchema": _object_schema({
            "agent_id": {"type": "string", "maxLength": 120},
        }, required=["agent_id"]),
    },
    {
        "name": "tools_catalog",
        "description": "List the controlled tool catalog visible to this subscription.",
        "inputSchema": _object_schema({}),
    },
    {
        "name": "artifacts_upload",
        "description": "Upload a project archive (zip or tar.gz) as base64; returns the project artifact used as job input.",
        "inputSchema": _object_schema({
            "filename": {"type": "string", "maxLength": 200},
            "content_base64": {"type": "string"},
        }, required=["filename", "content_base64"]),
    },
    {
        "name": "jobs_create",
        "description": "Create a job: run an entitled agent against an uploaded project artifact. Idempotent by idempotency_key.",
        "inputSchema": _object_schema({
            "agent_id": {"type": "string", "maxLength": 120},
            "skill_id": {"type": "string", "maxLength": 160},
            "mode": {"type": "string", "maxLength": 32},
            "target": {"type": "string", "maxLength": 300},
            "params": {"type": "object"},
            "input_artifact_id": {"type": "string", "maxLength": 80},
            "idempotency_key": {"type": "string", "minLength": 8, "maxLength": 200},
        }, required=["agent_id", "mode", "target", "input_artifact_id", "idempotency_key"]),
    },
    {
        "name": "jobs_list",
        "description": "List the tenant's jobs, optionally filtered by status.",
        "inputSchema": _object_schema({
            "status": {"type": "string", "enum": sorted(_JOB_STATUSES)},
            "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            "offset": {"type": "integer", "minimum": 0},
        }),
    },
    {
        "name": "jobs_status",
        "description": "Show one job with its events and result artifacts.",
        "inputSchema": _object_schema({
            "job_id": {"type": "string", "maxLength": 80},
        }, required=["job_id"]),
    },
    {
        "name": "jobs_cancel",
        "description": "Request cancellation of a queued or running job.",
        "inputSchema": _object_schema({
            "job_id": {"type": "string", "maxLength": 80},
        }, required=["job_id"]),
    },
    {
        "name": "artifacts_download",
        "description": "Issue a short-lived private download URL for one artifact.",
        "inputSchema": _object_schema({
            "artifact_id": {"type": "string", "maxLength": 80},
        }, required=["artifact_id"]),
    },
    {
        "name": "approvals_list",
        "description": "List approval requests, optionally filtered by status.",
        "inputSchema": _object_schema({
            "status": {"type": "string", "enum": sorted(_APPROVAL_STATUSES)},
            "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            "offset": {"type": "integer", "minimum": 0},
        }),
    },
    {
        "name": "approvals_decide",
        "description": "Approve or reject a pending approval request.",
        "inputSchema": _object_schema({
            "approval_id": {"type": "string", "maxLength": 80},
            "approved": {"type": "boolean"},
            "reason": {"type": "string", "maxLength": 300},
        }, required=["approval_id", "approved", "reason"]),
    },
]

_TOOL_HANDLERS = {
    "agents_list": McpApi._agents_list,
    "agents_show": McpApi._agents_show,
    "tools_catalog": McpApi._tools_catalog,
    "artifacts_upload": McpApi._artifacts_upload,
    "jobs_create": McpApi._jobs_create,
    "jobs_list": McpApi._jobs_list,
    "jobs_status": McpApi._jobs_status,
    "jobs_cancel": McpApi._jobs_cancel,
    "artifacts_download": McpApi._artifacts_download,
    "approvals_list": McpApi._approvals_list,
    "approvals_decide": McpApi._approvals_decide,
    "ai_explain_finding": McpApi._ai_explain_finding,
    "ai_interpret_risk": McpApi._ai_interpret_risk,
    "ai_summarize_report": McpApi._ai_summarize_report,
}
