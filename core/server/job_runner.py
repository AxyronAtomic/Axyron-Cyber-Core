"""Single-job execution process.

This module is spawned by the worker with a bounded lifetime and a private
working directory. It composes the existing Orchestrator, Policy Engine, and
catalog agents. It never opens the database, never talks to the Platform, and
never receives a user bearer token.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any

MAX_SPEC_BYTES = 256 * 1024


class RunnerError(ValueError):
    pass


def _load_spec(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) > MAX_SPEC_BYTES:
        raise RunnerError("job spec exceeds the size limit")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise RunnerError("job spec must be an object")
    return value


def _safe_relative_target(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError("target is required")
    pure = PurePosixPath(value.replace("\\", "/"))
    if pure.is_absolute() or any(part in {".."} for part in pure.parts):
        raise RunnerError("target must stay inside the job workspace")
    if any(part.startswith(".") and part not in {".", ".."} for part in pure.parts):
        raise RunnerError("target must not reference hidden control paths")
    return str(pure)


def _validate_spec(spec: dict[str, Any]) -> dict[str, Any]:
    required = {
        "job_id", "tenant_id", "user_id", "agent_id", "skill_id", "mode",
        "target", "params", "timeout_seconds", "max_output_bytes", "tools",
    }
    missing = required - set(spec)
    if missing:
        raise RunnerError(f"job spec is missing: {sorted(missing)[0]}")
    for name in ("job_id", "tenant_id", "user_id", "agent_id", "skill_id"):
        if not isinstance(spec[name], str) or not spec[name].strip():
            raise RunnerError(f"{name} is invalid")
    if spec["mode"] != "analyze":
        raise RunnerError("only analyze mode is supported")
    if not isinstance(spec["params"], dict):
        raise RunnerError("params must be an object")
    tools = spec["tools"]
    if not isinstance(tools, list) or not tools or any(not isinstance(t, str) for t in tools):
        raise RunnerError("tools must be a non-empty list")
    if not isinstance(spec["timeout_seconds"], (int, float)) or not 1 <= spec["timeout_seconds"] <= 3600:
        raise RunnerError("timeout is invalid")
    if not isinstance(spec["max_output_bytes"], int) or not 1024 <= spec["max_output_bytes"] <= 64 * 1024 * 1024:
        raise RunnerError("output limit is invalid")
    spec["target"] = _safe_relative_target(spec["target"])
    return spec


async def _execute(spec: dict[str, Any]) -> dict[str, Any]:
    from core.audit.trail import InMemoryAuditTrail
    from core.catalog.service import wire_catalog
    from core.contracts import TaskRequest
    from core.event_bus.bus import EventBus
    from core.identity.models import PrincipalType, SecurityPrincipal
    from core.identity.store import InMemoryIdentityStore
    from core.orchestrator.engine import Orchestrator
    from core.permissions.capability import Capability, CapabilitySet
    from core.permissions.tool import ToolPermission, ToolPermissionSet
    from core.policy_engine.kernel import SecurityKernelAuthorizer
    from core.state.paths import prepare_state_directory
    from core.state.sqlite_store import SQLiteStateStore

    workspace = Path.cwd().resolve()
    target_path = (workspace / spec["target"]).resolve()
    if workspace != target_path and workspace not in target_path.parents:
        raise RunnerError("target escapes the workspace")
    if not target_path.exists():
        raise RunnerError("target does not exist in the uploaded artifact")

    principal_id = f"job:{spec['job_id']}"
    identities = InMemoryIdentityStore()
    identities.register(SecurityPrincipal(principal_id, PrincipalType.AGENT))
    credential = identities.issue_credential(principal_id)
    auth_context = identities.authenticate(credential)
    if auth_context is None:
        raise RunnerError("could not establish the job principal")

    task_type = f"agent.execute.{spec['agent_id']}"
    resource = f"task:{task_type}:{spec['target']}"
    expires = datetime.now(timezone.utc) + timedelta(seconds=float(spec["timeout_seconds"]) + 120)

    capabilities = CapabilitySet()
    capabilities.grant(Capability(
        f"task-{spec['job_id']}", principal_id, "task.execute", resource,
        expires_at=expires, agent_id=spec["agent_id"],
    ))
    tool_permissions = ToolPermissionSet()
    for index, tool_id in enumerate(spec["tools"]):
        tool_permissions.grant(ToolPermission(
            f"tool-{spec['job_id']}-{index}", spec["agent_id"], tool_id,
            "execute", spec["target"], enabled=True,
        ))

    audit = InMemoryAuditTrail()
    authorizer = SecurityKernelAuthorizer(
        identities=identities, capabilities=capabilities, audit=audit,
        tool_permissions=tool_permissions,
    )
    state_path = Path(".axyron-job-state") / "state.sqlite3"
    prepare_state_directory(state_path)
    store = SQLiteStateStore(state_path)
    try:
        orchestrator = Orchestrator(
            authorizer=authorizer, state=store, events=EventBus(),
            timeout_seconds=max(5.0, float(spec["timeout_seconds"]) - 5.0),
            max_concurrency=1,
        )
        wire_catalog(orchestrator=orchestrator, authorizer=authorizer)
        task = TaskRequest(
            task_type=task_type,
            target=spec["target"],
            requested_by=principal_id,
            parameters={
                "skill_id": spec["skill_id"],
                "input": {"target": spec["target"], "parameters": dict(spec["params"])},
            },
        )
        result = await orchestrator.submit(task, auth_context=auth_context)
        payload = {
            "task_id": result.task_id,
            "status": result.status.value,
            "output": result.output,
            "error": result.error,
        }
        if not audit.verify():
            raise RunnerError("in-process audit chain verification failed")
        return payload
    finally:
        store.close()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m core.server.job_runner SPEC.json", file=sys.stderr)
        return 2
    spec_path = Path(args[0]).resolve()
    workspace = Path.cwd().resolve()
    if workspace not in spec_path.parents:
        print("job spec must live inside the job workspace", file=sys.stderr)
        return 2
    started = datetime.now(timezone.utc)
    try:
        spec = _validate_spec(_load_spec(spec_path))
        payload = asyncio.run(_execute(spec))
        payload["duration_seconds"] = round((datetime.now(timezone.utc) - started).total_seconds(), 3)
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(encoded) > spec["max_output_bytes"]:
            raise RunnerError("agent output exceeds the configured limit")
        result_path = workspace / "result.json"
        temporary = workspace / ".result.json.tmp"
        temporary.write_bytes(encoded)
        os.replace(temporary, result_path)
        return 0
    except Exception as exc:
        # The worker records a safe error code; never echo payloads or secrets.
        message = f"{type(exc).__name__}: {str(exc)[:300]}"
        try:
            result_path = workspace / "result.json"
            temporary = workspace / ".result.json.tmp"
            temporary.write_text(json.dumps({
                "status": "failed", "error": message,
                "duration_seconds": round((datetime.now(timezone.utc) - started).total_seconds(), 3),
            }, sort_keys=True), encoding="utf-8")
            os.replace(temporary, result_path)
        except Exception:
            pass
        print(message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
