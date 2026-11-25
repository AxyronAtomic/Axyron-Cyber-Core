"""Authenticated loopback client for the local authorization transport."""
from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from core.contracts import AgentManifest, TaskRequest


@dataclass(frozen=True, slots=True)
class LocalAuthorizationResult:
    allowed: bool
    reason: str


@dataclass(frozen=True, slots=True)
class LocalServiceStatus:
    service: str
    status: str
    api: str


class LocalAuthorizationClient:
    """Call only the loopback authorization endpoint; never executes tasks."""

    def __init__(self, *, port: int = 8765, timeout: float = 2.0) -> None:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("port must be an integer between 1 and 65535")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 30:
            raise ValueError("timeout must be between 0.1 and 30 seconds")
        self._port = port
        self._timeout = float(timeout)

    def health(self) -> LocalServiceStatus:
        """Read the loopback health endpoint; this operation is read-only."""
        request = Request(
            f"http://127.0.0.1:{self._port}/health",
            headers={"Cache-Control": "no-store"},
            method="GET",
        )
        try:
            with urlopen(request, timeout=self._timeout) as response:
                return self._decode_health(response.read())
        except HTTPError as exc:
            raise RuntimeError(f"local service returned HTTP {exc.code}") from exc
        except (URLError, TimeoutError) as exc:
            raise RuntimeError("local service unavailable") from exc

    def authorize(
        self,
        *,
        bearer_token: str,
        task: TaskRequest,
        agent_manifest: AgentManifest,
    ) -> LocalAuthorizationResult:
        if not isinstance(bearer_token, str) or not bearer_token.strip():
            raise PermissionError("local bearer credential is required")
        if not isinstance(task, TaskRequest) or not isinstance(agent_manifest, AgentManifest):
            raise TypeError("validated task and agent manifest are required")
        payload = {
            "task": {
                "task_type": task.task_type,
                "target": task.target,
                "requested_by": task.requested_by,
                "parameters": task.parameters,
                "task_id": task.task_id,
            },
            "agent_manifest": {
                "agent_id": agent_manifest.agent_id,
                "name": agent_manifest.name,
                "supported_task_types": sorted(agent_manifest.supported_task_types),
                "version": agent_manifest.version,
                "retry_safe": agent_manifest.retry_safe,
            },
        }
        request = Request(
            f"http://127.0.0.1:{self._port}/v1/authorize",
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {bearer_token.strip()}",
                "Cache-Control": "no-store",
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=self._timeout) as response:
                return self._decode(response.read())
        except HTTPError as exc:
            if exc.code in (401, 403):
                return self._decode(exc.read(), default_allowed=False)
            raise RuntimeError(f"local authorization service returned HTTP {exc.code}") from exc
        except (URLError, TimeoutError) as exc:
            raise RuntimeError("local authorization service unavailable") from exc

    @staticmethod
    def _decode_health(body: bytes) -> LocalServiceStatus:
        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("local service returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise RuntimeError("local service returned a non-object health response")
        service, status, api = payload.get("service"), payload.get("status"), payload.get("api")
        if not all(isinstance(value, str) and value for value in (service, status, api)):
            raise RuntimeError("local service health response has invalid fields")
        return LocalServiceStatus(service, status, api)

    @staticmethod
    def _decode(body: bytes, *, default_allowed: bool | None = None) -> LocalAuthorizationResult:
        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("local authorization service returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise RuntimeError("local authorization service returned a non-object response")
        if "allowed" not in payload:
            if default_allowed is False:
                return LocalAuthorizationResult(
                    False, str(payload.get("error", "authorization denied"))
                )
            raise RuntimeError("local authorization response omitted allowed")
        allowed = payload.get("allowed")
        reason = payload.get("reason")
        if not isinstance(allowed, bool) or not isinstance(reason, str):
            raise RuntimeError("local authorization response has invalid fields")
        return LocalAuthorizationResult(allowed, reason)
