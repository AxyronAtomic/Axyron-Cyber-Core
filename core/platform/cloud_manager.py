"""Authorized read-only Railway cloud manager backed by AXYRON ATOMIC API.

The local Core client supplies its short-lived Platform session. The Railway
project token remains exclusively in the Platform API's Railway environment.
"""
from __future__ import annotations

import asyncio
import threading
from typing import Any, Callable

from core.platform.client import PlatformAPIClient, PlatformAPIError


class AuthorizedCloudManagerTool:
    """Dispatch bounded Railway reads through the authenticated Platform API."""

    def __init__(self, api: PlatformAPIClient, token_provider: Callable[[], str],
                 license_guard, installation_id_provider: Callable[[], str | None]) -> None:
        if not isinstance(api, PlatformAPIClient):
            raise TypeError("api must be a PlatformAPIClient")
        if not callable(token_provider):
            raise TypeError("token_provider must be callable")
        if not callable(getattr(license_guard, "verify", None)):
            raise TypeError("a live Core license guard is required")
        if not callable(installation_id_provider):
            raise TypeError("an active installation ID provider is required")
        self._api = api
        self._token_provider = token_provider
        self._license_guard = license_guard
        self._installation_id_provider = installation_id_provider

    def __call__(self, *args, **kwargs):
        raise PermissionError("cloud_manager requires AuthorizedToolExecutor context")

    @staticmethod
    def _run(coro):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        result: list[Any] = []
        error: list[BaseException] = []

        def worker():
            try:
                result.append(asyncio.run(coro))
            except BaseException as exc:
                error.append(exc)

        thread = threading.Thread(target=worker, name="axyron-cloud-manager", daemon=True)
        thread.start()
        thread.join()
        if error:
            raise error[0]
        return result[0]

    def execute_authorized(self, invocation, arguments: dict[str, Any]) -> dict[str, Any]:
        if getattr(invocation, "tool_id", None) != "cloud_manager":
            raise PermissionError("cloud-manager-tool-id-mismatch")
        if getattr(invocation, "action", None) != "execute":
            raise PermissionError("cloud-manager-execute-action-required")
        auth_context = getattr(invocation, "auth_context", None)
        principal = getattr(auth_context, "principal", None)
        principal_id = getattr(principal, "principal_id", None)
        if (not isinstance(principal_id, str) or not principal_id.strip()
                or principal_id != getattr(invocation, "principal_id", None)):
            raise PermissionError("authenticated-principal-required")
        if not isinstance(arguments, dict) or set(arguments) - {
            "provider", "action", "project_id", "environment_id", "service_id", "limit"
        }:
            raise ValueError("unsupported cloud_manager arguments")
        provider = arguments.get("provider")
        action = arguments.get("action")
        if provider != "railway":
            raise ValueError("cloud_manager currently supports provider='railway' only")
        if action not in {"list", "describe", "status"}:
            raise PermissionError("mutating cloud actions disabled")
        limit = arguments.get("limit", 10)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 25:
            raise ValueError("limit must be an integer between 1 and 25")
        for key in ("project_id", "environment_id", "service_id"):
            value = arguments.get(key)
            if value is not None and (
                not isinstance(value, str) or not value.strip() or len(value) > 128
            ):
                raise ValueError(f"{key} must be a non-empty string when provided")

        skill_id = getattr(invocation, "skill_id", None)
        resource = getattr(invocation, "platform_resource", None) or getattr(invocation, "resource", None)
        installation_id = self._installation_id_provider()
        project_id = arguments.get("project_id")
        if (not isinstance(skill_id, str) or not skill_id.strip()
                or not isinstance(resource, str) or not resource.strip()
                or not isinstance(installation_id, str) or not installation_id.strip()
                or not isinstance(project_id, str) or not project_id.strip()):
            raise PermissionError("cloud-manager-platform-capability-context-required")
        if resource != f"railway:project:{project_id}":
            raise PermissionError("cloud-manager-resource-must-match-project-scope")

        try:
            self._license_guard.verify()
            token = self._token_provider()
            response = self._run(self._api.post_json(
                "api/cloud/railway/query",
                {
                    "installation_id": installation_id,
                    "agent_id": invocation.agent_id,
                    "skill_id": skill_id,
                    "resource": resource,
                    "action": action,
                    "project_id": arguments.get("project_id"),
                    "environment_id": arguments.get("environment_id"),
                    "service_id": arguments.get("service_id"),
                    "limit": limit,
                },
                bearer_token=token,
                request_id=f"cloud-{getattr(invocation, 'task_id', 'task')}"[:128],
            ))
        except PlatformAPIError:
            return {
                "tool_id": "cloud_manager", "status": "unavailable",
                "provider": "railway", "action": action, "read_only": True,
                "reason": "platform-railway-bridge-unavailable",
            }
        except Exception as exc:
            if type(exc).__name__ in {"PermissionError", "ValueError"}:
                raise
            return {
                "tool_id": "cloud_manager", "status": "unavailable",
                "provider": "railway", "action": action, "read_only": True,
                "reason": "platform-railway-bridge-unavailable",
            }

        if response.get("ok") is not True or response.get("provider") != "railway":
            return {
                "tool_id": "cloud_manager", "status": "unavailable",
                "provider": "railway", "action": action, "read_only": True,
                "reason": str(response.get("error") or "railway-read-unavailable")[:120],
            }
        return {
            "tool_id": "cloud_manager", "status": "ok",
            "provider": "railway", "read_only": True,
            **{key: value for key, value in response.items() if key not in {"ok", "provider", "readOnly"}},
        }
