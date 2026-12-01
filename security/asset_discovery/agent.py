"""Scope-restricted asset inventory agent.

This first implementation performs no network activity itself. It delegates each
exact, pre-authorized target to a registered tool through the Security Kernel.
"""
from __future__ import annotations

import asyncio
import ipaddress
from typing import Any
from urllib.parse import urlsplit

from core.contracts import AgentManifest, TaskRequest
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from security.asset_discovery.inventory import SQLiteAssetInventoryStore


class AssetDiscoveryAgent:
    """Discover inventory for exact targets configured by a trusted operator."""

    TOOL_ID = "asset.inspect"
    TASK_TYPE = "asset.discovery"

    def __init__(
        self,
        *,
        executor: AuthorizedToolExecutor,
        manifest: AgentManifest,
        authorized_targets: frozenset[str],
        max_targets: int = 25,
        inventory_store: SQLiteAssetInventoryStore | None = None,
    ) -> None:
        if manifest.agent_id.strip() == "":
            raise ValueError("agent identity is required")
        if self.TASK_TYPE not in manifest.supported_task_types:
            raise ValueError("agent manifest must support asset.discovery")
        if not authorized_targets:
            raise ValueError("at least one explicitly authorized target is required")
        if not isinstance(max_targets, int) or isinstance(max_targets, bool) or not 1 <= max_targets <= 100:
            raise ValueError("max_targets must be an integer from 1 to 100")
        normalized = frozenset(self._normalize_target(item) for item in authorized_targets)
        self._executor = executor
        self._manifest = manifest
        self._authorized_targets = normalized
        self._max_targets = max_targets
        self._inventory_store = inventory_store

    @property
    def manifest(self) -> AgentManifest:
        return self._manifest

    @staticmethod
    def _normalize_target(value: str) -> str:
        if not isinstance(value, str) or not value or value != value.strip():
            raise ValueError("target must be a non-empty, whitespace-free string")
        if any(ch in value for ch in ("/", "@", "?", "#", "\\", " ")):
            raise ValueError("target must be an exact hostname or IP, not a URL or range")
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
        host = value.rstrip(".").lower()
        if len(host) > 253 or not host:
            raise ValueError("invalid hostname")
        labels = host.split(".")
        if any(not label or len(label) > 63 or label[0] == "-" or label[-1] == "-"
               or not all(ch.isalnum() or ch == "-" for ch in label) for label in labels):
            raise ValueError("invalid hostname")
        return host

    async def execute(self, task: TaskRequest) -> dict[str, object]:
        return await self.execute_with_context(task, None)

    async def execute_with_context(self, task: TaskRequest, context) -> dict[str, object]:
        if task.task_type != self.TASK_TYPE:
            raise ValueError("unsupported task type")
        requested = task.parameters.get("targets")
        if not isinstance(requested, (list, tuple)) or not requested:
            raise ValueError("task must provide a non-empty targets list")
        if len(requested) > self._max_targets:
            raise ValueError("target count exceeds configured limit")
        targets = [self._normalize_target(item) for item in requested]
        if len(set(targets)) != len(targets):
            raise ValueError("duplicate targets are not allowed")
        unauthorized = sorted(set(targets) - self._authorized_targets)
        if unauthorized:
            raise PermissionError("task contains targets outside the configured authorization scope")

        findings: list[dict[str, Any]] = []
        for target in targets:
            result = await asyncio.to_thread(
                self._executor.execute,
                ToolInvocation(
                    agent_id=self._manifest.agent_id,
                    agent_manifest=self._manifest,
                    tool_id=self.TOOL_ID,
                    action="inspect",
                    resource=target,
                    principal_id=task.requested_by,
                    auth_context=getattr(context, "auth_context", None),
                ),
                target,
            )
            if not isinstance(result, dict):
                raise TypeError("asset inspection tool must return a dictionary")
            if self._inventory_store is not None:
                change = await asyncio.to_thread(self._inventory_store.compare_latest, target, result)
                observation = await asyncio.to_thread(
                    self._inventory_store.append,
                    task_id=task.task_id,
                    principal_id=task.requested_by,
                    target=target,
                    result=result,
                )
                findings.append({"target": target, "result": result,
                                 "change_status": change.status,
                                 "baseline_observation_id": change.baseline_observation_id,
                                 "added_fields": list(change.added_fields),
                                 "changed_fields": list(change.changed_fields),
                                 "observation_id": observation.observation_id,
                                 "observation_digest": observation.digest})
            else:
                findings.append({"target": target, "result": result})
        return {
            "agent_id": self._manifest.agent_id,
            "targets_requested": len(targets),
            "targets_inspected": len(findings),
            "findings": findings,
        }
