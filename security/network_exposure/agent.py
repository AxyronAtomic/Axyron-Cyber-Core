"""Strictly scoped network exposure assessment agent.

Each exact endpoint is authorized by the Security Kernel. Optional inventory
persistence records endpoint-level observations and conservative change metadata.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
from typing import Any

from core.contracts import AgentManifest, TaskRequest
from core.permissions.tool_executor import AuthorizedToolExecutor, ToolInvocation
from security.asset_discovery.inventory import SQLiteAssetInventoryStore


class NetworkExposureAgent:
    """Assess explicitly authorized TCP service endpoints through a trusted tool."""

    TOOL_ID = "network.exposure.inspect"
    TASK_TYPE = "network.exposure"

    def __init__(
        self,
        *,
        executor: AuthorizedToolExecutor,
        manifest: AgentManifest,
        authorized_targets: frozenset[str],
        authorized_ports: frozenset[int],
        max_targets: int = 10,
        max_ports: int = 32,
        max_endpoints: int = 128,
        inventory_store: SQLiteAssetInventoryStore | None = None,
    ) -> None:
        if not isinstance(manifest, AgentManifest):
            raise TypeError("manifest must be an AgentManifest")
        if self.TASK_TYPE not in manifest.supported_task_types:
            raise ValueError("agent manifest must support network.exposure")
        if not authorized_targets:
            raise ValueError("at least one explicitly authorized target is required")
        if not authorized_ports:
            raise ValueError("at least one explicitly authorized port is required")
        if not isinstance(max_targets, int) or isinstance(max_targets, bool) or not 1 <= max_targets <= 25:
            raise ValueError("max_targets must be an integer from 1 to 25")
        if not isinstance(max_ports, int) or isinstance(max_ports, bool) or not 1 <= max_ports <= 64:
            raise ValueError("max_ports must be an integer from 1 to 64")
        if not isinstance(max_endpoints, int) or isinstance(max_endpoints, bool) or not 1 <= max_endpoints <= 256:
            raise ValueError("max_endpoints must be an integer from 1 to 256")
        self._targets = frozenset(self._normalize_target(x) for x in authorized_targets)
        self._ports = frozenset(self._validate_port(x) for x in authorized_ports)
        self._executor = executor
        self._manifest = manifest
        self._max_targets = max_targets
        self._max_ports = max_ports
        self._max_endpoints = max_endpoints
        self._inventory_store = inventory_store

    @staticmethod
    def _normalize_target(value: str) -> str:
        if not isinstance(value, str) or not value or value != value.strip():
            raise ValueError("target must be a non-empty exact hostname or IP")
        if "%" in value or any(ch in value for ch in ("/", "@", "?", "#", "\\\\", " ")):
            raise ValueError("target must not be a URL, range, path, or scoped address")
        if value.endswith(".."):
            raise ValueError("hostname must not contain multiple trailing dots")
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            host = value.rstrip(".").lower()
            if len(host) > 253 or not host:
                raise ValueError("invalid hostname")
            labels = host.split(".")
            if any(not label or len(label) > 63 or label[0] == "-" or label[-1] == "-"
                   or not label.isascii() or not all(ch.isalnum() or ch == "-" for ch in label) for label in labels):
                raise ValueError("invalid hostname")
            return host

    @staticmethod
    def _validate_port(value: int) -> int:
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
            raise ValueError("ports must be integers from 1 to 65535")
        return value

    @property
    def manifest(self) -> AgentManifest:
        return self._manifest

    async def execute(self, task: TaskRequest) -> dict[str, object]:
        return await self.execute_with_context(task, None)

    async def execute_with_context(self, task: TaskRequest, context) -> dict[str, object]:
        if task.task_type != self.TASK_TYPE:
            raise ValueError("unsupported task type")
        raw_targets = task.parameters.get("targets")
        raw_ports = task.parameters.get("ports")
        if not isinstance(raw_targets, (list, tuple)) or not raw_targets:
            raise ValueError("task must provide a non-empty targets list")
        if not isinstance(raw_ports, (list, tuple)) or not raw_ports:
            raise ValueError("task must provide a non-empty ports list")
        if len(raw_targets) > self._max_targets:
            raise ValueError("target count exceeds configured limit")
        if len(raw_ports) > self._max_ports:
            raise ValueError("port count exceeds configured limit")

        targets = [self._normalize_target(item) for item in raw_targets]
        ports = [self._validate_port(item) for item in raw_ports]
        if len(set(targets)) != len(targets):
            raise ValueError("duplicate targets are not allowed")
        if len(set(ports)) != len(ports):
            raise ValueError("duplicate ports are not allowed")
        if set(targets) - self._targets:
            raise PermissionError("task contains targets outside the configured authorization scope")
        if set(ports) - self._ports:
            raise PermissionError("task contains ports outside the configured authorization scope")
        if len(targets) * len(ports) > self._max_endpoints:
            raise ValueError("endpoint count exceeds configured limit")

        findings: list[dict[str, Any]] = []
        for target in targets:
            for port in ports:
                resource = f"{target}:{port}"
                result = await asyncio.to_thread(
                    self._executor.execute,
                    ToolInvocation(
                        agent_id=self._manifest.agent_id,
                        agent_manifest=self._manifest,
                        tool_id=self.TOOL_ID,
                        action="inspect",
                        resource=resource,
                        principal_id=task.requested_by,
                        auth_context=getattr(context, "auth_context", None),
                    ),
                    target,
                    port,
                )
                if not isinstance(result, dict):
                    raise TypeError("network exposure tool must return a dictionary")
                try:
                    encoded = json.dumps(result, sort_keys=True, separators=(",", ":"),
                                         ensure_ascii=True, allow_nan=False)
                except (TypeError, ValueError) as exc:
                    raise ValueError("network exposure result must be finite JSON data") from exc
                if len(encoded.encode("utf-8")) > 8192:
                    raise ValueError("network exposure result exceeds 8 KiB")
                safe_result = json.loads(encoded)
                finding: dict[str, Any] = {"target": target, "port": port, "result": safe_result}
                if self._inventory_store is not None:
                    # Endpoint keys are deliberately distinct from host-level asset
                    # observations, preventing comparisons across unlike data types.
                    inventory_key = f"{target}:{port}/tcp"
                    change, observation = await asyncio.to_thread(
                        self._inventory_store.append_with_change,
                        task_id=task.task_id,
                        principal_id=task.requested_by,
                        target=inventory_key,
                        result=safe_result,
                    )
                    finding.update({
                        "inventory_key": inventory_key,
                        "change_status": change.status,
                        "baseline_observation_id": change.baseline_observation_id,
                        "added_fields": list(change.added_fields),
                        "changed_fields": list(change.changed_fields),
                        "observation_id": observation.observation_id,
                        "observation_digest": observation.digest,
                    })
                findings.append(finding)

        return {
            "agent_id": self._manifest.agent_id,
            "targets_assessed": len(targets),
            "ports_assessed_per_target": len(ports),
            "endpoints_assessed": len(findings),
            "findings": findings,
        }
