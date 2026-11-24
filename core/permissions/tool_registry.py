"""Trusted tool registry with explicit lifecycle and integrity identity."""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Any, Callable


@dataclass(frozen=True, slots=True)
class ToolManifest:
    tool_id: str
    name: str
    version: str
    provenance: str
    handler_digest: str
    enabled: bool = True

    def __post_init__(self) -> None:
        for field in ("tool_id", "name", "version", "provenance", "handler_digest"):
            if not isinstance(getattr(self, field), str) or not getattr(self, field).strip():
                raise ValueError(f"{field} must be a non-empty string")


def handler_digest(handler: Callable[..., Any]) -> str:
    """Hash stable handler identity metadata; not a substitute for signed provenance."""
    module = getattr(handler, "__module__", "")
    qualname = getattr(handler, "__qualname__", "")
    code = getattr(handler, "__code__", None)
    code_hash = sha256(code.co_code).hexdigest() if code is not None else ""
    payload = {"module": module, "qualname": qualname, "code_hash": code_hash}
    return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class RegisteredTool:
    manifest: ToolManifest
    handler: Callable[..., Any]


class ToolRegistry:
    def __init__(self) -> None:
        self._items: dict[str, RegisteredTool] = {}

    def register(self, manifest: ToolManifest, handler: Callable[..., Any]) -> None:
        if not callable(handler):
            raise TypeError("tool handler must be callable")
        if manifest.tool_id in self._items:
            raise ValueError(f"duplicate tool id: {manifest.tool_id}")
        if manifest.handler_digest != handler_digest(handler):
            raise ValueError("tool handler integrity mismatch")
        self._items[manifest.tool_id] = RegisteredTool(manifest, handler)

    def get(self, tool_id: str) -> RegisteredTool | None:
        return self._items.get(tool_id)

    def revoke(self, tool_id: str) -> None:
        item = self._items.get(tool_id)
        if item is not None:
            old = item.manifest
            self._items[tool_id] = RegisteredTool(
                ToolManifest(old.tool_id, old.name, old.version, old.provenance, old.handler_digest, False),
                item.handler,
            )

    def verify(self, tool_id: str) -> bool:
        item = self._items.get(tool_id)
        if item is None or not item.manifest.enabled:
            return False
        return item.manifest.handler_digest == handler_digest(item.handler)
