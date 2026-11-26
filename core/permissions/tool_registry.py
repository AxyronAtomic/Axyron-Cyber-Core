"""Trusted tool registry with explicit lifecycle and integrity identity."""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import json
import marshal
from threading import RLock
from typing import Any, Callable, TypeVar

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class ToolManifest:
    tool_id: str
    name: str
    version: str
    provenance: str
    handler_digest: str
    enabled: bool = True
    input_schema: dict | None = None
    output_schema: dict | None = None

    def __post_init__(self) -> None:
        for field in ("tool_id", "name", "version", "provenance", "handler_digest"):
            if not isinstance(getattr(self, field), str) or not getattr(self, field).strip():
                raise ValueError(f"{field} must be a non-empty string")
        for field in ("input_schema", "output_schema"):
            value = getattr(self, field)
            if value is not None and not isinstance(value, dict):
                raise TypeError(f"{field} must be a dict or None")

def handler_digest(handler: Callable[..., Any]) -> str:
    """Fingerprint Python code metadata; signed build provenance is still required."""
    module = getattr(handler, "__module__", "")
    qualname = getattr(handler, "__qualname__", "")
    code = getattr(handler, "__code__", None)
    code_hash = sha256(marshal.dumps(code)).hexdigest() if code is not None else ""
    defaults = repr(getattr(handler, "__defaults__", None))
    kwdefaults = repr(getattr(handler, "__kwdefaults__", None))
    payload = {"module": module, "qualname": qualname, "code_hash": code_hash,
               "defaults": defaults, "kwdefaults": kwdefaults}
    identity_material = getattr(handler, "__axyron_identity_material__", None)
    if callable(identity_material):
        identity_material = identity_material()
    if identity_material is not None:
        if not isinstance(identity_material, str):
            raise TypeError("__axyron_identity_material__ must be a string")
        payload["identity_material"] = identity_material
    return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

@dataclass(frozen=True, slots=True)
class RegisteredTool:
    manifest: ToolManifest
    handler: Callable[..., Any]

class ToolRegistry:
    def __init__(self) -> None:
        self._items: dict[str, RegisteredTool] = {}
        self._lock = RLock()

    def register(self, manifest: ToolManifest, handler: Callable[..., Any]) -> None:
        if not callable(handler):
            raise TypeError("tool handler must be callable")
        with self._lock:
            if manifest.tool_id in self._items:
                raise ValueError(f"duplicate tool id: {manifest.tool_id}")
            if manifest.handler_digest != handler_digest(handler):
                raise ValueError("tool handler integrity mismatch")
            self._items[manifest.tool_id] = RegisteredTool(manifest, handler)

    def get(self, tool_id: str) -> RegisteredTool | None:
        with self._lock:
            return self._items.get(tool_id)

    def revoke(self, tool_id: str) -> None:
        with self._lock:
            item = self._items.get(tool_id)
            if item is not None:
                old = item.manifest
                self._items[tool_id] = RegisteredTool(
                    ToolManifest(old.tool_id, old.name, old.version, old.provenance, old.handler_digest, False),
                    item.handler,
                )

    def verify(self, tool_id: str) -> bool:
        with self._lock:
            item = self._items.get(tool_id)
            return bool(item and item.manifest.enabled
                        and item.manifest.handler_digest == handler_digest(item.handler))

    def execute_guarded(self, tool_id: str, operation: Callable[[RegisteredTool], T]) -> T:
        """Verify and dispatch atomically against concurrent revocation."""
        with self._lock:
            item = self._items.get(tool_id)
            if (item is None or not item.manifest.enabled
                    or item.manifest.handler_digest != handler_digest(item.handler)):
                raise PermissionError("tool missing, revoked, or integrity check failed")
            return operation(item)
