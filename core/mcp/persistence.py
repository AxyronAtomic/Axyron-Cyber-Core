from __future__ import annotations
import json
from pathlib import Path
from core.mcp.registry import MCPServerManifest, MCPServerRegistry


def save_registry(registry: MCPServerRegistry, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    items = []
    for sid, item in registry._items.items():
        m = item.manifest
        items.append({
            "server_id": m.server_id, "name": m.name, "version": m.version,
            "transport": m.transport, "identity_digest": m.identity_digest,
            "provenance": m.provenance, "enabled": m.enabled,
        })
    p.write_text(json.dumps({"schema":"axyron.mcp-registry.v1","items":items}, indent=2, sort_keys=True), encoding="utf-8")
    return p


def load_registry(path: str | Path) -> MCPServerRegistry:
    obj = json.loads(Path(path).read_text(encoding="utf-8"))
    reg = MCPServerRegistry()
    for item in obj.get("items", []):
        m = MCPServerManifest(**item)
        try:
            reg.register(m)
        except ValueError:
            reg._items[m.server_id] = type("R", (), {"manifest": m})() if not m.enabled else None
            if not m.enabled:
                from dataclasses import replace
                from core.mcp.registry import RegisteredMCPServer
                reg._items[m.server_id] = RegisteredMCPServer(m)
    return reg
