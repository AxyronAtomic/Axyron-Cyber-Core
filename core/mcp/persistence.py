from __future__ import annotations
import json, os
from pathlib import Path
from core.mcp.registry import MCPServerManifest, MCPServerRegistry, RegisteredMCPServer


def save_registry(registry: MCPServerRegistry, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    items = []
    for _, item in sorted(registry._items.items()):
        m = item.manifest
        items.append({
            "server_id": m.server_id, "name": m.name, "version": m.version,
            "transport": m.transport, "identity_digest": m.identity_digest,
            "provenance": m.provenance, "enabled": m.enabled,
        })
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps({"schema": "axyron.mcp-registry.v1", "items": items}, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)
    return p


def load_registry(path: str | Path) -> MCPServerRegistry:
    obj = json.loads(Path(path).read_text(encoding="utf-8"))
    if obj.get("schema") != "axyron.mcp-registry.v1":
        raise ValueError("unsupported mcp registry schema")
    reg = MCPServerRegistry()
    for item in obj.get("items", []):
        m = MCPServerManifest(**item)
        if m.enabled:
            reg.register(m)
        else:
            reg._items[m.server_id] = RegisteredMCPServer(m)
    return reg
