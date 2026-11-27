"""Pinned identity registry for explicitly trusted MCP servers.

A registry entry records an administrator-approved identity digest. It does not
perform MCP handshakes, authenticate remote TLS peers, or establish provenance
by itself; callers must obtain and approve the digest through a trusted channel.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from hashlib import sha256
import re
from threading import RLock


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SERVER_ID = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")


@dataclass(frozen=True, slots=True)
class MCPServerManifest:
    server_id: str
    name: str
    version: str
    transport: str
    identity_digest: str
    provenance: str
    enabled: bool = True

    def __post_init__(self) -> None:
        for field in ("server_id", "name", "version", "transport", "identity_digest", "provenance"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} must be a non-empty string")
        if not _SERVER_ID.fullmatch(self.server_id):
            raise ValueError("server_id contains unsupported characters")
        if self.transport not in {"stdio", "streamable-http"}:
            raise ValueError("unsupported MCP transport")
        if not _SHA256.fullmatch(self.identity_digest):
            raise ValueError("identity_digest must be a lowercase SHA-256 hex digest")
        if not isinstance(self.enabled, bool):
            raise TypeError("enabled must be a boolean")


def mcp_identity_digest(*, server_id: str, name: str, version: str,
                        transport: str, provenance: str) -> str:
    """Canonical digest for identity metadata; not a signature or remote proof."""
    fields = (server_id, name, version, transport, provenance)
    if any(not isinstance(value, str) or not value.strip() for value in fields):
        raise ValueError("MCP identity fields must be non-empty strings")
    material = "\0".join(fields).encode("utf-8")
    return sha256(material).hexdigest()


@dataclass(frozen=True, slots=True)
class RegisteredMCPServer:
    manifest: MCPServerManifest


class MCPServerRegistry:
    """Thread-safe, fail-closed registry with immutable identity pinning."""

    def __init__(self) -> None:
        self._items: dict[str, RegisteredMCPServer] = {}
        self._lock = RLock()

    def register(self, manifest: MCPServerManifest) -> None:
        if not isinstance(manifest, MCPServerManifest):
            raise TypeError("manifest must be an MCPServerManifest")
        expected = mcp_identity_digest(
            server_id=manifest.server_id, name=manifest.name,
            version=manifest.version, transport=manifest.transport,
            provenance=manifest.provenance,
        )
        if manifest.identity_digest != expected:
            raise ValueError("MCP server identity digest mismatch")
        if not manifest.enabled:
            raise ValueError("disabled MCP server cannot be registered")
        with self._lock:
            if manifest.server_id in self._items:
                raise ValueError("MCP server identity is already registered")
            self._items[manifest.server_id] = RegisteredMCPServer(manifest)

    def get(self, server_id: str) -> RegisteredMCPServer | None:
        with self._lock:
            return self._items.get(server_id)

    def verify(self, server_id: str, *, observed_identity_digest: str) -> bool:
        with self._lock:
            item = self._items.get(server_id)
            if item is None or not item.manifest.enabled:
                return False
            return (
                isinstance(observed_identity_digest, str)
                and _SHA256.fullmatch(observed_identity_digest) is not None
                and observed_identity_digest == item.manifest.identity_digest
            )

    def revoke(self, server_id: str) -> None:
        with self._lock:
            item = self._items.get(server_id)
            if item is not None:
                self._items[server_id] = RegisteredMCPServer(
                    replace(item.manifest, enabled=False)
                )

    def items(self) -> tuple[RegisteredMCPServer, ...]:
        with self._lock:
            return tuple(self._items[k] for k in sorted(self._items))

    def restore(self, manifest: MCPServerManifest) -> None:
        """Restore a persisted manifest without re-registering enabled duplicates."""
        if not isinstance(manifest, MCPServerManifest):
            raise TypeError("manifest must be an MCPServerManifest")
        expected = mcp_identity_digest(
            server_id=manifest.server_id, name=manifest.name, version=manifest.version,
            transport=manifest.transport, provenance=manifest.provenance,
        )
        if manifest.identity_digest != expected:
            raise ValueError("MCP server identity digest mismatch")
        with self._lock:
            existing = self._items.get(manifest.server_id)
            if existing is not None and existing.manifest.identity_digest != manifest.identity_digest:
                raise ValueError("MCP server identity is already registered with different digest")
            self._items[manifest.server_id] = RegisteredMCPServer(manifest)
