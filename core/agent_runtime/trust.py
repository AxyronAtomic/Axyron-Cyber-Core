"""Agent trust identity and lifecycle primitives."""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Protocol
@dataclass(frozen=True, slots=True)
class AgentTrustRecord:
    agent_id: str
    manifest_digest: str
    provenance: str
    enabled: bool = True
    def __post_init__(self) -> None:
        if not self.agent_id.strip(): raise ValueError("agent_id is required")
        if len(self.manifest_digest) != 64: raise ValueError("manifest_digest must be SHA-256 hex")
        try: int(self.manifest_digest, 16)
        except ValueError as exc: raise ValueError("manifest_digest must be SHA-256 hex") from exc
        if not self.provenance.strip(): raise ValueError("provenance is required")
class AgentTrustRegistry(Protocol):
    def register(self, record: AgentTrustRecord) -> None: ...
    def get(self, agent_id: str) -> AgentTrustRecord | None: ...
    def revoke(self, agent_id: str) -> None: ...
    def verify(self, agent_id: str, manifest_digest: str) -> bool: ...
def manifest_digest(manifest: object) -> str:
    payload={"agent_id":manifest.agent_id,"name":manifest.name,"supported_task_types":sorted(manifest.supported_task_types),"version":manifest.version,"retry_safe":manifest.retry_safe}
    return sha256(json.dumps(payload,sort_keys=True,separators=(",",":")).encode()).hexdigest()
class InMemoryAgentTrustRegistry:
    def __init__(self) -> None: self._records: dict[str, AgentTrustRecord] = {}
    def register(self, record: AgentTrustRecord) -> None:
        existing = self._records.get(record.agent_id)
        if existing is not None and existing.enabled:
            raise ValueError("agent trust record already exists")
        self._records[record.agent_id]=record
    def get(self, agent_id: str) -> AgentTrustRecord | None: return self._records.get(agent_id)
    def revoke(self, agent_id: str) -> None:
        record=self._records.get(agent_id)
        if record is not None: self._records[agent_id]=AgentTrustRecord(record.agent_id,record.manifest_digest,record.provenance,False)
    def verify(self, agent_id: str, digest: str) -> bool:
        record=self._records.get(agent_id)
        return bool(record and record.enabled and record.manifest_digest==digest)
