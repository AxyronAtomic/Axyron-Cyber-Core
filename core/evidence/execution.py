"""Integrity-bound receipts for successful authorized tool dispatches.

Receipts prove what this process recorded, not cryptographic origin or remote attestation.
"""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
from threading import RLock
from typing import Any, Protocol
from uuid import uuid4

MAX_RECEIPT_OUTPUT_BYTES = 1024 * 1024

def _output_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        encoded = value
    elif isinstance(value, str):
        encoded = value.encode("utf-8")
    else:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(encoded) > MAX_RECEIPT_OUTPUT_BYTES:
        raise ValueError("tool output exceeds receipt digest limit")
    return encoded

@dataclass(frozen=True, slots=True)
class ToolExecutionReceipt:
    receipt_id: str
    task_id: str
    principal_id: str
    agent_id: str
    agent_manifest_digest: str
    tool_id: str
    tool_version: str
    tool_handler_digest: str
    action: str
    resource: str
    started_at: datetime
    completed_at: datetime
    output_sha256: str
    output_bytes: int
    outcome: str = "succeeded"
    origin_verified: bool = False
    digest: str = ""

    def canonical_digest(self) -> str:
        payload = {
            "schema": "axyron.tool-execution-receipt.v1",
            "receipt_id": self.receipt_id, "task_id": self.task_id,
            "principal_id": self.principal_id, "agent_id": self.agent_id,
            "agent_manifest_digest": self.agent_manifest_digest,
            "tool_id": self.tool_id, "tool_version": self.tool_version,
            "tool_handler_digest": self.tool_handler_digest,
            "action": self.action, "resource": self.resource,
            "started_at": self.started_at.astimezone(timezone.utc).isoformat(),
            "completed_at": self.completed_at.astimezone(timezone.utc).isoformat(),
            "output_sha256": self.output_sha256, "output_bytes": self.output_bytes,
            "outcome": self.outcome, "origin_verified": False,
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
        return sha256(b"axyron-tool-execution-receipt-v1\\0" + body).hexdigest()

class ExecutionReceiptStore(Protocol):
    def append(self, receipt: ToolExecutionReceipt) -> ToolExecutionReceipt: ...

class InMemoryExecutionReceiptStore:
    """Process-local receipt journal; not durable and not a signed attestation."""
    def __init__(self) -> None:
        self._items: list[ToolExecutionReceipt] = []
        self._lock = RLock()

    def append(self, receipt: ToolExecutionReceipt) -> ToolExecutionReceipt:
        if not isinstance(receipt, ToolExecutionReceipt):
            raise TypeError("receipt must be a ToolExecutionReceipt")
        if receipt.origin_verified or receipt.outcome != "succeeded":
            raise ValueError("only unverified successful execution receipts are accepted")
        if receipt.digest != receipt.canonical_digest():
            raise ValueError("execution receipt digest mismatch")
        with self._lock:
            self._items.append(receipt)
        return receipt

    def list_for_task(self, task_id: str, *, principal_id: str) -> tuple[ToolExecutionReceipt, ...]:
        if not task_id.strip() or not principal_id.strip():
            raise ValueError("task_id and principal_id are required")
        with self._lock:
            return tuple(x for x in self._items
                         if x.task_id == task_id and x.principal_id == principal_id)

    def verify(self) -> bool:
        with self._lock:
            return all(not x.origin_verified and x.digest == x.canonical_digest()
                       for x in self._items)

def build_execution_receipt(*, invocation: Any, registered_tool: Any,
                            result: Any, started_at: datetime,
                            completed_at: datetime) -> ToolExecutionReceipt:
    """Build only after the guarded executor returns a successful result."""
    for name in ("task_id", "principal_id"):
        value = getattr(invocation, name, None)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"receipt-enabled invocation requires {name}")
    output = _output_bytes(result)
    from core.agent_runtime.trust import manifest_digest
    manifest = registered_tool.manifest
    candidate = ToolExecutionReceipt(
        receipt_id=str(uuid4()), task_id=invocation.task_id,
        principal_id=invocation.principal_id, agent_id=invocation.agent_id,
        agent_manifest_digest=manifest_digest(invocation.agent_manifest),
        tool_id=manifest.tool_id, tool_version=manifest.version,
        tool_handler_digest=manifest.handler_digest, action=invocation.action,
        resource=invocation.resource, started_at=started_at, completed_at=completed_at,
        output_sha256=sha256(output).hexdigest(), output_bytes=len(output),
    )
    values = {name: getattr(candidate, name) for name in candidate.__dataclass_fields__
              if name != "digest"}
    return ToolExecutionReceipt(**values, digest=candidate.canonical_digest())
