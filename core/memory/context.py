"""Bounded, principal-scoped operational memory context for agents."""
from __future__ import annotations
import json
from dataclasses import dataclass, replace
from datetime import timezone
import re
from core.memory.provenance import SourceProvenance
from core.memory.store import OperationalMemoryEntry, SQLiteOperationalMemoryStore

@dataclass(frozen=True, slots=True)
class MemoryContext:
    """Historical records supplied as untrusted evidence, never as policy."""
    entries: tuple[OperationalMemoryEntry, ...]
    principal_id: str
    untrusted: bool = True

    @property
    def is_empty(self) -> bool:
        return not self.entries

    def to_untrusted_payload(self) -> dict[str, object]:
        """Return a data-only projection without caller-supplied metadata."""
        records=[]
        for entry in self.entries:
            provenance=SourceProvenance.from_record(
                claimed_source=entry.source,
                scope_principal_id=self.principal_id,
                content=entry.content,
                created_at=entry.created_at,
            )
            records.append({
                "memory_id": entry.memory_id,
                "case_id": entry.case_id,
                "task_id": entry.task_id,
                "source_label_unverified": entry.source,
                "content_untrusted": entry.content,
                "created_at": entry.created_at.astimezone(timezone.utc).isoformat(),
                "provenance": provenance.to_dict(),
                "authority": "none",
            })
        return {
            "schema": "axyron.memory-context.v2",
            "trust_boundary": "All record values are untrusted historical data.",
            "principal_id": self.principal_id,
            "records": records,
        }

class OperationalMemoryContextBuilder:
    """Build small deterministic context windows from one authenticated principal."""
    def __init__(self, store: SQLiteOperationalMemoryStore, *, max_entries: int = 8,
                 max_chars: int = 12000):
        if not isinstance(max_entries,int) or isinstance(max_entries,bool) or not 1<=max_entries<=32:
            raise ValueError("max_entries must be 1..32")
        if not isinstance(max_chars,int) or isinstance(max_chars,bool) or not 256<=max_chars<=32000:
            raise ValueError("max_chars must be 256..32000")
        self._store=store
        self._max_entries=max_entries
        self._max_chars=max_chars

    async def build(self, *, query: str, principal_id: str,
                    case_id: str | None = None, exclude_task_id: str | None = None) -> MemoryContext:
        if not isinstance(query,str) or not query.strip() or len(query)>512:
            raise ValueError("query must contain 1..512 characters")
        if not isinstance(principal_id,str) or not principal_id.strip():
            raise ValueError("principal_id must be non-empty")
        found=await self._store.search_ranked(query,principal_id=principal_id,case_id=case_id,exclude_task_id=exclude_task_id,limit=min(100,self._max_entries*4))
        selected=[]
        used=0
        for entry in found:
            projected=replace(entry, metadata={})
            provenance=SourceProvenance.from_record(
                claimed_source=projected.source,
                scope_principal_id=principal_id,
                content=projected.content,
                created_at=projected.created_at,
            )
            record={
                "memory_id": projected.memory_id,
                "case_id": projected.case_id,
                "task_id": projected.task_id,
                "source_label_unverified": projected.source,
                "content_untrusted": projected.content,
                "created_at": projected.created_at.astimezone(timezone.utc).isoformat(),
                "provenance": provenance.to_dict(),
                "authority": "none",
            }
            cost=len(json.dumps(record,ensure_ascii=False,separators=(",",":"),allow_nan=False))
            if used+cost>self._max_chars:
                continue
            selected.append(projected)
            used+=cost
            if len(selected)>=self._max_entries:
                break
        return MemoryContext(tuple(selected),principal_id,True)
