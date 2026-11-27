"""Source provenance for operational memory; untrusted labels never become authority."""
from __future__ import annotations
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import hashlib


@dataclass(frozen=True)
class SourceProvenance:
    claimed_source: str
    scope_principal_id: str
    content_sha256: str
    created_at: str
    verified: bool = False
    verification_note: str = "unverified_claim"

    @staticmethod
    def from_record(*, claimed_source: str, scope_principal_id: str, content: str, created_at: datetime) -> "SourceProvenance":
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        digest = hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()
        return SourceProvenance(
            claimed_source=str(claimed_source)[:256],
            scope_principal_id=str(scope_principal_id),
            content_sha256=digest,
            created_at=created_at.astimezone(timezone.utc).isoformat(),
            verified=False,
            verification_note="unverified_claim",
        )

    def to_dict(self) -> dict:
        return asdict(self)
