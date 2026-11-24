"""Explicit, non-authoritative provenance metadata for memory projections."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone

@dataclass(frozen=True, slots=True)
class SourceProvenance:
    """A content-integrity snapshot, not proof that a claimed source is authentic."""
    claimed_source: str
    scope_principal_id: str
    content_sha256: str
    captured_at: str
    origin_verified: bool = False
    digest_scope: str = "retrieval_snapshot"

    @classmethod
    def from_record(cls, *, claimed_source: str, scope_principal_id: str,
                    content: str, created_at: datetime) -> "SourceProvenance":
        for name, value in (("claimed_source", claimed_source),
                            ("scope_principal_id", scope_principal_id)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(content, str):
            raise TypeError("content must be a string")
        if not isinstance(created_at, datetime) or created_at.tzinfo is None:
            raise ValueError("created_at must be timezone-aware")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return cls(
            claimed_source=claimed_source,
            scope_principal_id=scope_principal_id,
            content_sha256=digest,
            captured_at=datetime.now(timezone.utc).isoformat(),
        )

    def verifies_content(self, content: str) -> bool:
        """Check snapshot equality only; this does not authenticate origin."""
        if not isinstance(content, str):
            return False
        return hashlib.sha256(content.encode("utf-8")).hexdigest() == self.content_sha256

    def to_dict(self) -> dict[str, object]:
        return {
            "claimed_source_unverified": self.claimed_source,
            "scope_principal_id": self.scope_principal_id,
            "content_sha256": self.content_sha256,
            "digest_scope": self.digest_scope,
            "captured_at": self.captured_at,
            "origin_verified": False,
            "authority": "none",
        }
