from __future__ import annotations
import json, hashlib
from datetime import datetime, timezone
from pathlib import Path
from core.data_curation.models import CuratedRecord, ApprovalState


def export_manifest(records: list[CuratedRecord], out_path: str | Path) -> Path:
    approved = [r for r in records if r.approval == ApprovalState.APPROVED]
    items = []
    for r in approved:
        items.append({
            "record_id": r.record_id, "category": r.category.value, "content_sha256": r.content_sha256,
            "source": r.source, "provenance": r.provenance, "license": r.license,
            "classification": r.classification, "tenant": r.tenant,
            "created_at": r.created_at.isoformat(), "labels": list(r.labels), "confidence": r.confidence,
        })
    manifest = {
        "schema": "axyron.curation-manifest.v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "count": len(items),
        "items": items,
    }
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return p
