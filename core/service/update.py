"""Minimal update/rollback state manifest. No download/install execution here."""
from __future__ import annotations

import json, hashlib
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass(frozen=True)
class ReleaseManifest:
    version: str
    artifact: str
    sha256: str
    signature: str | None = None

    def verify_sha256(self, path: str | Path) -> bool:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest() == self.sha256


def write_manifest(path: str | Path, manifest: ReleaseManifest) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(asdict(manifest), indent=2, sort_keys=True), encoding="utf-8")
    return p


def read_manifest(path: str | Path) -> ReleaseManifest:
    obj = json.loads(Path(path).read_text(encoding="utf-8"))
    return ReleaseManifest(**obj)
