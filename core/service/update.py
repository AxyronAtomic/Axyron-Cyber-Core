"""Minimal update/rollback state manifest. No download/install execution here."""
from __future__ import annotations

import json, hashlib
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass(frozen=True)
class ReleaseArtifact:
    artifact: str
    sha256: str
    signature: str | None = None


@dataclass(frozen=True)
class ReleaseManifest:
    version: str
    artifacts: tuple[ReleaseArtifact, ...]
    signature: str | None = None

    def verify_sha256(self, path: str | Path) -> bool:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        digest = h.hexdigest()
        name = Path(path).name
        for a in self.artifacts:
            if a.sha256 == digest and (a.artifact == name or Path(a.artifact).name == name):
                return True
        return False


def write_manifest(path: str | Path, manifest: ReleaseManifest) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    obj = {"version": manifest.version, "signature": manifest.signature, "artifacts": [asdict(a) for a in manifest.artifacts]}
    p.write_text(json.dumps(obj, indent=2, sort_keys=True), encoding="utf-8")
    return p


def read_manifest(path: str | Path) -> ReleaseManifest:
    obj = json.loads(Path(path).read_text(encoding="utf-8"))
    if "artifacts" in obj:
        arts = tuple(ReleaseArtifact(**a) for a in obj["artifacts"])
        return ReleaseManifest(version=obj["version"], artifacts=arts, signature=obj.get("signature"))
    # legacy single-artifact
    art = ReleaseArtifact(artifact=obj["artifact"], sha256=obj["sha256"], signature=obj.get("signature"))
    return ReleaseManifest(version=obj["version"], artifacts=(art,), signature=obj.get("signature"))
