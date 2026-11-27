"""Local lifecycle helpers for update/rollback/uninstall using filesystem switches."""
from __future__ import annotations
import json, shutil, os
from dataclasses import dataclass
from pathlib import Path
from core.service.update import read_manifest


@dataclass(frozen=True)
class LifecyclePaths:
    root: Path

    @property
    def releases(self) -> Path: return self.root / "releases"
    @property
    def current(self) -> Path: return self.root / "current"
    @property
    def previous(self) -> Path: return self.root / "previous"


def install_release(manifest_path: str | Path, artifact_path: str | Path, *, root: str | Path) -> Path:
    m = read_manifest(manifest_path)
    if not m.verify_sha256(artifact_path):
        raise ValueError("release sha256 mismatch")
    lp = LifecyclePaths(Path(root))
    lp.releases.mkdir(parents=True, exist_ok=True)
    target = lp.releases / m.version
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    shutil.copy2(artifact_path, target / Path(artifact_path).name)
    (target / "manifest.json").write_text(Path(manifest_path).read_text(encoding="utf-8"), encoding="utf-8")
    if lp.current.exists() or lp.current.is_symlink():
        prev_target = lp.current.resolve() if lp.current.exists() else None
        if lp.previous.exists() or lp.previous.is_symlink():
            lp.previous.unlink()
        if prev_target is not None:
            lp.previous.symlink_to(prev_target)
        lp.current.unlink()
    lp.current.symlink_to(target)
    return target


def rollback_release(*, root: str | Path) -> Path:
    lp = LifecyclePaths(Path(root))
    if not lp.previous.exists():
        raise RuntimeError("no previous release")
    prev = lp.previous.resolve()
    if lp.current.exists() or lp.current.is_symlink():
        lp.current.unlink()
    lp.current.symlink_to(prev)
    return prev
