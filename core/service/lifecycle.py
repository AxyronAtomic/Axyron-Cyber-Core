"""Local release activation with signature checks and atomic pointer switching.

This stores verified artifacts only; it deliberately does not execute or extract
packages. The caller must provide an independently provisioned publisher key.
"""
from __future__ import annotations

import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Callable

from core.service.update import read_manifest

_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")


@dataclass(frozen=True)
class LifecyclePaths:
    root: Path

    @property
    def releases(self) -> Path:
        return self.root / "releases"

    @property
    def current(self) -> Path:
        return self.root / "current"

    @property
    def previous(self) -> Path:
        return self.root / "previous"


def _replace_symlink(link: Path, target: Path) -> None:
    """Atomically replace a pointer without following an existing symlink."""
    temp_link = link.with_name(f".{link.name}.{os.getpid()}.tmp")
    try:
        temp_link.unlink(missing_ok=True)
        temp_link.symlink_to(target)
        os.replace(temp_link, link)
    finally:
        temp_link.unlink(missing_ok=True)


def install_release(
    manifest_path: str | Path,
    artifact_path: str | Path,
    *,
    root: str | Path,
    trusted_public_key: bytes | str,
) -> Path:
    """Stage a publisher-authenticated artifact and atomically activate its directory.

    The trusted key is mandatory. Existing release directories are never
    overwritten, and current/previous pointers are changed only after all
    metadata and artifact checks pass.
    """
    manifest_file = Path(manifest_path)
    artifact_file = Path(artifact_path)
    manifest = read_manifest(manifest_file)
    if not manifest.verify_signature(trusted_public_key):
        raise ValueError("release publisher signature is missing or invalid")
    if not manifest.verify_sha256(artifact_file):
        raise ValueError("release artifact path or sha256 mismatch")
    if not _VERSION_RE.fullmatch(manifest.version) or manifest.version in {".", ".."}:
        raise ValueError("release version is not a safe directory name")
    if not artifact_file.is_file() or artifact_file.is_symlink():
        raise ValueError("release artifact must be a regular, non-symlink file")

    requested_root = Path(root).expanduser()
    if requested_root.is_symlink():
        raise ValueError("release root must not be a symlink")
    root_path = requested_root.resolve()
    root_path.mkdir(parents=True, exist_ok=True)
    releases_path = root_path / "releases"
    if releases_path.is_symlink():
        raise ValueError("managed releases directory must not be a symlink")
    paths = LifecyclePaths(root_path)
    paths.releases.mkdir(parents=True, exist_ok=True)
    target = paths.releases / manifest.version
    if target.exists() or target.is_symlink():
        raise FileExistsError(f"release {manifest.version} already exists; refusing to overwrite")

    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=paths.releases))
    try:
        declared_artifact = manifest.artifact_for_path(artifact_file)
        if declared_artifact is None:
            raise ValueError("artifact path does not uniquely match the signed manifest")
        staged_artifact = staging / declared_artifact.artifact
        staged_artifact.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(artifact_file, staged_artifact)
        shutil.copy2(manifest_file, staging / "manifest.json")
        # Ensure staged bytes still match what was authenticated before switching.
        if not manifest.verify_sha256(staged_artifact):
            raise ValueError("staged release artifact failed sha256 re-verification")
        os.replace(staging, target)

        if paths.current.is_symlink():
            old_current = paths.current.resolve(strict=True)
            if old_current.parent != paths.releases.resolve():
                raise RuntimeError("current release pointer resolves outside managed releases")
            _replace_symlink(paths.previous, old_current)
        elif paths.current.exists():
            raise RuntimeError("current release path exists but is not a managed symlink")

        _replace_symlink(paths.current, target)
        return target
    except Exception:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise


def rollback_release(*, root: str | Path) -> Path:
    """Atomically switch current to the previous managed release."""
    requested_root = Path(root).expanduser()
    if requested_root.is_symlink():
        raise ValueError("release root must not be a symlink")
    root_path = requested_root.resolve()
    if root_path.exists() and not root_path.is_dir():
        raise ValueError("release root must be a directory")
    paths = LifecyclePaths(root_path)
    if not paths.previous.is_symlink():
        raise RuntimeError("no previous managed release")
    previous = paths.previous.resolve(strict=True)
    if previous.parent != paths.releases.resolve() or not previous.is_dir():
        raise RuntimeError("previous release pointer is outside managed releases")
    if paths.current.exists() and not paths.current.is_symlink():
        raise RuntimeError("current release path exists but is not a managed symlink")
    current = paths.current.resolve(strict=True) if paths.current.is_symlink() else None
    if current is not None:
        if current.parent != paths.releases.resolve() or not current.is_dir():
            raise RuntimeError("current release pointer is outside managed releases")
        _replace_symlink(paths.previous, current)
    _replace_symlink(paths.current, previous)
    return previous


def _restore_after_failed_upgrade(paths: LifecyclePaths, *, failed_release: Path) -> Path:
    """Restore the previous release only while current still points at this failed activation."""
    if not paths.previous.is_symlink():
        raise RuntimeError("previous release pointer is missing during automatic rollback")
    previous = paths.previous.resolve(strict=True)
    if previous.parent != paths.releases.resolve() or not previous.is_dir():
        raise RuntimeError("previous release pointer is outside managed releases")
    if paths.current.exists() and not paths.current.is_symlink():
        raise RuntimeError("current release path exists but is not a managed symlink")
    if not paths.current.is_symlink() or paths.current.resolve(strict=True) != failed_release:
        raise RuntimeError("current release pointer changed during failed upgrade; refusing automatic rollback")
    _replace_symlink(paths.current, previous)
    paths.previous.unlink(missing_ok=True)
    return previous


def upgrade_release_with_health_check(
    manifest_path: str | Path,
    artifact_path: str | Path,
    *,
    root: str | Path,
    trusted_public_key: bytes | str,
    restart_service: Callable[[], None],
    health_check: Callable[[], bool],
) -> Path:
    """Activate a verified release, restart it, and restore/restart the prior version on failure.

    The host must inject a service-manager callback that synchronously requests
    a restart and a separate bounded health check against the running app.
    This module does not guess OS-specific service commands or health endpoints.
    """
    requested_root = Path(root).expanduser()
    if requested_root.is_symlink():
        raise ValueError("release root must not be a symlink")
    root_path = requested_root.resolve()
    if root_path.exists() and not root_path.is_dir():
        raise ValueError("release root must be a directory")
    paths = LifecyclePaths(root_path)
    if not paths.current.is_symlink():
        raise RuntimeError("safe upgrade requires an existing managed current release")
    current = paths.current.resolve(strict=True)
    if current.parent != paths.releases.resolve() or not current.is_dir():
        raise RuntimeError("current release pointer is outside managed releases")

    activated = install_release(
        manifest_path,
        artifact_path,
        root=paths.root,
        trusted_public_key=trusted_public_key,
    )
    try:
        restart_service()
        if health_check() is not True:
            raise RuntimeError("new release failed health check")
    except Exception as upgrade_error:
        try:
            restored = _restore_after_failed_upgrade(paths, failed_release=activated)
            restart_service()
            if health_check() is not True:
                raise RuntimeError(f"restored release is not healthy: {restored}")
        except Exception as rollback_error:
            raise RuntimeError(
                "upgrade failed and automatic rollback/restart was not confirmed; "
                "operator intervention is required"
            ) from rollback_error
        raise RuntimeError(
            "new release failed; previous release pointer restored and restart requested"
        ) from upgrade_error
    return activated
