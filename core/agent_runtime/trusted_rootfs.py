"""Fail-closed structural and provenance validation for a supervisor-owned Linux rootfs.

Structural validation establishes ownership/permission invariants. Optional
content hashing lets a production launcher pin the exact rootfs tree it was
reviewed against.
"""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path


class TrustedRootfsError(PermissionError):
    """The supplied rootfs violates a trust boundary invariant."""


def _check_metadata(path: Path, metadata: os.stat_result, root_uid: int) -> None:
    if metadata.st_uid != root_uid:
        raise TrustedRootfsError(f"rootfs entry is not owned by supervisor: {path}")
    if metadata.st_mode & 0o022:
        raise TrustedRootfsError(f"rootfs entry is group/other writable: {path}")


def validate_trusted_rootfs(rootfs: str | Path, *, supervisor_uid: int | None = None) -> Path:
    """Validate a private rootfs tree without following untrusted directory links."""
    requested = Path(rootfs).expanduser()
    if requested.is_symlink():
        raise TrustedRootfsError("trusted rootfs must not be a symbolic link")
    root = requested.resolve(strict=True)
    uid = os.geteuid() if supervisor_uid is None else supervisor_uid
    if not isinstance(uid, int) or isinstance(uid, bool) or uid < 0:
        raise ValueError("supervisor_uid must be a non-negative integer")

    root_meta = root.stat(follow_symlinks=False)
    root_device = root_meta.st_dev
    if not stat.S_ISDIR(root_meta.st_mode):
        raise TrustedRootfsError("trusted rootfs must be a directory")
    _check_metadata(root, root_meta, uid)

    pending = [root]
    seen: set[tuple[int, int]] = set()
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as iterator:
            for entry in iterator:
                entry_path = Path(entry.path)
                metadata = entry.stat(follow_symlinks=False)
                mode = metadata.st_mode
                if stat.S_ISLNK(mode):
                    try:
                        resolved = entry_path.resolve(strict=True)
                        resolved.relative_to(root)
                    except (OSError, ValueError) as exc:
                        raise TrustedRootfsError(
                            f"rootfs symlink escapes or cannot be resolved: {entry_path}"
                        ) from exc
                    target_meta = resolved.stat(follow_symlinks=False)
                    if target_meta.st_dev != root_device:
                        raise TrustedRootfsError(
                            f"rootfs symlink crosses a filesystem boundary: {entry_path}"
                        )
                    _check_metadata(resolved, target_meta, uid)
                    continue

                _check_metadata(entry_path, metadata, uid)
                if metadata.st_dev != root_device:
                    raise TrustedRootfsError(
                        f"rootfs contains a nested mount/filesystem boundary: {entry_path}"
                    )
                if stat.S_ISDIR(mode):
                    key = (metadata.st_dev, metadata.st_ino)
                    if key in seen:
                        continue
                    seen.add(key)
                    pending.append(entry_path)
                elif not stat.S_ISREG(mode):
                    raise TrustedRootfsError(
                        f"rootfs contains unsupported special file: {entry_path}"
                    )
    return root


def fingerprint_trusted_rootfs(rootfs: str | Path, *, supervisor_uid: int | None = None) -> str:
    """Return a deterministic SHA-256 fingerprint after structural validation."""
    root = validate_trusted_rootfs(rootfs, supervisor_uid=supervisor_uid)
    digest = hashlib.sha256()
    entries = sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix())
    for entry in entries:
        relative = entry.relative_to(root).as_posix().encode("utf-8")
        metadata = entry.lstat()
        mode = stat.S_IMODE(metadata.st_mode)
        if stat.S_ISLNK(metadata.st_mode):
            digest.update(b"L\0" + relative + b"\0" + str(mode).encode() + b"\0")
            digest.update(os.readlink(entry).encode("utf-8") + b"\0")
        elif stat.S_ISDIR(metadata.st_mode):
            digest.update(b"D\0" + relative + b"\0" + str(mode).encode() + b"\0")
        elif stat.S_ISREG(metadata.st_mode):
            digest.update(b"F\0" + relative + b"\0" + str(mode).encode() + b"\0")
            with entry.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
        else:
            raise TrustedRootfsError(f"rootfs contains unsupported special file: {entry}")
    return digest.hexdigest()
