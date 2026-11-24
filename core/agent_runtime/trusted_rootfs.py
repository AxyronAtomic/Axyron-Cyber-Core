"""Fail-closed structural validation for a supervisor-owned Linux rootfs.

This validator establishes filesystem ownership/permission invariants before the
rootfs is handed to the native namespace launcher. It is intentionally not a
cryptographic provenance system: callers still need a trusted source/build
pipeline for the rootfs contents.
"""
from __future__ import annotations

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
    """Validate a private rootfs tree without following untrusted directory links.

    Directories and regular files must be supervisor-owned and non-writable by
    group/other. Symlinks are allowed only when they resolve to an existing
    entry inside the rootfs. Device nodes, sockets and FIFOs are rejected.
    """
    requested = Path(rootfs).expanduser()
    if requested.is_symlink():
        raise TrustedRootfsError("trusted rootfs must not be a symbolic link")
    root = requested.resolve(strict=True)
    uid = os.geteuid() if supervisor_uid is None else supervisor_uid
    if uid <= 0:
        raise PermissionError("trusted rootfs validation requires a privileged supervisor")

    root_meta = root.stat(follow_symlinks=False)
    root_device = root_meta.st_dev
    if not stat.S_ISDIR(root_meta.st_mode):
        raise TrustedRootfsError("trusted rootfs must be a directory")
    _check_metadata(root, root_meta, uid)

    pending = [root]
    seen: set[tuple[int, int]] = set()
    while pending:
        directory = pending.pop()
        for entry in os.scandir(directory):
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
