"""Materialize safe in-bundle file symlinks for regular-file integrity manifests.

The installed runtime keeps every original pathname, but replaces file symlinks
with independent regular-file copies. Directory symlinks are rejected because
following them during packaging would make the inventory ambiguous.
"""
from __future__ import annotations

import argparse
import os
import shutil
import stat
import tempfile
from pathlib import Path


def normalize_runtime_symlinks(root: Path) -> int:
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("runtime root must be a directory")

    links = sorted(
        (path for path in root.rglob("*") if path.is_symlink()),
        key=lambda path: path.as_posix(),
    )
    normalized = 0
    for link in links:
        raw_target = os.readlink(link)
        if os.path.isabs(raw_target):
            raise ValueError(f"absolute runtime symlink is not portable: {link.relative_to(root)}")
        try:
            resolved = link.resolve(strict=True)
            resolved.relative_to(root)
        except (OSError, RuntimeError, ValueError):
            raise ValueError(f"runtime symlink escapes bundle or is unresolved: {link.relative_to(root)}") from None
        info = resolved.stat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"runtime directory/special-file symlink is unsupported: {link.relative_to(root)}")

        fd, temporary_name = tempfile.mkstemp(prefix=".axyron-runtime-link-", dir=link.parent)
        os.close(fd)
        temporary = Path(temporary_name)
        try:
            shutil.copyfile(resolved, temporary, follow_symlinks=False)
            os.chmod(temporary, stat.S_IMODE(info.st_mode))
            os.replace(temporary, link)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
        normalized += 1
    return normalized


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("runtime_root", type=Path)
    args = parser.parse_args()
    count = normalize_runtime_symlinks(args.runtime_root)
    print(f"Materialized {count} safe in-bundle runtime file symlink(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
