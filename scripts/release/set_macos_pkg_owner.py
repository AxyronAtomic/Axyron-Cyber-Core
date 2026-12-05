#!/usr/bin/env python3
"""Assign a staged per-user macOS PKG tree to its resolved console account."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import pwd
import stat


def assign_owner(prefix: Path, username: str) -> None:
    account = pwd.getpwnam(username)
    home = Path(account.pw_dir).resolve(strict=True)
    expected = home / "Library" / "Application Support" / "Axyron-Core"
    if prefix != expected or not prefix.is_absolute():
        raise ValueError("PKG ownership target must be the named user's managed Application Support directory")
    cursor = home
    for component in ("Library", "Application Support", "Axyron-Core"):
        cursor = cursor / component
        if cursor.exists() or cursor.is_symlink():
            info = cursor.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise ValueError(f"PKG ownership path contains an unsafe component: {cursor}")
    if prefix.is_symlink() or not prefix.is_dir() or prefix.resolve(strict=True) != expected:
        raise ValueError("PKG ownership target must be a real directory beneath the named user's home")
    device = prefix.lstat().st_dev
    system_roots = (Path("/System/Library"), Path("/usr/lib"), Path("/Library/Apple/System/Library"))
    paths = [prefix]
    for current, directories, files in os.walk(prefix, topdown=True, followlinks=False):
        current_path = Path(current)
        if current_path.lstat().st_dev != device:
            raise ValueError(f"PKG ownership tree crosses a mounted filesystem: {current_path}")
        retained = []
        for name in directories:
            child = current_path / name
            info = child.lstat()
            if stat.S_ISLNK(info.st_mode):
                resolved = child.resolve(strict=True)
                if not (resolved.is_relative_to(prefix) or any(resolved == root or root in resolved.parents for root in system_roots)):
                    raise ValueError(f"PKG ownership symlink escapes approved roots: {child}")
                paths.append(child)
            elif stat.S_ISDIR(info.st_mode):
                if info.st_dev != device:
                    raise ValueError(f"PKG ownership tree crosses a mounted filesystem: {child}")
                paths.append(child)
                retained.append(name)
            else:
                raise ValueError(f"PKG ownership tree contains a non-directory entry: {child}")
        directories[:] = retained
        for name in files:
            child = current_path / name
            info = child.lstat()
            if stat.S_ISLNK(info.st_mode):
                resolved = child.resolve(strict=True)
                if not (resolved.is_relative_to(prefix) or any(resolved == root or root in resolved.parents for root in system_roots)):
                    raise ValueError(f"PKG ownership symlink escapes approved roots: {child}")
            elif not stat.S_ISREG(info.st_mode):
                raise ValueError(f"PKG ownership tree contains a special file: {child}")
            paths.append(child)
    for path in paths:
        os.chown(path, account.pw_uid, account.pw_gid, follow_symlinks=False)
    print(f"Assigned {len(paths)} managed PKG entries to {username} ({account.pw_uid}:{account.pw_gid})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--username", required=True)
    args = parser.parse_args()
    assign_owner(args.prefix, args.username)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
