"""Safe removal planning for application-managed data.

Deletion is logical filesystem deletion, not guaranteed physical sanitization.
Flash storage, snapshots, copy-on-write filesystems and backups prevent a
portable secure-erase guarantee; callers must never label unlink/rmtree as
secure erase.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil


@dataclass(frozen=True)
class UninstallPlan:
    preserve_data: bool
    targets: tuple[Path, ...]
    managed_root: Path | None = None
    secure_erase: bool = False

    def execute(self) -> dict[str, list[str]]:
        if self.secure_erase:
            raise NotImplementedError(
                "secure erase cannot be guaranteed by portable filesystem deletion; "
                "use OS/vendor sanitization procedures"
            )

        removed: list[str] = []
        preserved: list[str] = []
        root = self.managed_root
        if not self.preserve_data:
            if root is None:
                raise ValueError("managed_root is required before destructive uninstall")
            root = Path(root).expanduser()
            if root.is_symlink() or not root.is_absolute():
                raise ValueError("managed_root must be an absolute, non-symlink path")
            root = root.resolve(strict=True)
            if not root.is_dir() or root == Path(root.anchor):
                raise ValueError("managed_root must be an existing application data directory")

        for raw_target in self.targets:
            target = Path(raw_target).expanduser()
            if not target.is_absolute():
                raise ValueError("uninstall targets must be absolute paths")
            if target.is_symlink():
                raise ValueError(f"refusing symlink uninstall target: {target}")
            if self.preserve_data:
                if target.exists():
                    preserved.append(str(target))
                continue

            # Resolve the parent, not the target: a missing target is allowed,
            # but every existing ancestor must remain inside the managed root.
            parent = target.parent.resolve(strict=True)
            candidate = parent / target.name
            if candidate == root or root not in candidate.parents:
                raise ValueError(f"target is outside managed_root: {target}")
            cursor = parent
            while cursor != root:
                if cursor.is_symlink():
                    raise ValueError(f"symlink ancestor in uninstall path: {cursor}")
                cursor = cursor.parent
            if target.is_symlink():
                raise ValueError(f"refusing symlink uninstall target: {target}")
            if not target.exists():
                continue
            if target.is_dir():
                shutil.rmtree(target)
            else:
                target.unlink()
            removed.append(str(target))

        return {"removed": removed, "preserved": preserved}
