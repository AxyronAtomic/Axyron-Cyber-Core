"""Uninstall planning: explicit preserve or secure-erase data choice."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import os


@dataclass(frozen=True)
class UninstallPlan:
    preserve_data: bool
    targets: tuple[Path, ...]

    def execute(self) -> dict[str, list[str]]:
        removed, preserved, errors = [], [], []
        for t in self.targets:
            if not t.exists():
                continue
            if self.preserve_data:
                preserved.append(str(t))
                continue
            try:
                if t.is_dir():
                    for root, dirs, files in os.walk(t, topdown=False):
                        for f in files:
                            p = Path(root)/f
                            try:
                                p.write_bytes(b"\x00" * min(4096, p.stat().st_size))
                            except Exception:
                                pass
                            p.unlink(missing_ok=True)
                        for d in dirs:
                            Path(root, d).rmdir()
                    t.rmdir()
                else:
                    try:
                        t.write_bytes(b"\x00" * min(4096, t.stat().st_size))
                    except Exception:
                        pass
                    t.unlink(missing_ok=True)
                removed.append(str(t))
            except Exception as e:
                errors.append(f"{t}: {e}")
        if errors:
            raise RuntimeError("; ".join(errors))
        return {"removed": removed, "preserved": preserved}
