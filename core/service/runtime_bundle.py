"""Runtime bundling baseline: validates Python/runtime constraints for installers."""
from __future__ import annotations

import platform, sys
from dataclasses import dataclass


@dataclass(frozen=True)
class RuntimeCheck:
    ok: bool
    python_version: str
    platform: str
    issues: tuple[str, ...]


def check_runtime(*, min_python: tuple[int, int] = (3, 12)) -> RuntimeCheck:
    issues = []
    if sys.version_info[:2] < min_python:
        issues.append(f"python>={min_python[0]}.{min_python[1]} required")
    py = ".".join(map(str, sys.version_info[:3]))
    return RuntimeCheck(ok=not issues, python_version=py, platform=platform.platform(), issues=tuple(issues))
