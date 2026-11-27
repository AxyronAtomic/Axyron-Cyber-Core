"""Fail-closed OS isolation enforcement boundary.

This module deliberately separates policy from process launching. Linux cgroup-v2
limits are enforced when a trusted delegated cgroup root is configured and the
required controllers/files are available. Other platforms refuse enforcement
rather than silently degrading to accounting-only behavior. Seccomp and
filesystem/network policy are represented as explicit requirements so a caller
cannot claim a sandbox merely because a process started.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import platform
import re
from typing import Mapping


class IsolationUnavailable(RuntimeError):
    """Raised when the requested isolation cannot be enforced."""


@dataclass(frozen=True, slots=True)
class IsolationPolicy:
    cpu_quota_us: int = 100_000
    cpu_period_us: int = 100_000
    memory_max_bytes: int = 256 * 1024 * 1024
    pids_max: int = 64
    require_seccomp: bool = True
    require_private_filesystem: bool = True
    require_network_policy: bool = True

    def __post_init__(self) -> None:
        if self.cpu_quota_us < 1 or self.cpu_period_us < 1:
            raise ValueError("CPU quota/period must be positive")
        if self.memory_max_bytes < 4096 or self.pids_max < 1:
            raise ValueError("memory_max_bytes/pids_max are invalid")


@dataclass(frozen=True, slots=True)
class IsolationHandle:
    agent_id: str
    cgroup_path: Path
    policy: IsolationPolicy


class IsolationEnforcer:
    """Platform boundary; unsupported enforcement is always an error."""

    def prepare(self, agent_id: str, policy: IsolationPolicy) -> IsolationHandle:
        raise NotImplementedError

    def release(self, handle: IsolationHandle, *, kill: bool = True) -> None:
        raise NotImplementedError


class LinuxCgroupV2Enforcer(IsolationEnforcer):
    """Enforces CPU, memory and PID ceilings inside a delegated cgroup root.

    The root must already be delegated to the unprivileged service account.
    This class never modifies global cgroup controller configuration.
    """

    _NAME = re.compile(r"[^A-Za-z0-9_.-]+")

    def __init__(self, delegated_root: str | Path = "/sys/fs/cgroup/axyronsandbox") -> None:
        if platform.system() != "Linux":
            raise IsolationUnavailable("Linux cgroup-v2 enforcement requested on non-Linux host")
        self.root = Path(delegated_root)

    def _require(self, path: Path) -> None:
        if not path.is_file():
            raise IsolationUnavailable(f"required cgroup control is unavailable: {path}")

    def prepare(self, agent_id: str, policy: IsolationPolicy) -> IsolationHandle:
        if not agent_id or not agent_id.strip():
            raise ValueError("agent_id must be non-empty")
        if not self.root.is_dir():
            raise IsolationUnavailable(f"delegated cgroup root is unavailable: {self.root}")
        controllers = self.root / "cgroup.controllers"
        try:
            controllers_text = controllers.read_text(encoding="ascii").strip()
        except OSError as exc:
            raise IsolationUnavailable(f"required cgroup control is unavailable: {controllers}") from exc
        if controllers_text == "":
            raise IsolationUnavailable("cgroup-v2 controllers are unavailable")
        for name in ("cpu.max", "memory.max", "pids.max", "cgroup.kill"):
            self._require(self.root / name)
        safe = self._NAME.sub("_", agent_id)[:80]
        path = self.root / f"agent-{safe}-{os.getpid()}"
        try:
            path.mkdir(mode=0o700)
            (path / "cpu.max").write_text(
                f"{policy.cpu_quota_us} {policy.cpu_period_us}\n", encoding="ascii"
            )
            (path / "memory.max").write_text(f"{policy.memory_max_bytes}\n", encoding="ascii")
            (path / "pids.max").write_text(f"{policy.pids_max}\n", encoding="ascii")
            for name, expected in (
                ("cpu.max", f"{policy.cpu_quota_us} {policy.cpu_period_us}"),
                ("memory.max", str(policy.memory_max_bytes)),
                ("pids.max", str(policy.pids_max)),
            ):
                actual = (path / name).read_text(encoding="ascii").strip()
                if actual != expected:
                    raise IsolationUnavailable(f"cgroup limit read-back mismatch: {name}")
            if policy.require_seccomp or policy.require_private_filesystem or policy.require_network_policy:
                raise IsolationUnavailable(
                    "requested seccomp/filesystem/network enforcement requires the delegated "
                    "sandbox pre-exec boundary; cgroup limits alone are insufficient"
                )
            return IsolationHandle(agent_id, path, policy)
        except Exception:
            try:
                (path / "cgroup.kill").write_text("1\n", encoding="ascii")
            except Exception:
                pass
            try:
                path.rmdir()
            except Exception:
                pass
            raise

    def release(self, handle: IsolationHandle, *, kill: bool = True) -> None:
        if handle.cgroup_path.parent != self.root:
            raise IsolationUnavailable("cgroup handle escaped delegated root")
        if kill:
            (handle.cgroup_path / "cgroup.kill").write_text("1\n", encoding="ascii")
        populated = (handle.cgroup_path / "cgroup.events").read_text(encoding="ascii")
        if "populated 1" in populated:
            raise IsolationUnavailable("cgroup remains populated; refusing cleanup")
        handle.cgroup_path.rmdir()


class FailClosedIsolationEnforcer(IsolationEnforcer):
    """Default for hosts where production isolation is not proven."""

    def prepare(self, agent_id: str, policy: IsolationPolicy) -> IsolationHandle:
        raise IsolationUnavailable(
            f"production isolation is unavailable for agent {agent_id!r}; "
            "refusing to run without enforcement"
        )

    def release(self, handle: IsolationHandle, *, kill: bool = True) -> None:
        raise IsolationUnavailable("no production isolation handle is available")


def default_isolation_enforcer() -> IsolationEnforcer:
    if platform.system() == "Linux":
        return LinuxCgroupV2Enforcer()
    return FailClosedIsolationEnforcer()
