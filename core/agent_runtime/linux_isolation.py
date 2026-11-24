"""Read-only, fail-closed host preflight for future Linux isolation enforcement."""
from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

REQUIRED_CGROUP_CONTROLLERS = frozenset({"cpu", "memory", "pids"})
REQUIRED_SECCOMP_ACTIONS = frozenset({"kill_process", "errno"})


@dataclass(frozen=True, slots=True)
class LinuxIsolationReadiness:
    is_linux: bool
    user_namespace_interface: bool
    mount_namespace_interface: bool
    pid_namespace_interface: bool
    network_namespace_interface: bool
    cgroup_v2_interface: bool
    cgroup_controllers: tuple[str, ...]
    cgroup_required_controllers: bool
    cgroup_delegation_writable: bool
    seccomp_interface: bool
    seccomp_required_actions: bool
    backend_enforced: bool = False

    @property
    def blockers(self) -> tuple[str, ...]:
        reasons: list[str] = []
        if not self.is_linux:
            reasons.append("Linux is required")
        for field, label in (
            ("user_namespace_interface", "user namespace interface unavailable"),
            ("mount_namespace_interface", "mount namespace interface unavailable"),
            ("pid_namespace_interface", "PID namespace interface unavailable"),
            ("network_namespace_interface", "network namespace interface unavailable"),
            ("cgroup_v2_interface", "cgroup v2 is not mounted or exposed"),
            ("cgroup_required_controllers", "required cgroup v2 controllers (cpu, memory, pids) unavailable"),
            ("cgroup_delegation_writable", "delegated cgroup directory is not writable or incomplete"),
            ("seccomp_interface", "seccomp interface unavailable"),
            ("seccomp_required_actions", "required seccomp actions (kill_process, errno) unavailable"),
        ):
            if not getattr(self, field):
                reasons.append(label)
        if not self.backend_enforced:
            reasons.append("no reviewed isolation enforcement backend is installed")
        return tuple(reasons)

    @property
    def ready(self) -> bool:
        return not self.blockers


class LinuxIsolationProbe:
    """Inspect procfs/sysfs and a pre-provisioned cgroup directory without mutation.

    A positive result is necessary but insufficient: it does not prove namespace
    creation, mount operations, cgroup writes or seccomp installation will work.
    """
    def __init__(
        self,
        root: str | Path = "/",
        *,
        cgroup_path: str = "/sys/fs/cgroup",
    ) -> None:
        self._root = Path(root)
        self._cgroup_path = cgroup_path

    def _path(self, path: str) -> Path:
        return self._root / path.lstrip("/")

    def _exists(self, path: str) -> bool:
        return self._path(path).exists()

    def _read(self, path: str) -> str:
        try:
            return self._path(path).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            return ""

    def _cgroup_directory_writable(self) -> bool:
        directory = self._path(self._cgroup_path)
        try:
            mode = directory.stat().st_mode
            return (
                stat.S_ISDIR(mode)
                and bool(mode & 0o222)
                and os.access(directory, os.W_OK)
                and (directory / "cgroup.procs").is_file()
                and (directory / "cgroup.subtree_control").is_file()
            )
        except OSError:
            return False

    def inspect(self, *, is_linux: bool | None = None) -> LinuxIsolationReadiness:
        linux = sys.platform == "linux" if is_linux is None else is_linux
        if not linux:
            return LinuxIsolationReadiness(
                False, False, False, False, False, False, (), False,
                False, False, False
            )

        ns = "/proc/self/ns"
        controllers = tuple(sorted(
            self._read(f"{self._cgroup_path}/cgroup.controllers").split()
        ))
        seccomp_actions = frozenset(
            self._read("/proc/sys/kernel/seccomp/actions_avail").split()
        )
        try:
            userns = int(self._read("/proc/sys/user/max_user_namespaces")) > 0
        except ValueError:
            userns = False
        if self._read("/proc/sys/kernel/unprivileged_userns_clone") == "0":
            userns = False

        cgroup_mounted = self._exists(
            f"{self._cgroup_path}/cgroup.controllers"
        )
        return LinuxIsolationReadiness(
            is_linux=True,
            user_namespace_interface=userns and self._exists(f"{ns}/user"),
            mount_namespace_interface=self._exists(f"{ns}/mnt"),
            pid_namespace_interface=self._exists(f"{ns}/pid"),
            network_namespace_interface=self._exists(f"{ns}/net"),
            cgroup_v2_interface=cgroup_mounted,
            cgroup_controllers=controllers,
            cgroup_required_controllers=REQUIRED_CGROUP_CONTROLLERS.issubset(controllers),
            cgroup_delegation_writable=self._cgroup_directory_writable(),
            seccomp_interface=bool(seccomp_actions),
            seccomp_required_actions=REQUIRED_SECCOMP_ACTIONS.issubset(seccomp_actions),
        )


def require_linux_isolation(readiness: LinuxIsolationReadiness) -> None:
    """Reject isolated execution until prerequisites and real enforcement exist."""
    if not readiness.ready:
        raise RuntimeError(
            "Linux isolated execution is unavailable: " + "; ".join(readiness.blockers)
        )
