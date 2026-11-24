"""Read-only, fail-closed host preflight for future Linux isolation enforcement."""
from __future__ import annotations
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class LinuxIsolationReadiness:
    is_linux: bool
    user_namespace_interface: bool
    mount_namespace_interface: bool
    pid_namespace_interface: bool
    network_namespace_interface: bool
    cgroup_v2_interface: bool
    cgroup_controllers: tuple[str, ...]
    seccomp_interface: bool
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
            ("seccomp_interface", "seccomp interface unavailable"),
        ):
            if not getattr(self, field):
                reasons.append(label)
        if not self.cgroup_controllers:
            reasons.append("no cgroup v2 controllers are exposed")
        if not self.backend_enforced:
            reasons.append("no reviewed isolation enforcement backend is installed")
        return tuple(reasons)

    @property
    def ready(self) -> bool:
        return not self.blockers


class LinuxIsolationProbe:
    """Inspect procfs/sysfs without changing host configuration.

    A positive result is necessary but insufficient: it does not prove that
    namespace creation, mounts, cgroup delegation or seccomp installation work.
    """
    def __init__(self, root: str | Path = "/") -> None:
        self._root = Path(root)

    def _exists(self, path: str) -> bool:
        return (self._root / path.lstrip("/")).exists()

    def _read(self, path: str) -> str:
        try:
            return (self._root / path.lstrip("/")).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            return ""

    def inspect(self, *, is_linux: bool | None = None) -> LinuxIsolationReadiness:
        linux = sys.platform == "linux" if is_linux is None else is_linux
        if not linux:
            return LinuxIsolationReadiness(False, False, False, False, False, False, (), False)
        ns = "/proc/self/ns"
        controllers = tuple(sorted(self._read("/sys/fs/cgroup/cgroup.controllers").split()))
        actions = self._read("/proc/sys/kernel/seccomp/actions_avail")
        try:
            userns = int(self._read("/proc/sys/user/max_user_namespaces")) > 0
        except ValueError:
            userns = False
        if self._read("/proc/sys/kernel/unprivileged_userns_clone") == "0":
            userns = False
        return LinuxIsolationReadiness(
            True,
            userns and self._exists(f"{ns}/user"),
            self._exists(f"{ns}/mnt"),
            self._exists(f"{ns}/pid"),
            self._exists(f"{ns}/net"),
            self._exists("/sys/fs/cgroup/cgroup.controllers"),
            controllers,
            bool(actions),
        )


def require_linux_isolation(readiness: LinuxIsolationReadiness) -> None:
    """Reject isolated execution until prerequisites and real enforcement exist."""
    if not readiness.ready:
        raise RuntimeError(
            "Linux isolated execution is unavailable: " + "; ".join(readiness.blockers)
        )
