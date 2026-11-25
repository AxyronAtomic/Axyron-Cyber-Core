"""Platform-specific isolation capability boundaries.

Linux capabilities require both host readiness and concrete backend evidence.
Windows and macOS deliberately report unavailable until native enforcement
primitives are integrated and tested.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import platform

from .linux_isolation import LinuxIsolationProbe, LinuxIsolationReadiness


class IsolationPlatform(StrEnum):
    LINUX = "linux"
    WINDOWS = "windows"
    MACOS = "macos"
    UNSUPPORTED = "unsupported"


class PlatformIsolationUnavailable(RuntimeError):
    """Raised when platform isolation cannot be proven and enforced."""


@dataclass(frozen=True, slots=True)
class PlatformIsolationCapabilities:
    platform: IsolationPlatform
    cpu_memory_pid_enforcement: bool
    syscall_enforcement: bool
    filesystem_enforcement: bool
    network_enforcement: bool

    @property
    def production_ready(self) -> bool:
        return all((
            self.cpu_memory_pid_enforcement,
            self.syscall_enforcement,
            self.filesystem_enforcement,
            self.network_enforcement,
        ))


class PlatformIsolationEnforcer:
    def capabilities(self) -> PlatformIsolationCapabilities:
        raise NotImplementedError

    def require_production(self) -> PlatformIsolationCapabilities:
        capabilities = self.capabilities()
        if not capabilities.production_ready:
            raise PlatformIsolationUnavailable(
                f"{capabilities.platform.value} production isolation is unavailable"
            )
        return capabilities


class LinuxIsolationEnforcer(PlatformIsolationEnforcer):
    """Expose only capabilities backed by concrete isolation evidence.

    A read-only readiness probe is necessary but insufficient. The backend
    evidence must identify the helper/rootfs and report every required layer
    as installed; a raw boolean can no longer promote the host to production.
    """

    def __init__(self, readiness: LinuxIsolationReadiness | None = None) -> None:
        self._readiness = readiness if readiness is not None else LinuxIsolationProbe().inspect()

    @property
    def readiness(self) -> LinuxIsolationReadiness:
        return self._readiness

    def capabilities(self) -> PlatformIsolationCapabilities:
        r = self._readiness
        backend = r.backend_evidence is not None and r.backend_evidence.verified
        return PlatformIsolationCapabilities(
            platform=IsolationPlatform.LINUX,
            cpu_memory_pid_enforcement=backend and r.cgroup_v2_interface and r.cgroup_required_controllers,
            syscall_enforcement=backend and r.seccomp_interface and r.seccomp_required_actions,
            filesystem_enforcement=backend and r.mount_namespace_interface,
            network_enforcement=backend and r.network_namespace_interface,
        )


class WindowsIsolationEnforcer(PlatformIsolationEnforcer):
    def capabilities(self) -> PlatformIsolationCapabilities:
        return PlatformIsolationCapabilities(
            platform=IsolationPlatform.WINDOWS,
            cpu_memory_pid_enforcement=False,
            syscall_enforcement=False,
            filesystem_enforcement=False,
            network_enforcement=False,
        )


class MacOSIsolationEnforcer(PlatformIsolationEnforcer):
    def capabilities(self) -> PlatformIsolationCapabilities:
        return PlatformIsolationCapabilities(
            platform=IsolationPlatform.MACOS,
            cpu_memory_pid_enforcement=False,
            syscall_enforcement=False,
            filesystem_enforcement=False,
            network_enforcement=False,
        )


class UnsupportedIsolationEnforcer(PlatformIsolationEnforcer):
    def capabilities(self) -> PlatformIsolationCapabilities:
        return PlatformIsolationCapabilities(
            platform=IsolationPlatform.UNSUPPORTED,
            cpu_memory_pid_enforcement=False,
            syscall_enforcement=False,
            filesystem_enforcement=False,
            network_enforcement=False,
        )


def default_platform_isolation_enforcer() -> PlatformIsolationEnforcer:
    system = platform.system()
    if system == "Linux":
        return LinuxIsolationEnforcer()
    if system == "Windows":
        return WindowsIsolationEnforcer()
    if system == "Darwin":
        return MacOSIsolationEnforcer()
    return UnsupportedIsolationEnforcer()
