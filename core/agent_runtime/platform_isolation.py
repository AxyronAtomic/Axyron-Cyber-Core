"""Platform-specific isolation capability boundaries.

Only Linux currently has a reviewed kernel-enforcement path in this repository.
Windows and macOS adapters deliberately report unavailable until their native
job/token and sandbox/container primitives are integrated and tested.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import platform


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
    def capabilities(self) -> PlatformIsolationCapabilities:
        return PlatformIsolationCapabilities(
            platform=IsolationPlatform.LINUX,
            cpu_memory_pid_enforcement=True,
            syscall_enforcement=True,
            filesystem_enforcement=True,
            network_enforcement=True,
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
