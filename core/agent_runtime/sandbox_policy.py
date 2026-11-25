"""Explicit sandbox capability policy and pre-execution validation.

This module does not pretend to implement kernel security from Python policy
objects alone. It provides a small, deterministic contract that a real native
sandbox helper must satisfy before a workload is launched.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import platform
from pathlib import Path


class SandboxPlatform(StrEnum):
    LINUX = "linux"
    WINDOWS = "windows"
    MACOS = "macos"
    UNSUPPORTED = "unsupported"


class SandboxNetworkMode(StrEnum):\n    """Network semantics supported by the reviewed Linux launcher."""\n\n    DENY_ALL = "deny-all"\n\n\nclass SandboxRequirement(StrEnum):
    CGROUP_V2 = "cgroup-v2"
    SECCOMP = "seccomp"
    PRIVATE_FILESYSTEM = "private-filesystem"
    NETWORK_POLICY = "network-policy"


@dataclass(frozen=True, slots=True)
class SandboxCapabilities:
    platform: SandboxPlatform
    enforced: frozenset[SandboxRequirement]
    helper_identity: str | None = None

    def satisfies(self, requirements: frozenset[SandboxRequirement]) -> bool:
        return requirements.issubset(self.enforced)


def detect_platform() -> SandboxPlatform:
    value = platform.system().lower()
    if value == "linux":
        return SandboxPlatform.LINUX
    if value == "windows":
        return SandboxPlatform.WINDOWS
    if value == "darwin":
        return SandboxPlatform.MACOS
    return SandboxPlatform.UNSUPPORTED


class SandboxPolicyError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class SandboxPolicy:
    requirements: frozenset[SandboxRequirement]
    read_only_root: Path | None = None
    writable_tmpfs: bool = True
    network_mode: SandboxNetworkMode = SandboxNetworkMode.DENY_ALL

    def __post_init__(self) -> None:
        if not self.requirements:
            raise ValueError("sandbox policy must require at least one enforcement")
        if self.allow_network and SandboxRequirement.NETWORK_POLICY not in self.requirements:
            raise ValueError("network access requires an explicit network-policy requirement")


def validate_capabilities(policy: SandboxPolicy, capabilities: SandboxCapabilities) -> None:
    if capabilities.platform is SandboxPlatform.UNSUPPORTED:
        raise SandboxPolicyError("unsupported platform; refusing sandboxed execution")
    if not capabilities.satisfies(policy.requirements):
        missing = sorted(set(policy.requirements) - set(capabilities.enforced), key=str)
        raise SandboxPolicyError(
            "sandbox capability proof is incomplete: " + ", ".join(str(item) for item in missing)
        )
    if policy.allow_network and SandboxRequirement.NETWORK_POLICY not in capabilities.enforced:
        raise SandboxPolicyError("network policy is not enforced")


def linux_required_capabilities(policy: SandboxPolicy) -> frozenset[SandboxRequirement]:
    if detect_platform() is not SandboxPlatform.LINUX:
        raise SandboxPolicyError("Linux capability query requested on non-Linux host")
    return policy.requirements
