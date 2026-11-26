"""Explicit sandbox capability policy and pre-execution validation.

Policy objects describe required kernel enforcement; they do not implement it.
A runner must provide a concrete capability proof before accepting a workload.
The only supported network posture is deny-all until an allowlist backend has
been implemented and independently validated.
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


class SandboxNetworkMode(StrEnum):
    """Network semantics supported by the reviewed Linux launcher."""

    DENY_ALL = "deny-all"


class SandboxRequirement(StrEnum):
    CGROUP_V2 = "cgroup-v2"
    SECCOMP = "seccomp"
    PRIVATE_FILESYSTEM = "private-filesystem"
    NETWORK_POLICY = "network-policy"


# Production execution must prove every layer before a workload is released.
PRODUCTION_SANDBOX_REQUIREMENTS = frozenset({
    SandboxRequirement.CGROUP_V2,
    SandboxRequirement.SECCOMP,
    SandboxRequirement.PRIVATE_FILESYSTEM,
    SandboxRequirement.NETWORK_POLICY,
})


@dataclass(frozen=True, slots=True)
class SandboxCapabilities:
    platform: SandboxPlatform
    enforced: frozenset[SandboxRequirement]
    helper_identity: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.platform, SandboxPlatform):
            raise TypeError("platform must be a SandboxPlatform")
        if not isinstance(self.enforced, frozenset):
            raise TypeError("enforced capabilities must be a frozenset")
        if any(not isinstance(item, SandboxRequirement) for item in self.enforced):
            raise TypeError("enforced contains an unknown sandbox requirement")
        if self.helper_identity is not None and (
            not isinstance(self.helper_identity, str) or not self.helper_identity.strip()
        ):
            raise ValueError("helper_identity must be non-empty when supplied")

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
    """Raised when requested isolation cannot be proven before execution."""


@dataclass(frozen=True, slots=True)
class SandboxPolicy:
    requirements: frozenset[SandboxRequirement]
    read_only_root: Path | None = None
    writable_tmpfs: bool = True
    network_mode: SandboxNetworkMode = SandboxNetworkMode.DENY_ALL

    def __post_init__(self) -> None:
        if not isinstance(self.requirements, frozenset) or not self.requirements:
            raise ValueError("sandbox policy must require at least one enforcement")
        if any(not isinstance(item, SandboxRequirement) for item in self.requirements):
            raise TypeError("requirements contains an unknown sandbox requirement")
        if self.network_mode is not SandboxNetworkMode.DENY_ALL:
            raise ValueError("only deny-all network mode is currently supported")
        if SandboxRequirement.NETWORK_POLICY not in self.requirements:
            raise ValueError("deny-all network mode requires an explicit network-policy requirement")
        if self.read_only_root is not None and not isinstance(self.read_only_root, Path):
            raise TypeError("read_only_root must be a pathlib.Path or None")
        if not isinstance(self.writable_tmpfs, bool):
            raise TypeError("writable_tmpfs must be a boolean")


def validate_capabilities(policy: SandboxPolicy, capabilities: SandboxCapabilities) -> None:
    if capabilities.platform is SandboxPlatform.UNSUPPORTED:
        raise SandboxPolicyError("unsupported platform; refusing sandboxed execution")
    if not capabilities.satisfies(policy.requirements):
        missing = sorted(set(policy.requirements) - set(capabilities.enforced), key=str)
        raise SandboxPolicyError(
            "sandbox capability proof is incomplete: " + ", ".join(str(item) for item in missing)
        )
    if capabilities.platform is not SandboxPlatform.LINUX:
        raise SandboxPolicyError("native sandbox enforcement is not implemented for this platform")
    if not capabilities.helper_identity:
        raise SandboxPolicyError("sandbox capability proof lacks a pinned helper identity")


def _is_sha256(value: str) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        char in "0123456789abcdef" for char in value
    )


def validate_runtime_contract(
    policy: SandboxPolicy,
    *,
    helper_identity: str,
    trusted_rootfs_identity: str,
    cgroup_v2_attached: bool,
    seccomp_filter_installed: bool,
    private_mount_namespace: bool,
    private_network_namespace: bool,
    network_policy: SandboxNetworkMode,
    landlock_abi: int,
) -> None:
    """Validate concrete runtime evidence against the policy before release."""
    if not _is_sha256(helper_identity):
        raise SandboxPolicyError("runtime proof lacks a valid pinned helper identity")
    if not _is_sha256(trusted_rootfs_identity):
        raise SandboxPolicyError("runtime proof lacks a valid trusted rootfs identity")
    if not isinstance(cgroup_v2_attached, bool) or not cgroup_v2_attached:
        raise SandboxPolicyError("runtime proof does not establish cgroup-v2 enforcement")
    if SandboxRequirement.SECCOMP in policy.requirements and (
        not isinstance(seccomp_filter_installed, bool) or not seccomp_filter_installed
    ):
        raise SandboxPolicyError("runtime proof does not establish seccomp enforcement")
    if SandboxRequirement.PRIVATE_FILESYSTEM in policy.requirements and (
        not isinstance(private_mount_namespace, bool) or not private_mount_namespace
    ):
        raise SandboxPolicyError("runtime proof does not establish a private filesystem namespace")
    if SandboxRequirement.NETWORK_POLICY in policy.requirements and (
        not isinstance(private_network_namespace, bool) or not private_network_namespace
    ):
        raise SandboxPolicyError("runtime proof does not establish a private network namespace")
    if not isinstance(network_policy, SandboxNetworkMode):
        raise SandboxPolicyError("runtime network evidence must be a SandboxNetworkMode")
    if policy.network_mode is not network_policy:
        raise SandboxPolicyError("runtime network evidence does not match the configured sandbox policy")
    if policy.network_mode is SandboxNetworkMode.DENY_ALL and network_policy is not SandboxNetworkMode.DENY_ALL:
        raise SandboxPolicyError("runtime network policy is not deny-all")
    if isinstance(landlock_abi, bool) or not isinstance(landlock_abi, int) or landlock_abi < 5:
        raise SandboxPolicyError("runtime proof does not establish the required Landlock ABI")

def linux_required_capabilities(policy: SandboxPolicy) -> frozenset[SandboxRequirement]:
    if detect_platform() is not SandboxPlatform.LINUX:
        raise SandboxPolicyError("Linux capability query requested on non-Linux host")
    return policy.requirements
