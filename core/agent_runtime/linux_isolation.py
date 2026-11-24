"""Read-only, fail-closed host preflight for future Linux isolation enforcement."""
from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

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
            ("cgroup_v2_interface", "cgroup v2 mount not verified"),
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

    A positive result is necessary but insufficient: it does not prove that
    namespace creation, mount operations, cgroup writes or seccomp installation
    will work under the service's actual credentials.
    """
    def __init__(
        self,
        root: str | Path = "/",
        *,
        cgroup_path: str = "/sys/fs/cgroup",
    ) -> None:
        requested = PurePosixPath(cgroup_path)
        if not requested.is_absolute() or ".." in requested.parts:
            raise ValueError("cgroup_path must be an absolute path without traversal")
        self._root = Path(root).resolve(strict=True)
        if not self._root.is_dir():
            raise ValueError("probe root must be a directory")
        self._cgroup_path = str(requested)

    def _path(self, path: str) -> Path:
        return self._root / path.lstrip("/")

    def _exists(self, path: str) -> bool:
        return self._path(path).exists()

    def _read(self, path: str) -> str:
        try:
            return self._path(path).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            return ""

    @staticmethod
    def _unescape_mount_field(value: str) -> str:
        return (value.replace("\\040", " ").replace("\\011", "\t")
                .replace("\\012", "\n").replace("\\134", "\\"))

    def _is_cgroup2_mount(self) -> bool:
        requested = PurePosixPath(self._cgroup_path)
        for line in self._read("/proc/self/mountinfo").splitlines():
            fields = line.split()
            try:
                separator = fields.index("-")
                mountpoint = PurePosixPath(self._unescape_mount_field(fields[4]))
                filesystem = fields[separator + 1]
            except (ValueError, IndexError):
                continue
            if filesystem == "cgroup2" and requested.is_relative_to(mountpoint):
                return True
        return False

    def _cgroup_directory_writable(self) -> bool:
        relative = PurePosixPath(self._cgroup_path).relative_to("/")
        current = self._root
        try:
            for part in relative.parts:
                current = current / part
                if current.is_symlink():
                    return False
            directory = self._path(self._cgroup_path)
            metadata = directory.stat(follow_symlinks=False)
            filesystem = os.statvfs(directory)
            return (
                stat.S_ISDIR(metadata.st_mode)
                and not (filesystem.f_flag & getattr(os, "ST_RDONLY", 1))
                and bool(metadata.st_mode & 0o222)
                and os.access(directory, os.W_OK)
                and (directory / "cgroup.procs").is_file()
                and (directory / "cgroup.subtree_control").is_file()
            )
        except (OSError, ValueError):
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

        return LinuxIsolationReadiness(
            is_linux=True,
            user_namespace_interface=userns and self._exists(f"{ns}/user"),
            mount_namespace_interface=self._exists(f"{ns}/mnt"),
            pid_namespace_interface=self._exists(f"{ns}/pid"),
            network_namespace_interface=self._exists(f"{ns}/net"),
            cgroup_v2_interface=self._is_cgroup2_mount(),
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


@dataclass(frozen=True, slots=True)
class LinuxHelperArtifact:
    """Verified metadata for a staged helper; this does not authorize execution."""

    path: Path
    sha256: str
    owner_uid: int
    mode: int
    size: int


def verify_linux_helper_artifact(
    path: str | Path,
    *,
    expected_sha256: str,
    expected_uid: int = 0,
) -> LinuxHelperArtifact:
    """Verify a staged helper binary without executing it.

    The file is opened with O_NOFOLLOW and inspected through the descriptor.
    Callers must not treat this pathname-based result as an execution token:
    a production launcher must re-open, verify and execute the same file
    descriptor (for example with execveat) to avoid a verify/use race.
    """
    import hashlib
    import hmac

    if (not isinstance(expected_sha256, str)
            or len(expected_sha256) != 64
            or any(char not in "0123456789abcdef" for char in expected_sha256)):
        raise ValueError("expected_sha256 must be a lowercase 64-character SHA-256 digest")
    if isinstance(expected_uid, bool) or not isinstance(expected_uid, int) or expected_uid < 0:
        raise ValueError("expected_uid must be a non-negative integer")

    candidate = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(candidate, flags)
    except OSError as exc:
        raise PermissionError("helper artifact cannot be opened without following symlinks") from exc

    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise PermissionError("helper artifact must be a regular file")
        if before.st_uid != expected_uid:
            raise PermissionError("helper artifact owner does not match trusted uid")
        if before.st_mode & 0o022:
            raise PermissionError("helper artifact must not be group- or world-writable")
        if not before.st_mode & 0o111:
            raise PermissionError("helper artifact must have an executable bit")
        if before.st_nlink != 1:
            raise PermissionError("helper artifact must not have additional hard links")

        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(descriptor)
        stable_before = (before.st_dev, before.st_ino, before.st_size,
                         before.st_mtime_ns, before.st_ctime_ns)
        stable_after = (after.st_dev, after.st_ino, after.st_size,
                        after.st_mtime_ns, after.st_ctime_ns)
        if stable_before != stable_after:
            raise PermissionError("helper artifact changed while being verified")
        actual = digest.hexdigest()
        if not hmac.compare_digest(actual, expected_sha256):
            raise PermissionError("helper artifact SHA-256 does not match trusted digest")
        return LinuxHelperArtifact(
            path=candidate,
            sha256=actual,
            owner_uid=after.st_uid,
            mode=stat.S_IMODE(after.st_mode),
            size=after.st_size,
        )
    finally:
        os.close(descriptor)
