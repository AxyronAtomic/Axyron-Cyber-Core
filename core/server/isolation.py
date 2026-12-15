"""Execution isolation backends for the server worker.

The worker never launches agent code in the API process. Each job is executed
by a separate interpreter in a private workspace. Two backends exist:

``restricted-process``
    POSIX process restrictions (non-root enforcement, no-new-privileges,
    resource limits, session/process-group isolation, scrubbed environment).
    It is *not* a hostile-workload sandbox and is refused for staging and
    production configuration.

``bwrap``
    Bubblewrap mount/user/PID/network namespace sandbox. It is the only
    backend accepted outside development/test and is attested by actually
    running the interpreter inside the sandbox before the worker starts.

If the configured backend cannot be attested, execution is rejected instead of
silently degrading to an ordinary subprocess.
"""
from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

from core.server.config import ServerSettings


class IsolationError(RuntimeError):
    """The isolation backend is unavailable or failed attestation."""


@dataclass(frozen=True, slots=True)
class LaunchSpec:
    argv: Sequence[str]
    workspace: Path
    memory_mb: int
    timeout_seconds: float
    max_output_bytes: int


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _set_no_new_privileges() -> None:
    """Apply PR_SET_NO_NEW_PRIVS; raise if the kernel refuses."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        prctl = libc.prctl
    except (OSError, AttributeError) as exc:  # pragma: no cover - platform specific
        raise IsolationError("no-new-privileges is unavailable") from exc
    pr_no_new_privs = 38
    if prctl(pr_no_new_privs, 1, 0, 0, 0) != 0:  # pragma: no cover - kernel specific
        errno = ctypes.get_errno()
        raise IsolationError(f"could not set no-new-privileges (errno {errno})")


def _resource_limits(*, memory_mb: int, timeout_seconds: float,
                     max_output_bytes: int) -> None:
    import resource

    memory = int(memory_mb) * 1024 * 1024
    cpu_seconds = max(1, int(timeout_seconds) + 5)
    file_size = max(max_output_bytes * 2, 32 * 1024 * 1024)
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 5))
    resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    resource.setrlimit(resource.RLIMIT_FSIZE, (file_size, file_size))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    if os.geteuid() != 0:
        resource.setrlimit(resource.RLIMIT_NPROC, (128, 128))


class RestrictedProcessSandbox:
    name = "restricted-process"
    verified = False

    def attest(self, settings: ServerSettings) -> None:
        if os.name != "posix":
            raise IsolationError("restricted-process isolation requires POSIX")
        if settings.require_nonroot_worker and os.geteuid() == 0:
            raise IsolationError("the worker must not run as root")

    def wrap(self, launch: LaunchSpec) -> tuple[list[str], Callable[[], None]]:
        def limits() -> None:
            _set_no_new_privileges()
            _resource_limits(
                memory_mb=launch.memory_mb,
                timeout_seconds=launch.timeout_seconds,
                max_output_bytes=launch.max_output_bytes,
            )

        return list(launch.argv), limits


class BubblewrapSandbox:
    name = "bwrap"
    verified = True

    def __init__(self) -> None:
        self._binary = shutil.which("bwrap")

    def _mount_args(self, workspace: Path) -> list[str]:
        root = _repo_root()
        args: list[str] = []
        seen: set[str] = set()

        def bind(path: Path) -> None:
            literal = str(path)
            if literal in seen or not path.exists():
                return
            seen.add(literal)
            args.extend(["--ro-bind", literal, literal])

        # The sandbox root is a fresh tmpfs. Expose only what the job needs.
        bind(root)
        bind(Path(sys.base_prefix))
        bind(Path(sys.prefix))
        bind(Path("/usr"))
        # Recreate the usrmerge layout so the ELF interpreter paths
        # (/lib64/ld-linux-*.so.*, /lib/..., /bin/...) resolve. On
        # non-usrmerge systems these are real directories and are bound.
        for name, target in (("bin", "usr/bin"), ("sbin", "usr/sbin"),
                             ("lib", "usr/lib"), ("lib64", "usr/lib64")):
            path = Path("/" + name)
            if path.is_symlink():
                args.extend(["--symlink", os.readlink(path), "/" + name])
            elif path.exists():
                bind(path)
        for name in ("/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
                     "/etc/nsswitch.conf", "/etc/passwd", "/etc/group",
                     "/etc/localtime", "/etc/hosts", "/etc/resolv.conf",
                     "/etc/ssl/certs", "/etc/ca-certificates"):
            bind(Path(name))
        args.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"])
        args.extend(["--bind", str(workspace), str(workspace)])
        return args

    def wrap(self, launch: LaunchSpec) -> tuple[list[str], Callable[[], None]]:
        binary = self._binary
        if not binary:
            raise IsolationError("bubblewrap is not installed")
        workspace = str(launch.workspace.resolve())
        environment = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": workspace,
            "TMPDIR": "/tmp",
            "PYTHONPATH": str(_repo_root()),
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "LANG": "C.UTF-8",
            "TZ": "UTC",
        }
        command = [
            binary,
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--cap-drop", "ALL",
            "--clearenv",
            "--hostname", "axyron-worker",
            *self._mount_args(launch.workspace),
            "--chdir", workspace,
        ]
        for key, value in environment.items():
            command.extend(["--setenv", key, value])
        command.extend(["--", *launch.argv])

        def limits() -> None:
            _resource_limits(
                memory_mb=launch.memory_mb,
                timeout_seconds=launch.timeout_seconds,
                max_output_bytes=launch.max_output_bytes,
            )

        return command, limits

    def attest(self, settings: ServerSettings) -> None:
        if os.name != "posix":
            raise IsolationError("bubblewrap isolation requires POSIX")
        if not self._binary:
            raise IsolationError("bubblewrap is not installed")
        probe = Path(tempfile.mkdtemp(prefix="axyron-sandbox-probe-"))
        try:
            launch = LaunchSpec(
                argv=[sys.executable, "-s", "-B", "-c", "import sys; print('sandbox-ok')"],
                workspace=probe, memory_mb=settings.worker_memory_mb,
                timeout_seconds=30.0, max_output_bytes=1024 * 1024,
            )
            command, limits = self.wrap(launch)
            completed = subprocess.run(
                command, cwd=probe, stdin=subprocess.DEVNULL,
                capture_output=True, timeout=30, preexec_fn=limits,
                env={"PATH": "/usr/bin:/bin"},
            )
        except (subprocess.SubprocessError, OSError) as exc:
            raise IsolationError(f"sandbox attestation failed: {type(exc).__name__}") from None
        finally:
            shutil.rmtree(probe, ignore_errors=True)
        if completed.returncode != 0 or b"sandbox-ok" not in completed.stdout:
            detail = completed.stderr.decode("utf-8", "replace")[:300].strip()
            raise IsolationError(f"sandbox attestation failed: {detail or 'probe did not run'}")


def make_sandbox(settings: ServerSettings) -> RestrictedProcessSandbox | BubblewrapSandbox:
    if settings.isolation_backend == "bwrap":
        return BubblewrapSandbox()
    if settings.isolation_backend == "restricted-process":
        return RestrictedProcessSandbox()
    raise IsolationError(f"unsupported isolation backend: {settings.isolation_backend}")
