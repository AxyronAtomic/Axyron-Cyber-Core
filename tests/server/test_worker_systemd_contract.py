"""Contract tests for the worker systemd unit and its bwrap invocation.

These are pure regression tests: they parse ``deploy/systemd/axyron-worker.service``
and inspect :class:`core.server.isolation.BubblewrapSandbox` argument building.
They do not need root, network access, or a ``bwrap`` binary on the host.

Background
----------
The worker unit used to set ``ProtectKernelLogs=yes``. systemd implements that
by bind-mounting an inaccessible file over ``/proc/kmsg``. On kernels that
enforce ``FS_USERNS_MOUNT_RESTRICTED`` that child mount becomes ``MNT_LOCKED``
inside the user+mount namespace bubblewrap creates, and the kernel's
``mount_too_revealing()``/``mnt_already_visible()`` check then refuses to mount
a fresh procfs (``bwrap: Can't mount proc on /newroot/proc: Operation not
permitted`` plus ``VFS: Mount too revealing``). bwrap 0.9.0 cannot do a
non-recursive bind, so the fix lives in the unit: keep kernel-log protection
via ``SystemCallFilter=~syslog``, ``SystemCallErrorNumber=EPERM`` and
``InaccessiblePaths=-/dev/kmsg`` while never masking ``/proc/kmsg``.
"""
from __future__ import annotations

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.isolation import BubblewrapSandbox, LaunchSpec

REPO_ROOT = Path(__file__).resolve().parents[2]
UNIT_PATH = REPO_ROOT / "deploy" / "systemd" / "axyron-worker.service"

USRMERGE_NAMES = ("bin", "sbin", "lib", "lib64")
HOST_SYMLINKS = tuple(
    name for name in USRMERGE_NAMES if os.path.islink("/" + name)
)


def parse_unit(path: Path) -> dict[str, dict[str, list[str]]]:
    """Parse a systemd unit into ``{section: {key: [value, ...]}}``.

    Comments, blank lines and section headers are handled; repeated keys keep
    every occurrence. The worker unit has no line continuations.
    """
    sections: dict[str, dict[str, list[str]]] = {}
    current = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, {})
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        sections.setdefault(current, {}).setdefault(key.strip(), []).append(
            value.strip()
        )
    return sections


def find_sequence(args: list[str], sequence: tuple[str, ...]) -> int:
    """Return the index where ``sequence`` appears contiguously, else ``-1``."""
    width = len(sequence)
    for start in range(len(args) - width + 1):
        if tuple(args[start:start + width]) == sequence:
            return start
    return -1


class WorkerSystemdContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.directives = parse_unit(UNIT_PATH)
        cls.service = cls.directives.get("Service", {})

    def value(self, key: str) -> str | None:
        values = self.service.get(key)
        return values[-1] if values else None

    def test_unit_file_exists(self) -> None:
        self.assertTrue(UNIT_PATH.is_file(), f"missing worker unit: {UNIT_PATH}")
        self.assertIn(
            "Service", self.directives, "worker unit has no [Service] section"
        )

    def test_original_hardening_is_preserved(self) -> None:
        expected = {
            "User": "axyron-core-svc",
            "Group": "axyron-core-svc",
            "NoNewPrivileges": "yes",
            "PrivateTmp": "yes",
            "ProtectSystem": "strict",
            "ProtectHome": "yes",
            "ProtectProc": "invisible",
            "ProtectClock": "yes",
            "ProtectKernelModules": "yes",
            "ProtectControlGroups": "yes",
            "RestrictSUIDSGID": "yes",
            "LockPersonality": "yes",
            "SystemCallArchitectures": "native",
        }
        for key, wanted in expected.items():
            self.assertEqual(
                self.value(key), wanted, f"unexpected or missing {key}="
            )

        # These two must be present *and* empty (drop the whole bounding set).
        self.assertEqual(
            self.service.get("CapabilityBoundingSet"),
            [""],
            "CapabilityBoundingSet= must be present and empty",
        )
        self.assertEqual(
            self.service.get("AmbientCapabilities"),
            [""],
            "AmbientCapabilities= must be present and empty",
        )

        families = (self.value("RestrictAddressFamilies") or "").split()
        for family in ("AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"):
            self.assertIn(
                family,
                families,
                f"RestrictAddressFamilies is missing {family}",
            )

        self.assertEqual(
            self.value("ReadWritePaths"),
            "/var/lib/axyron /var/lib/axyron/artifacts",
            "ReadWritePaths must expose exactly the state and artifact roots",
        )

    def test_kernel_log_protection_without_proc_mask(self) -> None:
        call_filter = self.value("SystemCallFilter") or ""
        self.assertIn(
            "~syslog",
            call_filter,
            "SystemCallFilter must block syslog(2) as the kernel-log guard",
        )
        self.assertEqual(
            self.value("SystemCallErrorNumber"),
            "EPERM",
            "SystemCallErrorNumber must return EPERM for blocked syscalls",
        )
        inaccessible = self.value("InaccessiblePaths") or ""
        self.assertIn(
            "/dev/kmsg",
            inaccessible,
            "InaccessiblePaths must hide /dev/kmsg from the worker",
        )

    def test_unit_does_not_mask_proc_kmsg(self) -> None:
        # Regression guard: ProtectKernelLogs=yes bind-mounts an inaccessible
        # file over /proc/kmsg. Inside bwrap's user+mount namespace that child
        # mount is MNT_LOCKED, and the kernel then rejects a fresh procfs mount
        # ("VFS: Mount too revealing" / EPERM) on FS_USERNS_MOUNT_RESTRICTED
        # kernels. bwrap 0.9.0 cannot do non-recursive binds, so the unit must
        # never re-enable it.
        self.assertNotIn(
            "yes",
            self.service.get("ProtectKernelLogs", []),
            "ProtectKernelLogs=yes locks /proc/kmsg under bwrap and triggers "
            "'VFS: Mount too revealing' when bwrap mounts a fresh procfs; "
            "use SystemCallFilter=~syslog + InaccessiblePaths=-/dev/kmsg",
        )

    def test_mount_args_use_fresh_procfs_and_no_host_proc_bind(self) -> None:
        sandbox = BubblewrapSandbox()
        with TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            args = sandbox._mount_args(workspace)

        self.assertGreaterEqual(
            find_sequence(args, ("--proc", "/proc")),
            0,
            "the sandbox must mount a fresh procfs with --proc /proc",
        )
        for host_proc_bind in (("--bind", "/proc", "/proc"),
                               ("--ro-bind", "/proc", "/proc")):
            self.assertEqual(
                find_sequence(args, host_proc_bind),
                -1,
                f"the host proc must never be bound: {' '.join(host_proc_bind)}",
            )

        self.assertGreaterEqual(
            find_sequence(args, ("--dev", "/dev")), 0,
            "the sandbox must mount a fresh /dev",
        )
        self.assertGreaterEqual(
            find_sequence(args, ("--tmpfs", "/tmp")), 0,
            "the sandbox must mount a private /tmp tmpfs",
        )
        self.assertGreaterEqual(
            find_sequence(args, ("--bind", str(workspace), str(workspace))),
            0,
            "the workspace must be bind-mounted read-write",
        )

    def test_wrap_command_contract(self) -> None:
        sandbox = BubblewrapSandbox()
        # Force a binary path so the command can be built without bwrap
        # installed on the test host; wrap() only needs a truthy binary.
        sandbox._binary = "/usr/bin/bwrap"
        with TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            launch = LaunchSpec(
                argv=["python", "-c", "pass"],
                workspace=workspace,
                memory_mb=256,
                timeout_seconds=10.0,
                max_output_bytes=64 * 1024,
            )
            command, _limits = sandbox.wrap(launch)

        expected_workspace = str(workspace.resolve())
        for flag in ("--unshare-all", "--die-with-parent", "--new-session",
                     "--clearenv"):
            self.assertIn(flag, command, f"wrap() is missing {flag}")
        self.assertGreaterEqual(
            find_sequence(command, ("--cap-drop", "ALL")), 0,
            "wrap() must drop all capabilities",
        )
        self.assertGreaterEqual(
            find_sequence(command, ("--hostname", "axyron-worker")), 0,
            "wrap() must set the axyron-worker hostname",
        )
        self.assertGreaterEqual(
            find_sequence(command, ("--chdir", expected_workspace)), 0,
            "wrap() must chdir into the resolved workspace",
        )

    @unittest.skipUnless(
        HOST_SYMLINKS, "host has no usrmerge symlinks to verify"
    )
    def test_usrmerge_symlinks_are_recreated(self) -> None:
        sandbox = BubblewrapSandbox()
        with TemporaryDirectory() as tmp:
            args = sandbox._mount_args(Path(tmp))

        for name in HOST_SYMLINKS:
            target = os.readlink("/" + name)
            self.assertGreaterEqual(
                find_sequence(args, ("--symlink", target, "/" + name)),
                0,
                f"usrmerge symlink /{name} -> {target} was not recreated",
            )


if __name__ == "__main__":
    unittest.main()
