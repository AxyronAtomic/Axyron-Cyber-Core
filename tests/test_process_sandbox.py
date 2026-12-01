from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from core.agent_runtime.process_sandbox import (
    ProcessIdentity, ProcessLimitExceeded, ProcessLimits, RestrictedProcessRunner,
    _await_task_shielded, _create_cgroup_lease_safely,
    _terminate_and_close_cgroup_safely,
)
from core.agent_runtime.sandbox_policy import SandboxPolicyError


@unittest.skipUnless(sys.platform == "linux", "Linux resource limits are required")
class RestrictedProcessRunnerTests(unittest.TestCase):
    def test_allowlisted_process_runs_without_shell(self):
        async def run():
            sandbox = RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, '-c', "print('safe')")}),
                limits=ProcessLimits(wall_time_seconds=5),
            )
            result = await sandbox.run([sys.executable, "-c", "print('safe')"])
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout.strip(), b"safe")
        asyncio.run(run())

    def test_bounded_stdin_is_delivered_to_allowlisted_process(self):
        async def run():
            command = (sys.executable, "-c", "import sys; data=sys.stdin.buffer.read(); sys.stdout.buffer.write(data)")
            runner = RestrictedProcessRunner(allowed_commands=frozenset({command}))
            result = await runner.run(command, input_data=b"approved-input")
            self.assertEqual(result.stdout, b"approved-input")
            self.assertEqual(result.returncode, 0)
        asyncio.run(run())

    def test_stdin_budget_rejects_oversized_input_before_child_launch(self):
        async def run():
            with tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "must-not-exist"
                command = (
                    sys.executable, "-c",
                    f"open({str(marker)!r}, 'w').write('started')",
                )
                runner = RestrictedProcessRunner(
                    allowed_commands=frozenset({command}),
                    limits=ProcessLimits(max_input_bytes=4),
                )
                with self.assertRaisesRegex(ValueError, "input budget"):
                    await runner.run(command, input_data=b"12345")
                self.assertFalse(marker.exists())
        asyncio.run(run())

    def test_stdin_is_closed_when_child_exits_without_reading(self):
        async def run():
            command = (sys.executable, "-c", "print('exited')")
            runner = RestrictedProcessRunner(
                allowed_commands=frozenset({command}),
                limits=ProcessLimits(wall_time_seconds=2),
            )
            result = await runner.run(command, input_data=b"x" * 4096)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout.strip(), b"exited")
        asyncio.run(run())

    def test_timeout_cleans_up_when_child_does_not_consume_stdin(self):
        async def run():
            command = (sys.executable, "-c", "import time; time.sleep(10)")
            runner = RestrictedProcessRunner(
                allowed_commands=frozenset({command}),
                limits=ProcessLimits(max_input_bytes=65536, wall_time_seconds=0.1),
            )
            with self.assertRaises(TimeoutError):
                await runner.run(command, input_data=b"x" * 65536)
        asyncio.run(run())

    def test_input_budget_must_be_positive(self):
        with self.assertRaises(ValueError):
            ProcessLimits(max_input_bytes=0)

    def test_unlisted_executable_is_rejected(self):
        async def run():
            sandbox = RestrictedProcessRunner(allowed_commands=frozenset({(sys.executable, "-c", "pass")}))
            with self.assertRaises(PermissionError):
                await sandbox.run(["/bin/echo", "no"])
        asyncio.run(run())

    def test_output_budget_terminates_child(self):
        async def run():
            sandbox = RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "while True: print('x'*1000)")}),
                limits=ProcessLimits(max_output_bytes=128, wall_time_seconds=5),
            )
            with self.assertRaises(ProcessLimitExceeded):
                await sandbox.run([sys.executable, "-c", "while True: print('x'*1000)"])
        asyncio.run(run())

    def test_wall_clock_budget_terminates_child(self):
        async def run():
            sandbox = RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "import time; time.sleep(10)")}),
                limits=ProcessLimits(wall_time_seconds=0.1),
            )
            with self.assertRaises(TimeoutError):
                await sandbox.run([sys.executable, "-c", "import time; time.sleep(10)"])
        asyncio.run(run())

    def test_arguments_must_match_exact_allowlisted_command(self):
        async def run():
            sandbox = RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "print('approved')")})
            )
            with self.assertRaises(PermissionError):
                await sandbox.run([sys.executable, "-c", "print('unapproved')"])
        asyncio.run(run())

    def test_environment_is_restricted(self):
        async def run():
            sandbox = RestrictedProcessRunner(allowed_commands=frozenset({(sys.executable, "-c", "pass")}))
            with self.assertRaises(ValueError):
                await sandbox.run([sys.executable, "-c", "pass"], env={"LD_PRELOAD": "/tmp/x"})
        asyncio.run(run())

    def test_cooperative_cancellation_terminates_process_group(self):
        async def run():
            from core.agent_runtime.base import TaskCancellationRequested
            requested = False
            async def check():
                return requested
            sandbox = RestrictedProcessRunner(
                allowed_commands=frozenset({(sys.executable, "-c", "import time; time.sleep(10)")}),
                limits=ProcessLimits(wall_time_seconds=5),
            )
            async def request():
                nonlocal requested
                await asyncio.sleep(0.1)
                requested = True
            requester = asyncio.create_task(request())
            with self.assertRaises(TaskCancellationRequested):
                await sandbox.run(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    cancellation_check=check,
                )
            await requester
        asyncio.run(run())

    def test_process_concurrency_limit_rejects_invalid_values(self):
        command = (sys.executable, "-c", "pass")
        for invalid in (0, -1, True, 1.5):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    RestrictedProcessRunner(
                        allowed_commands=frozenset({command}),
                        max_concurrent_processes=invalid,
                    )

    def test_process_concurrency_budget_serializes_launches(self):
        async def run():
            with tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "active"
                first_code = (
                    "import pathlib,time; "
                    f"p=pathlib.Path({str(marker)!r}); p.write_text('active'); "
                    "time.sleep(0.3); p.unlink()"
                )
                second_code = (
                    "import pathlib; "
                    f"print(pathlib.Path({str(marker)!r}).exists())"
                )
                first = (sys.executable, "-c", first_code)
                second = (sys.executable, "-c", second_code)
                runner = RestrictedProcessRunner(
                    allowed_commands=frozenset({first, second}),
                    limits=ProcessLimits(wall_time_seconds=3),
                    max_concurrent_processes=1,
                )
                first_task = asyncio.create_task(runner.run(first))
                for _ in range(100):
                    if marker.exists():
                        break
                    await asyncio.sleep(0.01)
                self.assertTrue(marker.exists(), "first process did not start")
                second_task = asyncio.create_task(runner.run(second))
                first_result, second_result = await asyncio.gather(first_task, second_task)
                self.assertEqual(first_result.returncode, 0)
                self.assertEqual(second_result.returncode, 0)
                self.assertEqual(second_result.stdout.strip(), b"False")
        asyncio.run(run())

    def test_cancelled_queued_process_never_starts(self):
        async def run():
            with tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "must-not-exist"
                first = (sys.executable, "-c", "import time; time.sleep(0.3)")
                second = (
                    sys.executable, "-c",
                    f"open({str(marker)!r},'w').write('started')"
                )
                runner = RestrictedProcessRunner(
                    allowed_commands=frozenset({first, second}),
                    limits=ProcessLimits(wall_time_seconds=3),
                    max_concurrent_processes=1,
                )
                first_task = asyncio.create_task(runner.run(first))
                await asyncio.sleep(0.05)
                queued = asyncio.create_task(runner.run(second))
                await asyncio.sleep(0.05)
                queued.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await queued
                await first_task
                self.assertFalse(marker.exists())
        asyncio.run(run())

    def test_resource_limits_reject_invalid_values(self):
        with self.assertRaises(ValueError):
            ProcessLimits(memory_bytes=0)
        with self.assertRaises(ValueError):
            ProcessLimits(wall_time_seconds=0)
        with self.assertRaises(ValueError):
            ProcessLimits(wall_time_seconds=float("nan"))
        with self.assertRaises(ValueError):
            ProcessLimits(wall_time_seconds=float("inf"))


    def test_work_root_must_not_be_group_or_other_accessible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "work"
            root.mkdir()
            root.chmod(0o755)
            with self.assertRaises(PermissionError):
                RestrictedProcessRunner(
                    allowed_commands=frozenset({(sys.executable, "-c", "pass")}),
                    work_root=root,
                )

    def test_work_root_rejects_symbolic_links(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            target.mkdir(mode=0o700)
            link = Path(directory) / "link"
            link.symlink_to(target, target_is_directory=True)
            with self.assertRaises(ValueError):
                RestrictedProcessRunner(
                    allowed_commands=frozenset({(sys.executable, "-c", "pass")}),
                    work_root=link,
                )

    def test_private_work_root_is_used_for_child_execution(self):
        async def run():
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "private-work"
                root.mkdir(mode=0o700)
                command = (sys.executable, "-c", "import os; print(oct(os.stat('.').st_mode & 0o777))")
                sandbox = RestrictedProcessRunner(allowed_commands=frozenset({command}), work_root=root)
                result = await sandbox.run(list(command))
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout.strip(), b"0o700")
        asyncio.run(run())


    def _assert_pid_stopped(self, pid: int) -> None:
        # A killed orphan can briefly remain as a zombie until the system reaps it.
        for _ in range(40):
            try:
                with open(f"/proc/{pid}/stat", encoding="ascii") as handle:
                    state = handle.read().split()[2]
                if state == "Z":
                    return
            except FileNotFoundError:
                return
            import time
            time.sleep(0.025)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_timeout_kills_descendants_that_inherit_output_pipes(self):
        async def run():
            with tempfile.TemporaryDirectory() as directory:
                pid_file = Path(directory) / "child.pid"
                code = (
                    "import subprocess,sys,time; "
                    "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); "
                    f"open({str(pid_file)!r},'w').write(str(p.pid)); "
                    "time.sleep(30)"
                )
                command = (sys.executable, "-c", code)
                runner = RestrictedProcessRunner(
                    allowed_commands=frozenset({command}),
                    limits=ProcessLimits(wall_time_seconds=0.25),
                )
                with self.assertRaises(TimeoutError):
                    await runner.run(command)
                self.assertTrue(pid_file.exists())
                self._assert_pid_stopped(int(pid_file.read_text()))
        asyncio.run(run())

    def test_timeout_kills_descendant_holding_pipes_after_leader_exits(self):
        async def run():
            with tempfile.TemporaryDirectory() as directory:
                pid_file = Path(directory) / "orphan.pid"
                code = (
                    "import subprocess,sys; "
                    "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); "
                    f"open({str(pid_file)!r},'w').write(str(p.pid))"
                )
                command = (sys.executable, "-c", code)
                runner = RestrictedProcessRunner(
                    allowed_commands=frozenset({command}),
                    limits=ProcessLimits(wall_time_seconds=0.25),
                )
                with self.assertRaises(TimeoutError):
                    await runner.run(command)
                self.assertTrue(pid_file.exists(), "descendant did not start")
                self._assert_pid_stopped(int(pid_file.read_text()))
        asyncio.run(run())

    def test_cancellation_kills_descendants_and_reaps_process_group(self):
        async def run():
            with tempfile.TemporaryDirectory() as directory:
                pid_file = Path(directory) / "child.pid"
                code = (
                    "import subprocess,sys,time; "
                    "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); "
                    f"open({str(pid_file)!r},'w').write(str(p.pid)); "
                    "time.sleep(30)"
                )
                command = (sys.executable, "-c", code)
                runner = RestrictedProcessRunner(
                    allowed_commands=frozenset({command}),
                    limits=ProcessLimits(wall_time_seconds=5),
                )
                async def cancelled():
                    return pid_file.exists()
                from core.agent_runtime.base import TaskCancellationRequested
                with self.assertRaises(TaskCancellationRequested):
                    await runner.run(command, cancellation_check=cancelled)
                self.assertTrue(pid_file.exists())
                self._assert_pid_stopped(int(pid_file.read_text()))
        asyncio.run(run())


    def test_cgroup_mode_check_rejects_group_write_without_proven_supplementary_groups(self):
        from core.agent_runtime.cgroup_v2 import _mode_allows_write
        import stat
        # A different primary GID does not prove the process lacks the file owner's
        # group in its supplementary-group list; reject group-write conservatively.
        self.assertTrue(_mode_allows_write(
            stat.S_IWGRP | stat.S_IRUSR, 0, 100, 200, 300
        ))

    def test_cgroup_mode_check_uses_owner_precedence(self):
        from core.agent_runtime.cgroup_v2 import _mode_allows_write
        import stat
        # POSIX owner permissions take precedence over group/other permissions.
        self.assertFalse(_mode_allows_write(
            stat.S_IWGRP | stat.S_IWOTH | stat.S_IRUSR, 100, 100, 100, 300
        ))

    def test_cgroup_rejects_workload_writable_parent(self):
        from core.agent_runtime.cgroup_v2 import _assert_workload_cannot_write
        import stat
        with patch("core.agent_runtime.cgroup_v2.os.open", return_value=42),              patch("core.agent_runtime.cgroup_v2.os.fstat") as fstat,              patch("core.agent_runtime.cgroup_v2.os.close"):
            fstat.return_value = type("Meta", (), {
                "st_mode": stat.S_IFREG | stat.S_IWUSR,
                "st_uid": 65534,
                "st_gid": 65534,
            })()
            with self.assertRaises(PermissionError):
                _assert_workload_cannot_write(1, "cgroup.procs", 65534, 65534)

    def test_namespace_isolation_requires_cgroup_and_identity(self):
        command = (sys.executable, "-c", "pass")
        with self.assertRaises(SandboxPolicyError):
            RestrictedProcessRunner(
                allowed_commands=frozenset({command}),
                namespace_helper="/bin/true",
                trusted_rootfs="/tmp",
            )

    def test_namespace_helper_and_rootfs_must_be_private(self):
        command = (sys.executable, "-c", "pass")
        with tempfile.TemporaryDirectory() as directory:
            helper = Path(directory) / "helper"
            rootfs = Path(directory) / "rootfs"
            helper.write_text("helper")
            rootfs.mkdir(mode=0o700)
            helper.chmod(0o700)
            with patch("core.agent_runtime.process_sandbox.os.geteuid", return_value=0),                  patch("core.agent_runtime.trusted_rootfs.os.geteuid", return_value=0),                  patch("core.agent_runtime.trusted_rootfs.validate_trusted_rootfs", return_value=rootfs.resolve()):
                with self.assertRaises(SandboxPolicyError):
                    RestrictedProcessRunner(
                        allowed_commands=frozenset({command}),
                        cgroup_root="/delegated/cgroup",
                        workload_identity=ProcessIdentity(65534, 65534),
                        namespace_helper=helper,
                        trusted_rootfs=rootfs,
                    )

    def test_cgroup_requires_dedicated_workload_identity(self):
        command = (sys.executable, "-c", "pass")
        with self.assertRaises(ValueError):
            RestrictedProcessRunner(
                allowed_commands=frozenset({command}),
                cgroup_root="/delegated/cgroup",
            )

    def test_process_identity_rejects_root(self):
        with self.assertRaises(ValueError):
            ProcessIdentity(0, 65534)
        with self.assertRaises(ValueError):
            ProcessIdentity(65534, 0)

    def test_cgroup_child_is_attached_before_allowlisted_command_executes(self):
        # This test requires a genuinely privileged runner because production
        # ownership switching cannot be safely simulated by mocking os.chown.
        if os.geteuid() != 0:
            self.skipTest("cgroup workload-identity execution requires a privileged runner")
        async def run():
            with tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "executed"
                os.chmod(directory, 0o777)
                command = (sys.executable, "-c", f"open({str(marker)!r}, 'w').write('ran')")
                class FakeLease:
                    attached = False
                    closed = False
                    def attach_pre_exec_child(self, pid):
                        if marker.exists():
                            raise AssertionError("target ran before cgroup attachment")
                        self.attached = True
                    terminated = False
                    def terminate_and_wait_empty(self):
                        if not self.attached:
                            raise AssertionError("termination requested before attachment")
                        self.terminated = True
                    def close(self):
                        if not self.terminated:
                            raise AssertionError("lease closed before descendants were terminated")
                        self.closed = True
                    def read_usage(self):
                        return None
                lease = FakeLease()
                with patch("core.agent_runtime.cgroup_v2.CgroupV2Lease.create", return_value=lease) as create, \
                     patch("core.agent_runtime.process_sandbox.os.geteuid", return_value=0), \
                     patch("core.agent_runtime.process_sandbox.os.chown"):
                    runner = RestrictedProcessRunner(
                        allowed_commands=frozenset({command}),
                        limits=ProcessLimits(wall_time_seconds=5),
                        cgroup_root="/delegated/cgroup",
                        workload_identity=ProcessIdentity(65534, 65534),
                    )
                    result = await runner.run(command)
                self.assertEqual(result.returncode, 0)
                self.assertTrue(marker.exists())
                _, kwargs = create.call_args
                self.assertEqual(kwargs["workload_uid"], 65534)
                self.assertEqual(kwargs["workload_gid"], 65534)
                self.assertTrue(lease.attached)
                self.assertTrue(lease.terminated)
                self.assertTrue(lease.closed)
        asyncio.run(run())

    def test_cgroup_attachment_failure_never_releases_child_to_exec(self):
        async def run():
            with tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "must-not-run"
                command = (sys.executable, "-c", f"open({str(marker)!r}, 'w').write('unsafe')")
                class FakeLease:
                    closed = False
                    def attach_pre_exec_child(self, pid):
                        raise PermissionError("simulated cgroup attach failure")
                    def terminate_and_wait_empty(self):
                        return None
                    def close(self):
                        self.closed = True
                    def read_usage(self):
                        return None
                lease = FakeLease()
                with patch("core.agent_runtime.cgroup_v2.CgroupV2Lease.create", return_value=lease), \
                     patch("core.agent_runtime.process_sandbox.os.geteuid", return_value=0), \
                     patch("core.agent_runtime.process_sandbox.os.chown"):
                    runner = RestrictedProcessRunner(
                        allowed_commands=frozenset({command}),
                        limits=ProcessLimits(wall_time_seconds=5),
                        cgroup_root="/delegated/cgroup",
                        workload_identity=ProcessIdentity(65534, 65534),
                    )
                    with self.assertRaises(Exception) as caught:
                        await runner.run(command)
                    exc = caught.exception
                    if isinstance(exc, BaseExceptionGroup):
                        self.assertTrue(any(isinstance(e, PermissionError) for e in exc.exceptions))
                    else:
                        self.assertIsInstance(exc, PermissionError)
                self.assertFalse(marker.exists())
                self.assertTrue(lease.closed)
        asyncio.run(run())


    def test_cgroup_close_is_attempted_when_termination_fails(self):
        class Lease:
            closed = False
            def terminate_and_wait_empty(self):
                raise TimeoutError("simulated cgroup kill timeout")
            def close(self):
                self.closed = True

        lease = Lease()
        async def run():
            with self.assertRaisesRegex(TimeoutError, "kill timeout"):
                await _terminate_and_close_cgroup_safely(lease)
        asyncio.run(run())
        self.assertTrue(lease.closed)

    def test_cgroup_cleanup_preserves_both_termination_and_close_failures(self):
        class Lease:
            def terminate_and_wait_empty(self):
                raise TimeoutError("termination failed")
            def close(self):
                raise RuntimeError("lease remains populated")

        async def run():
            with self.assertRaises(BaseExceptionGroup) as caught:
                await _terminate_and_close_cgroup_safely(Lease())
            self.assertEqual(len(caught.exception.exceptions), 2)
            self.assertIsInstance(caught.exception.exceptions[0], TimeoutError)
            self.assertIsInstance(caught.exception.exceptions[1], RuntimeError)
        asyncio.run(run())

    def test_cgroup_lease_creation_is_cleaned_up_when_caller_is_cancelled(self):
        async def run():
            import time
            from core.agent_runtime.process_sandbox import _create_cgroup_lease_safely
            class FakeLease:
                closed = False
                def close(self):
                    self.closed = True
                def terminate_and_wait_empty(self):
                    return None
            lease = FakeLease()
            def slow_create(*args, **kwargs):
                time.sleep(0.08)
                return lease
            with patch("core.agent_runtime.cgroup_v2.CgroupV2Lease.create",
                       side_effect=slow_create):
                from core.agent_runtime.cgroup_v2 import CgroupV2Limits
                task = asyncio.create_task(
                    _create_cgroup_lease_safely(Path("/delegated/cgroup"), ProcessIdentity(65534, 65534), CgroupV2Limits(memory_max_bytes=16*1024*1024))
                )
                await asyncio.sleep(0.01)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            self.assertTrue(lease.closed)
        asyncio.run(run())


    def test_repeated_cancellation_does_not_cancel_process_cleanup(self):
        async def run():
            cleanup_started = asyncio.Event()
            allow_cleanup = asyncio.Event()
            cleanup_finished = asyncio.Event()

            async def cleanup():
                cleanup_started.set()
                await allow_cleanup.wait()
                cleanup_finished.set()

            async def caller():
                task = asyncio.create_task(cleanup())
                await _await_task_shielded(task)

            task = asyncio.create_task(caller())
            await cleanup_started.wait()
            task.cancel()
            await asyncio.sleep(0)
            task.cancel()
            await asyncio.sleep(0)
            self.assertFalse(cleanup_finished.is_set())
            allow_cleanup.set()
            await asyncio.wait_for(task, timeout=0.5)
            self.assertTrue(cleanup_finished.is_set())

        asyncio.run(run())


    def test_cgroup_resource_limits_are_forwarded_to_lease_creation(self):
        from core.agent_runtime.cgroup_v2 import CgroupV2Limits
        async def run():
            limits = CgroupV2Limits(
                cpu_quota_us=25000, cpu_period_us=100000,
                memory_max_bytes=96 * 1024 * 1024, pids_max=17,
            )
            identity = ProcessIdentity(65534, 65534)
            sentinel = object()
            with patch("core.agent_runtime.cgroup_v2.CgroupV2Lease.create", return_value=sentinel) as create:
                result = await _create_cgroup_lease_safely(Path("/delegated"), identity, limits)
            self.assertIs(result, sentinel)
            args = create.call_args
            self.assertEqual(args.args[2], limits)
            self.assertEqual(args.kwargs, {"workload_uid": 65534, "workload_gid": 65534})
        asyncio.run(run())

    def test_runner_derives_cgroup_memory_limit_from_agent_memory_budget(self):
        from core.agent_runtime.cgroup_v2 import CgroupV2Limits
        command = (sys.executable, "-c", "pass")
        runner = RestrictedProcessRunner(
            allowed_commands=frozenset({command}),
            limits=ProcessLimits(memory_bytes=128 * 1024 * 1024),
        )
        self.assertEqual(runner._cgroup_limits.memory_max_bytes, 128 * 1024 * 1024)
        self.assertIsInstance(runner._cgroup_limits, CgroupV2Limits)

    def test_runner_accepts_explicit_per_agent_cgroup_cpu_memory_and_pid_budget(self):
        from core.agent_runtime.cgroup_v2 import CgroupV2Limits
        command = (sys.executable, "-c", "pass")
        budget = CgroupV2Limits(
            cpu_quota_us=50000, cpu_period_us=100000,
            memory_max_bytes=256 * 1024 * 1024, pids_max=23,
        )
        runner = RestrictedProcessRunner(
            allowed_commands=frozenset({command}), cgroup_limits=budget,
        )
        self.assertEqual(runner._cgroup_limits, budget)

    def test_runner_rejects_untyped_cgroup_budget(self):
        command = (sys.executable, "-c", "pass")
        with self.assertRaises(TypeError):
            RestrictedProcessRunner(
                allowed_commands=frozenset({command}), cgroup_limits={"memory": 10},
            )


if __name__ == "__main__":
    unittest.main()
