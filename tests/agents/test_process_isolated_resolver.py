"""Protocol and failure tests for the isolated DNS resolver adapter."""
import asyncio
import contextlib
import io
import json
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from core.agent_runtime.process_sandbox import ProcessLimits, ProcessResult, RestrictedProcessRunner
from security.network_exposure.process_resolver import (
    ProcessIsolatedResolver,
    ResolverExecutionError,
    _DNS_WORKER_SOURCE,
)


class FakeGaiError(Exception):
    def __init__(self, errno):
        self.errno = errno


class ProcessIsolatedResolverTests(unittest.TestCase):
    def make_runner(self, result=None):
        runner = object.__new__(RestrictedProcessRunner)
        runner._limits = ProcessLimits(
            max_input_bytes=2048,
            max_output_bytes=16384,
            wall_time_seconds=2.0,
        )
        runner._allowed = frozenset({ProcessIsolatedResolver.allowed_command()})
        runner.run = AsyncMock(return_value=result or ProcessResult(
            0, b'{"status":"ok","addresses":["192.0.2.10"]}', b"", 0.01
        ))
        return runner

    def _run_worker_with_dns_error(self, error_code):
        def fail_lookup(*args, **kwargs):
            raise FakeGaiError(error_code)

        fake_socket = SimpleNamespace(
            gaierror=FakeGaiError,
            EAI_NONAME=-2,
            EAI_AGAIN=-3,
            EAI_NODATA=-5,
            EAI_SYSTEM=-11,
            SOCK_STREAM=1,
            getaddrinfo=fail_lookup,
        )
        stdin = SimpleNamespace(
            buffer=io.BytesIO(b'{"host":"example.test","port":443}')
        )
        stdout = io.StringIO()
        namespace = {}
        with unittest.mock.patch.dict(sys.modules, {"socket": fake_socket}), \
             unittest.mock.patch("sys.stdin", stdin), \
             contextlib.redirect_stdout(stdout):
            try:
                exec(compile(_DNS_WORKER_SOURCE, "<dns-worker-test>", "exec"), namespace)
            except SystemExit as exc:
                return exc.code, stdout.getvalue()
        self.fail("DNS worker did not exit after the mocked lookup failure")

    def test_worker_converts_permanent_negative_name_result_to_empty_answer(self):
        exit_code, output = self._run_worker_with_dns_error(-2)
        self.assertEqual(exit_code, 0)
        self.assertEqual(json.loads(output), {
            "status": "resolution_failed", "addresses": []
        })

    def test_worker_does_not_convert_temporary_dns_failure_to_empty_answer(self):
        with self.assertRaises(Exception) as caught:
            self._run_worker_with_dns_error(-3)
        self.assertEqual(getattr(caught.exception, "errno", None), -3)

    def test_worker_does_not_convert_system_dns_failure_to_empty_answer(self):
        with self.assertRaises(FakeGaiError) as caught:
            self._run_worker_with_dns_error(-11)
        self.assertEqual(caught.exception.errno, -11)

    def test_worker_converts_eai_nodata_to_empty_answer(self):
        exit_code, output = self._run_worker_with_dns_error(-5)
        self.assertEqual(exit_code, 0)
        self.assertEqual(json.loads(output), {
            "status": "resolution_failed", "addresses": []
        })

    def test_worker_only_converts_permanent_negative_dns_codes_to_empty_answers(self):
        import ast
        tree = ast.parse(_DNS_WORKER_SOURCE)
        handlers = [
            handler
            for node in ast.walk(tree) if isinstance(node, ast.Try)
            for handler in node.handlers
            if isinstance(handler.type, ast.Attribute)
            and isinstance(handler.type.value, ast.Name)
            and handler.type.value.id == "socket"
            and handler.type.attr == "gaierror"
        ]
        self.assertEqual(len(handlers), 1)
        source = ast.get_source_segment(_DNS_WORKER_SOURCE, handlers[0])
        self.assertIn("EAI_NONAME", source)
        self.assertIn("EAI_NODATA", source)
        self.assertIn("if exc.errno not in negative_codes", source)
        self.assertNotIn("except OSError", _DNS_WORKER_SOURCE)

    def test_uses_fixed_command_and_bounded_json_stdin(self):
        runner = self.make_runner()
        resolver = ProcessIsolatedResolver(runner=runner)
        result = resolver("example.test", 443)
        self.assertEqual(result, ("192.0.2.10",))
        args = runner.run.await_args
        self.assertEqual(args.args[0], ProcessIsolatedResolver.allowed_command())
        self.assertEqual(json.loads(args.kwargs["input_data"]), {
            "host": "example.test", "port": 443
        })
        self.assertNotIn("example.test", args.args[0])

    def test_returns_empty_tuple_for_dns_resolution_failure(self):
        runner = self.make_runner(ProcessResult(
            0, b'{"status":"resolution_failed","addresses":[]}', b"", 0.01
        ))
        self.assertEqual(ProcessIsolatedResolver(runner=runner)("example.test", 443), ())

    def test_rejects_worker_answer_count_above_adapter_limit(self):
        runner = self.make_runner(ProcessResult(
            0,
            b'{"status":"ok","addresses":["192.0.2.1","192.0.2.2"]}',
            b"", 0.01,
        ))
        with self.assertRaises(ResolverExecutionError):
            ProcessIsolatedResolver(runner=runner, max_addresses=1)("example.test", 443)

    def test_wraps_process_timeout_without_fallback(self):
        runner = self.make_runner()
        runner.run.side_effect = TimeoutError("worker timeout")
        with self.assertRaisesRegex(ResolverExecutionError, "execution failed") as caught:
            ProcessIsolatedResolver(runner=runner)("example.test", 443)
        self.assertIsInstance(caught.exception.__cause__, TimeoutError)
        runner.run.assert_awaited_once()

    def test_wraps_process_launch_failure_without_fallback(self):
        runner = self.make_runner()
        runner.run.side_effect = OSError("cannot launch worker")
        with self.assertRaisesRegex(ResolverExecutionError, "execution failed") as caught:
            ProcessIsolatedResolver(runner=runner)("example.test", 443)
        self.assertIsInstance(caught.exception.__cause__, OSError)
        runner.run.assert_awaited_once()

    def test_rejects_invalid_response_schema(self):
        runner = self.make_runner(ProcessResult(
            0, b'{"status":"ok","addresses":"192.0.2.10"}', b"", 0.01
        ))
        with self.assertRaises(ResolverExecutionError):
            ProcessIsolatedResolver(runner=runner)("example.test", 443)

    def test_rejects_nonzero_worker_exit(self):
        runner = self.make_runner(ProcessResult(23, b"", b"", 0.01))
        with self.assertRaises(ResolverExecutionError):
            ProcessIsolatedResolver(runner=runner)("example.test", 443)

    def test_rejects_malformed_json_and_unexpected_stderr(self):
        for result in (
            ProcessResult(0, b"not-json", b"", 0.01),
            ProcessResult(0, b'{"status":"ok","addresses":["192.0.2.10"]}', b"warning", 0.01),
        ):
            with self.subTest(result=result):
                runner = self.make_runner(result)
                with self.assertRaises(ResolverExecutionError):
                    ProcessIsolatedResolver(runner=runner)("example.test", 443)

    def test_rejects_scoped_and_noncanonical_ip_answers(self):
        for address in ("fe80::1%eth0", "192.000.2.10", "not-an-ip"):
            payload = json.dumps({"status": "ok", "addresses": [address]}).encode()
            runner = self.make_runner(ProcessResult(0, payload, b"", 0.01))
            with self.subTest(address=address):
                with self.assertRaises(ResolverExecutionError):
                    ProcessIsolatedResolver(runner=runner)("example.test", 443)

    def test_rejects_unapproved_worker_command_and_weak_limits(self):
        runner = self.make_runner()
        runner._allowed = frozenset()
        with self.assertRaises(PermissionError):
            ProcessIsolatedResolver(runner=runner)
        runner = self.make_runner()
        runner._limits = ProcessLimits(max_input_bytes=100, max_output_bytes=16384)
        with self.assertRaises(ValueError):
            ProcessIsolatedResolver(runner=runner)

    def test_rejects_execution_from_active_event_loop(self):
        runner = self.make_runner()
        resolver = ProcessIsolatedResolver(runner=runner)

        async def invoke():
            with self.assertRaisesRegex(RuntimeError, "active event loop"):
                resolver("example.test", 443)

        asyncio.run(invoke())

    def test_identity_material_binds_exact_command_and_resource_limits(self):
        resolver = ProcessIsolatedResolver(runner=self.make_runner())
        material = json.loads(resolver.__axyron_identity_material__)
        self.assertEqual(material["command"], list(ProcessIsolatedResolver.allowed_command()))
        self.assertEqual(material["process_limits"]["wall_time_seconds"], 2.0)
        self.assertEqual(material["process_limits"]["memory_bytes"], 512 * 1024 * 1024)

    def test_binds_worker_and_limits_into_identity_material(self):
        resolver = ProcessIsolatedResolver(runner=self.make_runner())
        self.assertIn("worker_source_sha256", resolver.__axyron_identity_material__)
        self.assertIn('"wall_time_seconds":2.0', resolver.__axyron_identity_material__)


if __name__ == "__main__":
    unittest.main()
