"""Tests for bounded TCP connect-only inspection and DNS pinning."""
import socket
import time
import unittest
from unittest.mock import patch

from core.permissions.tool_registry import handler_digest
from security.network_exposure.tcp_inspector import TCPConnectInspector


class TCPConnectInspectorTests(unittest.TestCase):
    def test_connects_only_to_explicitly_allowed_loopback_address(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            port = server.getsockname()[1]
            inspector = TCPConnectInspector(
                allowed_addresses={"localhost": frozenset({"127.0.0.1"})},
                resolver=lambda host, requested_port: ("127.0.0.1",),
            )
            result = inspector("localhost", port)
            self.assertEqual(result["status"], "observed")
            self.assertEqual(result["observations"][0]["status"], "open")
            self.assertEqual(result["observations"][0]["address"], "127.0.0.1")

    def test_ip_literal_skips_dns_resolver_entirely(self):
        def forbidden_resolver(host, port):
            raise AssertionError("IP literals must not trigger DNS")

        inspector = TCPConnectInspector(
            allowed_addresses={"127.0.0.1": frozenset({"127.0.0.1"})},
            resolver=forbidden_resolver,
        )
        with patch("security.network_exposure.tcp_inspector.socket.socket") as create_socket:
            create_socket.side_effect = OSError("connection intentionally unavailable")
            result = inspector("127.0.0.1", 443)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["observations"][0]["address"], "127.0.0.1")
        create_socket.assert_called_once()

    def test_scoped_ipv6_resolver_answer_is_rejected(self):
        inspector = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({"2001:db8::1"})},
            resolver=lambda host, port: ("fe80::1%eth0",),
        )
        result = inspector("example.test", 443)
        self.assertEqual(result["status"], "rejected_resolution")
        self.assertEqual(result["address_count"], 1)

    def test_rejects_unapproved_dns_answer_before_connect(self):
        inspector = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({"192.0.2.10"})},
            resolver=lambda host, port: ("192.0.2.10", "198.51.100.20"),
        )
        result = inspector("example.test", 443)
        self.assertEqual(result["status"], "rejected_resolution")
        self.assertEqual(result["address_count"], 2)

    def test_rejects_unconfigured_host_and_invalid_port(self):
        inspector = TCPConnectInspector(
            allowed_addresses={"127.0.0.1": frozenset({"127.0.0.1"})},
        )
        with self.assertRaises(PermissionError):
            inspector("127.0.0.2", 443)
        with self.assertRaises(ValueError):
            inspector("127.0.0.1", True)

    def test_caps_dns_answers_and_reports_resolution_failure(self):
        too_many = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({
                "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"
            })},
            resolver=lambda host, port: (
                "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"
            ),
        )
        self.assertEqual(too_many("example.test", 443)["status"], "rejected_resolution")
        failed = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({"192.0.2.1"})},
            resolver=lambda host, port: (),
        )
        self.assertEqual(failed("example.test", 443)["status"], "resolution_failed")

    def test_rejects_isolated_resolver_budget_longer_than_inspection_budget(self):
        class BoundedResolver:
            max_duration_seconds = 5.0

            def __call__(self, host, port):
                return ("192.0.2.10",)

        with self.assertRaisesRegex(ValueError, "must not exceed inspector total timeout"):
            TCPConnectInspector(
                allowed_addresses={"example.test": frozenset({"192.0.2.10"})},
                total_timeout_seconds=4.0,
                resolver=BoundedResolver(),
            )

    def test_slow_dns_expires_budget_without_starting_socket_activity(self):
        def slow_resolver(host, port):
            time.sleep(0.12)
            return ("192.0.2.10",)

        inspector = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({"192.0.2.10"})},
            total_timeout_seconds=0.1,
            resolver=slow_resolver,
        )
        with patch("security.network_exposure.tcp_inspector.socket.socket") as create_socket:
            result = inspector("example.test", 443)
        self.assertEqual(result["status"], "deadline_exceeded")
        create_socket.assert_not_called()

    def test_resolver_timeout_is_not_reported_as_dns_negative_answer(self):
        def timed_out(host, port):
            raise TimeoutError("DNS worker exceeded wall-time limit")

        inspector = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({"192.0.2.10"})},
            resolver=timed_out,
        )
        with self.assertRaisesRegex(TimeoutError, "wall-time limit"):
            inspector("example.test", 443)

    def test_socket_creation_failure_is_reported_as_unreachable(self):
        inspector = TCPConnectInspector(allowed_addresses={"127.0.0.1": frozenset({"127.0.0.1"})})
        with patch("security.network_exposure.tcp_inspector.socket.socket", side_effect=OSError("unavailable")):
            result = inspector("127.0.0.1", 443)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["observations"][0]["status"], "unreachable")

    def test_socket_is_closed_when_timeout_configuration_fails(self):
        inspector = TCPConnectInspector(allowed_addresses={"127.0.0.1": frozenset({"127.0.0.1"})})
        fake_socket = unittest.mock.Mock()
        fake_socket.settimeout.side_effect = OSError("timeout setup failed")
        with patch("security.network_exposure.tcp_inspector.socket.socket", return_value=fake_socket):
            result = inspector("127.0.0.1", 443)
        self.assertEqual(result["observations"][0]["status"], "unreachable")
        fake_socket.close.assert_called_once()
    def test_socket_close_failure_fails_closed(self):
        inspector = TCPConnectInspector(
            allowed_addresses={"127.0.0.1": frozenset({"127.0.0.1"})}
        )
        fake_socket = unittest.mock.Mock()
        fake_socket.close.side_effect = OSError("close failed")
        with patch("security.network_exposure.tcp_inspector.socket.socket", return_value=fake_socket):
            with self.assertRaisesRegex(OSError, "close failed"):
                inspector("127.0.0.1", 443)
        fake_socket.close.assert_called_once()

    def test_unexpected_resolver_failure_does_not_become_a_false_observation(self):
        def broken_resolver(host, port):
            raise RuntimeError("resolver implementation failure")

        inspector = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({"192.0.2.10"})},
            resolver=broken_resolver,
        )
        with self.assertRaisesRegex(RuntimeError, "resolver implementation failure"):
            inspector("example.test", 443)

    def test_handler_digest_binds_allowlist_and_timeout_configuration(self):
        resolver = lambda host, port: ("192.0.2.10",)
        first = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({"192.0.2.10"})},
            timeout_seconds=1.0, resolver=resolver,
        )
        changed_scope = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({"192.0.2.11"})},
            timeout_seconds=1.0, resolver=resolver,
        )
        changed_timeout = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({"192.0.2.10"})},
            timeout_seconds=2.0, resolver=resolver,
        )
        changed_deadline = TCPConnectInspector(
            allowed_addresses={"example.test": frozenset({"192.0.2.10"})},
            timeout_seconds=1.0, total_timeout_seconds=2.0, resolver=resolver,
        )
        self.assertNotEqual(handler_digest(first), handler_digest(changed_scope))
        self.assertNotEqual(handler_digest(first), handler_digest(changed_timeout))
        self.assertNotEqual(handler_digest(first), handler_digest(changed_deadline))

    def test_rejects_invalid_timeout_and_address_policy(self):
        with self.assertRaises(ValueError):
            TCPConnectInspector(allowed_addresses={"example.test": frozenset({"192.0.2.1"})},
                                timeout_seconds=10)
        with self.assertRaises(ValueError):
            TCPConnectInspector(allowed_addresses={"example.test": frozenset({"192.0.2.1/24"})})
        with self.assertRaises(ValueError):
            TCPConnectInspector(allowed_addresses={"example.test": frozenset({"192.0.2.1"})},
                                total_timeout_seconds=20)
