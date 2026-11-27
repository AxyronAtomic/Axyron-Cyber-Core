"""Regression tests for bounded SOC polling and failure backoff."""
from datetime import datetime, timedelta, timezone
import unittest

from security.soc.http_source import SOCConnectorTransportError
from security.soc.scheduler import SOCSourceSchedule, SOCPollController


class _Source:
    source_id = "siem"


class _Clock:
    def __init__(self):
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


class _TestMonitorMixin:
    calls = 0
    failures = []

    def poll_once(self, **kwargs):
        self.calls += 1
        if self.failures:
            raise self.failures.pop(0)
        return object()


from security.soc.source import SOCSourceMonitor


class _StateStore:
    def __init__(self):
        self.rows = {}

    def get_source_runtime(self, *, principal_id, source_id):
        return self.rows.get((principal_id, source_id))

    def save_source_runtime(self, **kwargs):
        self.rows[(kwargs["principal_id"], kwargs["source_id"])] = {
            "consecutive_failures": kwargs["consecutive_failures"],
            "next_poll_at": kwargs["next_poll_at"],
            "last_success_at": kwargs["last_success_at"],
            "last_error": kwargs["last_error"],
        }


class _Monitor(_TestMonitorMixin, SOCSourceMonitor):
    def __init__(self):
        self.calls = 0
        self.failures = []
        self._store = _StateStore()


class SOCPollControllerTests(unittest.TestCase):
    def test_not_due_does_not_poll_twice(self):
        clock = _Clock()
        monitor = _Monitor()
        controller = SOCPollController(monitor=monitor, clock=clock)
        schedule = SOCSourceSchedule(interval_seconds=30)

        first = controller.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        )
        second = controller.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        )

        self.assertTrue(first.success)
        self.assertFalse(second.polled)
        self.assertEqual(monitor.calls, 1)

    def test_exponential_backoff_is_bounded(self):
        clock = _Clock()
        monitor = _Monitor()
        monitor.failures = [RuntimeError("one"), RuntimeError("two"), RuntimeError("three")]
        controller = SOCPollController(monitor=monitor, clock=clock)
        schedule = SOCSourceSchedule(interval_seconds=10, max_backoff_seconds=25)

        first = controller.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        )
        clock.advance(10)
        second = controller.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        )
        clock.advance(20)
        third = controller.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        )

        # first failed at t0: next = t0+10
        t0 = clock.now - timedelta(seconds=30)  # initial
        self.assertEqual(first.next_poll_at, t0 + timedelta(seconds=10))
        self.assertEqual(second.consecutive_failures, 2)
        # second failed at t0+10: next = (t0+10)+20 = t0+30
        self.assertEqual(second.next_poll_at, t0 + timedelta(seconds=30))
        self.assertEqual(third.consecutive_failures, 3)
        # third failed at t0+30: next = (t0+30)+25 (bounded by max_backoff_seconds=25) = t0+55
        self.assertEqual(third.next_poll_at, t0 + timedelta(seconds=55))
        self.assertEqual((third.next_poll_at - clock.now).total_seconds(), 25)

    def test_retry_after_is_honored_without_retrying_inline(self):
        clock = _Clock()
        monitor = _Monitor()
        monitor.failures = [SOCConnectorTransportError("rate limited", retry_after_seconds=40)]
        controller = SOCPollController(monitor=monitor, clock=clock)
        schedule = SOCSourceSchedule(interval_seconds=10, max_backoff_seconds=60)

        outcome = controller.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        )

        self.assertFalse(outcome.success)
        self.assertEqual((outcome.next_poll_at - clock.now).total_seconds(), 40)
        self.assertEqual(monitor.calls, 1)

    def test_success_resets_failure_count_and_uses_interval(self):
        clock = _Clock()
        monitor = _Monitor()
        monitor.failures = [RuntimeError("temporary")]
        controller = SOCPollController(monitor=monitor, clock=clock)
        schedule = SOCSourceSchedule(interval_seconds=15, max_backoff_seconds=60)

        failed = controller.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        )
        clock.advance(10)
        self.assertFalse(controller.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        ).polled)
        clock.advance(10)
        success = controller.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        )

        self.assertEqual(failed.consecutive_failures, 1)
        self.assertTrue(success.success)
        self.assertEqual(success.consecutive_failures, 0)
        self.assertEqual((success.next_poll_at - clock.now).total_seconds(), 15)

    def test_runtime_state_survives_controller_recreation(self):
        clock = _Clock()
        monitor = _Monitor()
        monitor.failures = [RuntimeError("temporary")]
        schedule = SOCSourceSchedule(interval_seconds=30)

        first = SOCPollController(monitor=monitor, clock=clock)
        failed = first.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        )

        second = SOCPollController(monitor=monitor, clock=clock)
        restored = second.state(principal_id="p1", source_id="siem")

        self.assertEqual(failed.consecutive_failures, 1)
        self.assertIsNotNone(restored)
        self.assertEqual(restored.consecutive_failures, 1)
        self.assertEqual(restored.next_poll_at, failed.next_poll_at)
        self.assertFalse(second.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        ).polled)
        self.assertEqual(monitor.calls, 1)

    def test_principal_state_is_isolated(self):
        clock = _Clock()
        monitor = _Monitor()
        monitor.failures = [RuntimeError("p1 only")]
        controller = SOCPollController(monitor=monitor, clock=clock)
        schedule = SOCSourceSchedule(interval_seconds=30)

        p1 = controller.run_once(
            source=_Source(), task_id="t1", principal_id="p1",
            agent_id="a1", schedule=schedule,
        )
        p2 = controller.run_once(
            source=_Source(), task_id="t2", principal_id="p2",
            agent_id="a1", schedule=schedule,
        )

        self.assertFalse(p1.success)
        self.assertTrue(p2.success)
        self.assertEqual(controller.state(principal_id="p1", source_id="siem").consecutive_failures, 1)
        self.assertEqual(controller.state(principal_id="p2", source_id="siem").consecutive_failures, 0)


if __name__ == "__main__":
    unittest.main()
