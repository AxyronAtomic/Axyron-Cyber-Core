"""Regression tests for the controlled continuous SOC source runner."""
from datetime import datetime, timedelta, timezone
from threading import Event
import unittest

from security.soc.scheduler import SOCSourceSchedule, SOCPollController
from security.soc.runner import SOCSourceRunner, SOCSourceRunnerConfig


class _Source:
    source_id = "siem"


class _Clock:
    def __init__(self):
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


class _Store:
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

    def acquire_source_lease(self, *, principal_id, source_id, owner_id, lease_until):
        key = (principal_id, source_id)
        current = self.rows.get(("lease",) + key)
        now = datetime.now(timezone.utc)
        if current and current["lease_until"] > now and current["owner_id"] != owner_id:
            return False
        self.rows[("lease",) + key] = {"owner_id": owner_id, "lease_until": lease_until}
        return True

    def renew_source_lease(self, *, principal_id, source_id, owner_id, lease_until):
        key = ("lease", principal_id, source_id)
        current = self.rows.get(key)
        if current is None or current["owner_id"] != owner_id:
            return False
        current["lease_until"] = lease_until
        return True

    def release_source_lease(self, *, principal_id, source_id, owner_id):
        key = ("lease", principal_id, source_id)
        current = self.rows.get(key)
        if current is None or current["owner_id"] != owner_id:
            return False
        del self.rows[key]
        return True


class _Monitor:
    def __init__(self):
        from security.soc.source import SOCSourceMonitor

        self._store = _Store()
        self.calls = 0
        self.__class__ = type("TestSOCSourceMonitor", (SOCSourceMonitor,), dict(self.__class__.__dict__))

    def poll_once(self, **kwargs):
        self.calls += 1
        from security.soc.scheduler import SOCPollOutcome
        from security.soc.source import SOCMonitorResult
        from security.soc.triage import IngestionSummary

        ingestion = IngestionSummary(case_id="case", findings_created=0, duplicates_suppressed=0)
        return SOCMonitorResult(
            source_id=kwargs["source"].source_id,
            previous_cursor=None,
            committed_cursor="cursor-1",
            alerts_seen=0,
            alerts_ingested=0,
            duplicate_findings=0,
            ingestion=ingestion,
        )


def _controller(clock):
    monitor = _Monitor()
    return SOCPollController(monitor=monitor, clock=clock), monitor


class SOCSourceRunnerTests(unittest.TestCase):
    def test_single_flight_blocks_same_principal_and_source(self):
        clock = _Clock()
        controller, _ = _controller(clock)
        first = SOCSourceRunner(
            controller=controller, source=_Source(), task_id="t1",
            principal_id="p1", agent_id="a1",
            schedule=SOCSourceSchedule(interval_seconds=30),
            config=SOCSourceRunnerConfig(max_iterations=1),
        )
        second = SOCSourceRunner(
            controller=controller, source=_Source(), task_id="t2",
            principal_id="p1", agent_id="a1",
            schedule=SOCSourceSchedule(interval_seconds=30),
            config=SOCSourceRunnerConfig(max_iterations=1),
        )

        first._acquire_single_flight()
        try:
            with self.assertRaises(RuntimeError):
                second.run()
        finally:
            first._release_single_flight()

    def test_different_principals_are_not_blocked(self):
        clock = _Clock()
        controller1, _ = _controller(clock)
        controller2, _ = _controller(clock)
        first = SOCSourceRunner(
            controller=controller1, source=_Source(), task_id="t1",
            principal_id="p1", agent_id="a1",
            schedule=SOCSourceSchedule(interval_seconds=30),
            config=SOCSourceRunnerConfig(max_iterations=1),
        )
        second = SOCSourceRunner(
            controller=controller2, source=_Source(), task_id="t2",
            principal_id="p2", agent_id="a1",
            schedule=SOCSourceSchedule(interval_seconds=30),
            config=SOCSourceRunnerConfig(max_iterations=1),
        )
        first._acquire_single_flight()
        try:
            summary = second.run()
            self.assertEqual(summary.polls, 1)
        finally:
            first._release_single_flight()

    def test_stop_event_allows_clean_shutdown(self):
        clock = _Clock()
        event = Event()
        event.set()
        controller, _ = _controller(clock)
        runner = SOCSourceRunner(
            controller=controller, source=_Source(), task_id="t1",
            principal_id="p1", agent_id="a1",
            schedule=SOCSourceSchedule(interval_seconds=30),
            config=SOCSourceRunnerConfig(max_iterations=10),
            stop_event=event,
        )
        summary = runner.run()
        self.assertEqual(summary.iterations, 0)
        self.assertTrue(summary.stopped)

    def test_runner_waits_instead_of_busy_polling(self):
        clock = _Clock()
        sleeps = []
        controller, _ = _controller(clock)
        runner = SOCSourceRunner(
            controller=controller, source=_Source(), task_id="t1",
            principal_id="p1", agent_id="a1",
            schedule=SOCSourceSchedule(interval_seconds=30),
            config=SOCSourceRunnerConfig(max_iterations=1),
            sleeper=sleeps.append,
        )
        summary = runner.run()
        self.assertEqual(summary.polls, 1)
        self.assertEqual(sleeps, [30.0])

    def test_durable_lease_blocks_second_owner(self):
        store = _Store()
        until = datetime.now(timezone.utc) + timedelta(seconds=30)
        self.assertTrue(store.acquire_source_lease(
            principal_id="p1", source_id="siem", owner_id="one", lease_until=until
        ))
        self.assertFalse(store.acquire_source_lease(
            principal_id="p1", source_id="siem", owner_id="two", lease_until=until
        ))

    def test_durable_lease_can_be_reclaimed_after_expiry(self):
        store = _Store()
        expired = datetime.now(timezone.utc) - timedelta(seconds=1)
        future = datetime.now(timezone.utc) + timedelta(seconds=30)
        self.assertTrue(store.acquire_source_lease(
            principal_id="p1", source_id="siem", owner_id="one", lease_until=expired
        ))
        self.assertTrue(store.acquire_source_lease(
            principal_id="p1", source_id="siem", owner_id="two", lease_until=future
        ))


if __name__ == "__main__":
    unittest.main()
