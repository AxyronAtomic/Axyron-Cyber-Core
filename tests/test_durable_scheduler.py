from __future__ import annotations

import asyncio
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core.contracts import TaskRequest, TaskResult, TaskStatus
from core.orchestrator.scheduler import DurableScheduler, JobStatus, SQLiteJobStore


class DurableSchedulerTests(unittest.TestCase):
    def test_job_is_durable_and_claimed_once(self):
        async def run(path: Path):
            store = SQLiteJobStore(path)
            task = TaskRequest("scan", "host-a", "principal-a", task_id="task-1")
            created = await store.create(task)
            self.assertEqual(created.status, JobStatus.SCHEDULED)
            reopened = SQLiteJobStore(path)
            first = await store.claim_due("worker-a")
            second = await reopened.claim_due("worker-b")
            self.assertEqual([job.job_id for job in first], [created.job_id])
            self.assertEqual(second, [])
            store.close()
            reopened.close()

        with tempfile.TemporaryDirectory() as d:
            asyncio.run(run(Path(d) / "jobs.db"))

    def test_expired_non_retryable_job_fails_closed(self):
        async def run(path: Path):
            store = SQLiteJobStore(path)
            task = TaskRequest("scan", "host-a", "principal-a", task_id="task-2")
            job = await store.create(task, max_attempts=3, retry_safe=False)
            claimed = await store.claim_due("worker-a", lease_seconds=1)
            self.assertEqual(claimed[0].job_id, job.job_id)
            recovered = await store.recover_expired(
                now=datetime.now(timezone.utc) + timedelta(seconds=2)
            )
            self.assertEqual(recovered, 1)
            record = await store.get(job.job_id)
            self.assertEqual(record.status, JobStatus.FAILED)
            self.assertTrue(record.manual_review_required)
            store.close()

        with tempfile.TemporaryDirectory() as d:
            asyncio.run(run(Path(d) / "jobs.db"))

    def test_expired_retry_safe_job_is_rescheduled(self):
        async def run(path: Path):
            store = SQLiteJobStore(path)
            task = TaskRequest("scan", "host-a", "principal-a", task_id="task-3")
            job = await store.create(task, max_attempts=2, retry_safe=True)
            await store.claim_due("worker-a", lease_seconds=1)
            recovered = await store.recover_expired(
                now=datetime.now(timezone.utc) + timedelta(seconds=2)
            )
            self.assertEqual(recovered, 1)
            record = await store.get(job.job_id)
            self.assertEqual(record.status, JobStatus.SCHEDULED)
            self.assertEqual(record.attempt, 1)
            self.assertFalse(record.manual_review_required)
            store.close()

        with tempfile.TemporaryDirectory() as d:
            asyncio.run(run(Path(d) / "jobs.db"))

    def test_scheduler_executes_and_persists_success(self):
        async def run(path: Path):
            store = SQLiteJobStore(path)
            task = TaskRequest("scan", "host-a", "principal-a", task_id="task-4")
            job = await store.create(task)

            async def executor(request: TaskRequest) -> TaskResult:
                return TaskResult(request.task_id, TaskStatus.SUCCEEDED, output={"ok": True})

            scheduler = DurableScheduler(store, executor)
            self.assertEqual(await scheduler.run_once(), 1)
            record = await store.get(job.job_id)
            self.assertEqual(record.status, JobStatus.SUCCEEDED)
            self.assertEqual(record.attempt, 1)
            store.close()

        with tempfile.TemporaryDirectory() as d:
            asyncio.run(run(Path(d) / "jobs.db"))

    def test_failed_retry_safe_job_retries_then_requires_review(self):
        async def run(path: Path):
            store = SQLiteJobStore(path)
            task = TaskRequest("scan", "host-a", "principal-a", task_id="task-5")
            job = await store.create(task, max_attempts=2, retry_safe=True)

            async def executor(request: TaskRequest) -> TaskResult:
                return TaskResult(request.task_id, TaskStatus.FAILED, error="temporary failure")

            scheduler = DurableScheduler(store, executor)
            await scheduler.run_once()
            first = await store.get(job.job_id)
            self.assertEqual(first.status, JobStatus.SCHEDULED)
            with store._lock:
                store._connection.execute("UPDATE jobs SET run_after=? WHERE job_id=?",
                                             (datetime.now(timezone.utc).isoformat(), job.job_id))
                store._connection.commit()
            await scheduler.run_once()
            second = await store.get(job.job_id)
            self.assertEqual(second.status, JobStatus.FAILED)
            self.assertTrue(second.manual_review_required)
            self.assertEqual(second.attempt, 2)
            store.close()

        with tempfile.TemporaryDirectory() as d:
            asyncio.run(run(Path(d) / "jobs.db"))

    def test_cancel_only_pending_schedule(self):
        async def run(path: Path):
            store = SQLiteJobStore(path)
            job = await store.create(TaskRequest("scan", "host-a", "principal-a"))
            self.assertTrue(await store.cancel(job.job_id))
            self.assertEqual((await store.get(job.job_id)).status, JobStatus.CANCELLED)
            self.assertFalse(await store.cancel(job.job_id))
            store.close()

        with tempfile.TemporaryDirectory() as d:
            asyncio.run(run(Path(d) / "jobs.db"))


if __name__ == "__main__":
    unittest.main()
