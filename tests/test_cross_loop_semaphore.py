from __future__ import annotations

import asyncio
import threading
import unittest

from core.agent_runtime.process_sandbox import _CrossLoopSemaphore


class CrossLoopSemaphoreTests(unittest.TestCase):
    def test_concurrency_limit_is_shared_across_independent_event_loops(self):
        semaphore = _CrossLoopSemaphore(1)
        guard = threading.Lock()
        active = 0
        maximum_active = 0
        barrier = threading.Barrier(2)
        failures = []

        async def worker():
            nonlocal active, maximum_active
            barrier.wait(timeout=2)
            async with semaphore:
                with guard:
                    active += 1
                    maximum_active = max(maximum_active, active)
                await asyncio.sleep(0.08)
                with guard:
                    active -= 1

        def run_loop():
            try:
                asyncio.run(worker())
            except BaseException as exc:
                failures.append(exc)

        threads = [threading.Thread(target=run_loop) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)

        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(failures, [])
        self.assertEqual(maximum_active, 1)

    def test_queued_acquire_can_be_cancelled_without_consuming_slot(self):
        async def run():
            semaphore = _CrossLoopSemaphore(1)
            await semaphore.acquire()
            waiting = asyncio.create_task(semaphore.acquire())
            await asyncio.sleep(0.02)
            waiting.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await waiting
            semaphore.release()
            await asyncio.wait_for(semaphore.acquire(), timeout=0.2)
            semaphore.release()

        asyncio.run(run())


    def test_capacity_two_is_shared_across_four_independent_event_loops(self):
        semaphore = _CrossLoopSemaphore(2)
        guard = threading.Lock()
        active = 0
        maximum_active = 0
        barrier = threading.Barrier(4)
        failures = []

        async def worker():
            nonlocal active, maximum_active
            barrier.wait(timeout=2)
            async with semaphore:
                with guard:
                    active += 1
                    maximum_active = max(maximum_active, active)
                await asyncio.sleep(0.08)
                with guard:
                    active -= 1

        def run_loop():
            try:
                asyncio.run(worker())
            except BaseException as exc:
                failures.append(exc)

        threads = [threading.Thread(target=run_loop) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=4)

        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(failures, [])
        self.assertEqual(maximum_active, 2)


if __name__ == "__main__":
    unittest.main()
