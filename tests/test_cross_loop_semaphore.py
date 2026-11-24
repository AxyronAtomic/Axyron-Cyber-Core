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


    def test_waiters_are_served_in_fifo_order(self):
        async def run():
            semaphore = _CrossLoopSemaphore(1)
            await semaphore.acquire()
            first_entered = asyncio.Event()
            release_first = asyncio.Event()
            second_entered = asyncio.Event()

            async def first():
                async with semaphore:
                    first_entered.set()
                    await release_first.wait()

            async def second():
                async with semaphore:
                    second_entered.set()

            first_task = asyncio.create_task(first())
            await asyncio.sleep(0.02)
            second_task = asyncio.create_task(second())
            await asyncio.sleep(0.02)

            semaphore.release()
            await asyncio.wait_for(first_entered.wait(), timeout=0.5)
            self.assertFalse(second_entered.is_set())
            release_first.set()
            await asyncio.wait_for(second_entered.wait(), timeout=0.5)
            await asyncio.gather(first_task, second_task)

        asyncio.run(run())

    def test_cancelled_front_waiter_does_not_block_following_waiter(self):
        async def run():
            semaphore = _CrossLoopSemaphore(1)
            await semaphore.acquire()
            cancelled = asyncio.create_task(semaphore.acquire())
            await asyncio.sleep(0.02)
            following_entered = asyncio.Event()

            async def following():
                async with semaphore:
                    following_entered.set()

            following_task = asyncio.create_task(following())
            await asyncio.sleep(0.02)
            cancelled.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await cancelled
            semaphore.release()
            await asyncio.wait_for(following_entered.wait(), timeout=0.5)
            await following_task

        asyncio.run(run())


    def test_capacity_must_be_a_positive_non_boolean_integer(self):
        for invalid in (0, -1, True, 1.5, "2"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    _CrossLoopSemaphore(invalid)

    def test_release_without_acquisition_is_rejected(self):
        semaphore = _CrossLoopSemaphore(1)
        with self.assertRaisesRegex(ValueError, "released too many times"):
            semaphore.release()

    def test_releasing_exact_capacity_restores_all_slots(self):
        semaphore = _CrossLoopSemaphore(2)
        semaphore.acquire_sync_for_test = None
        async def run():
            await semaphore.acquire()
            await semaphore.acquire()
            semaphore.release()
            semaphore.release()
            await asyncio.wait_for(semaphore.acquire(), timeout=0.2)
            await asyncio.wait_for(semaphore.acquire(), timeout=0.2)
            semaphore.release()
            semaphore.release()
        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
