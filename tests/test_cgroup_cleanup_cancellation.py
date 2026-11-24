from __future__ import annotations

import asyncio
import threading
import unittest

from core.agent_runtime.process_sandbox import _terminate_and_close_cgroup_safely


class CgroupCleanupCancellationTests(unittest.TestCase):
    def test_cancellation_does_not_abandon_cgroup_close(self):
        async def run():
            termination_started = threading.Event()
            allow_termination_to_finish = threading.Event()

            class Lease:
                closed = False

                def terminate_and_wait_empty(self):
                    termination_started.set()
                    if not allow_termination_to_finish.wait(timeout=2):
                        raise TimeoutError("test did not release termination")

                def close(self):
                    self.closed = True

            lease = Lease()
            cleanup = asyncio.create_task(_terminate_and_close_cgroup_safely(lease))
            self.assertTrue(await asyncio.to_thread(termination_started.wait, 1))
            cleanup.cancel()
            allow_termination_to_finish.set()

            with self.assertRaises(asyncio.CancelledError):
                await cleanup
            self.assertTrue(lease.closed)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
