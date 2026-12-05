from __future__ import annotations

import asyncio
import multiprocessing
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from core.platform.refresh_lock import InstallationRefreshLock, InstallationRefreshLockError


def _windows_lock_attempt(installation_id: str, queue) -> None:
    async def attempt():
        async with InstallationRefreshLock(installation_id, wait_seconds=0.15):
            return "acquired"

    try:
        queue.put(asyncio.run(attempt()))
    except InstallationRefreshLockError:
        queue.put("blocked")


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux flock implementation")
class LinuxInstallationRefreshLockTests(unittest.TestCase):
    def test_lock_file_is_private_and_regular(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            previous = os.environ.get("XDG_RUNTIME_DIR")
            os.environ["XDG_RUNTIME_DIR"] = directory
            try:
                async def acquire():
                    async with InstallationRefreshLock(str(uuid4())):
                        return True

                self.assertTrue(asyncio.run(acquire()))
                lock_dir = Path(directory) / "axyron-core"
                lock_files = list(lock_dir.iterdir())
                self.assertEqual(len(lock_files), 1)
                info = lock_files[0].stat()
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(lock_dir.stat().st_mode), 0o700)
            finally:
                if previous is None:
                    os.environ.pop("XDG_RUNTIME_DIR", None)
                else:
                    os.environ["XDG_RUNTIME_DIR"] = previous

    def test_second_independent_client_lock_waits_out(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            previous = os.environ.get("XDG_RUNTIME_DIR")
            os.environ["XDG_RUNTIME_DIR"] = directory
            installation_id = str(uuid4())
            try:
                async def contend():
                    first = InstallationRefreshLock(installation_id)
                    await first.__aenter__()
                    try:
                        second = InstallationRefreshLock(installation_id, wait_seconds=0.1)
                        with self.assertRaises(InstallationRefreshLockError):
                            await second.__aenter__()
                    finally:
                        await first.__aexit__(None, None, None)

                asyncio.run(contend())
            finally:
                if previous is None:
                    os.environ.pop("XDG_RUNTIME_DIR", None)
                else:
                    os.environ["XDG_RUNTIME_DIR"] = previous

    def test_missing_runtime_directory_fails_closed(self):
        previous = os.environ.pop("XDG_RUNTIME_DIR", None)
        try:
            async def acquire():
                async with InstallationRefreshLock(str(uuid4())):
                    pass

            with self.assertRaises(InstallationRefreshLockError):
                asyncio.run(acquire())
        finally:
            if previous is not None:
                os.environ["XDG_RUNTIME_DIR"] = previous


@unittest.skipUnless(sys.platform == "win32", "Windows LockFileEx implementation")
class WindowsInstallationRefreshLockTests(unittest.TestCase):
    def test_independent_process_cannot_rotate_same_installation_concurrently(self):
        installation_id = str(uuid4())
        context = multiprocessing.get_context("spawn")
        queue = context.Queue()

        async def contend():
            async with InstallationRefreshLock(installation_id):
                process = context.Process(
                    target=_windows_lock_attempt,
                    args=(installation_id, queue),
                )
                process.start()
                result = await asyncio.to_thread(queue.get, True, 10)
                process.join(10)
                if process.is_alive():
                    process.terminate()
                    process.join()
                    self.fail("child process did not finish the lock attempt")
                self.assertEqual(process.exitcode, 0)
                self.assertEqual(result, "blocked")

        asyncio.run(contend())
        queue.close()
        queue.join_thread()


if __name__ == "__main__":
    unittest.main()
