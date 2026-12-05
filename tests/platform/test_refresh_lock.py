from __future__ import annotations

import asyncio
import multiprocessing
import os
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from uuid import uuid4

from core.platform.refresh_lock import InstallationRefreshLock, InstallationRefreshLockError


def _windows_lock_contention_worker(installation_id: str, result_queue) -> None:
    async def attempt() -> None:
        try:
            async with InstallationRefreshLock(installation_id, wait_seconds=0.25):
                result_queue.put("acquired")
        except InstallationRefreshLockError:
            result_queue.put("blocked")

    asyncio.run(attempt())


class InstallationRefreshLockTests(unittest.TestCase):
    def test_lock_file_is_private_and_regular(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("Linux filesystem lock test")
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
        if not sys.platform.startswith("linux"):
            self.skipTest("Linux filesystem lock test")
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
        if not sys.platform.startswith("linux"):
            self.skipTest("Linux filesystem lock test")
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

    @unittest.skipUnless(sys.platform == "darwin", "macOS flock implementation")
    def test_macos_lock_uses_private_owned_cache_path_and_serializes_clients(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            installation_id = str(uuid4())

            async def contend():
                with patch("core.platform.refresh_lock.Path.home", return_value=Path(directory)):
                    first = InstallationRefreshLock(installation_id)
                    await first.__aenter__()
                    try:
                        lock_dir = Path(directory) / "Library" / "Caches" / "Axyron-Core" / "locks"
                        lock_files = list(lock_dir.iterdir())
                        self.assertEqual(len(lock_files), 1)
                        lock_info = lock_files[0].stat()
                        self.assertTrue(stat.S_ISREG(lock_info.st_mode))
                        self.assertEqual(stat.S_IMODE(lock_info.st_mode), 0o600)
                        self.assertEqual(stat.S_IMODE(lock_dir.stat().st_mode), 0o700)

                        second = InstallationRefreshLock(installation_id, wait_seconds=0.1)
                        with self.assertRaises(InstallationRefreshLockError):
                            await second.__aenter__()
                    finally:
                        await first.__aexit__(None, None, None)

            asyncio.run(contend())

    @unittest.skipUnless(sys.platform == "win32", "Windows named-mutex integration test")
    def test_windows_mutex_serializes_independent_processes(self):
        installation_id = str(uuid4())
        context = multiprocessing.get_context("spawn")
        result_queue = context.Queue()

        async def hold_lock():
            async with InstallationRefreshLock(installation_id):
                process = context.Process(
                    target=_windows_lock_contention_worker,
                    args=(installation_id, result_queue),
                )
                process.start()
                result = result_queue.get(timeout=10)
                process.join(timeout=10)
                self.assertFalse(process.is_alive())
                self.assertEqual(process.exitcode, 0)
                self.assertEqual(result, "blocked")

        asyncio.run(hold_lock())


if __name__ == "__main__":
    unittest.main()
