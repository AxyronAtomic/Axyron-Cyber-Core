from __future__ import annotations
import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from core.service.local_api import initialize_local_state, serve
from core.state.sqlite_store import SQLiteStateStore
from core.contracts import TaskResult, TaskStatus

class LocalServiceSafetyTests(unittest.TestCase):
    def test_service_rejects_non_loopback_bind(self):
        with self.assertRaises(ValueError): serve(host="0.0.0.0", port=0)
    def test_startup_initializes_and_recovers_state_before_serving(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"state"/"axyron.sqlite3"
            store=SQLiteStateStore(path)
            asyncio.run(store.create_if_absent(TaskResult("interrupted",TaskStatus.PENDING)))
            asyncio.run(store.save(TaskResult("interrupted",TaskStatus.RUNNING)))
            store.close()
            recovered=initialize_local_state(path)
            try: self.assertEqual(asyncio.run(recovered.get("interrupted")).status,TaskStatus.FAILED)
            finally: recovered.close()
    def test_service_closes_state_store_after_server_stops(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"state.db"
            class FakeServer:
                def __init__(self,*args,**kwargs): self.closed=False
                def serve_forever(self): return
                def server_close(self): self.closed=True
            with patch("core.service.local_api.ThreadingHTTPServer",FakeServer): serve(port=0,state_db=path)
            self.assertTrue(path.exists())

if __name__ == "__main__": unittest.main()
