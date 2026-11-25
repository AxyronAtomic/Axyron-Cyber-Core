from __future__ import annotations
import asyncio
import tempfile
import unittest
from pathlib import Path
import threading
from unittest.mock import patch
from core.service.local_api import AssessmentOutboxService, initialize_local_state, serve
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

    def test_assessment_outbox_service_runs_periodically_and_stops(self):
        ticked = threading.Event()
        alerts = []
        class FakeWorker:
            async def run_once(self):
                ticked.set()
                return {"outbox_metrics": {
                    "pending": 2, "due": 1, "delivered": 4,
                    "dead_letter": 1, "oldest_pending_age_seconds": 420.0,
                }}
        service = AssessmentOutboxService(
            FakeWorker(), interval_seconds=1, on_alert=alerts.append,
            alert_oldest_pending_seconds=300,
        )
        service.start()
        self.assertTrue(ticked.wait(2))
        service.stop(timeout=2)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["dead_letter"], 1)
        self.assertNotIn("payload", alerts[0])

    def test_assessment_outbox_service_rejects_invalid_worker_and_interval(self):
        with self.assertRaises(TypeError):
            AssessmentOutboxService(object())
        class FakeWorker:
            async def run_once(self): return {}
        with self.assertRaises(ValueError):
            AssessmentOutboxService(FakeWorker(), interval_seconds=0)

if __name__ == "__main__": unittest.main()
