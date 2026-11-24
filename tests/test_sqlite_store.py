from __future__ import annotations
import asyncio
import tempfile
import unittest
from pathlib import Path
from core.contracts import TaskResult, TaskStatus
from core.state.sqlite_store import SQLiteStateStore

class SQLiteStateStoreTests(unittest.TestCase):
    def test_atomic_create_and_guarded_lifecycle(self):
        async def run(path):
            store=SQLiteStateStore(path)
            pending=TaskResult("task-1",TaskStatus.PENDING)
            self.assertTrue(await store.create_if_absent(pending))
            self.assertFalse(await store.create_if_absent(pending))
            await store.save(TaskResult("task-1",TaskStatus.RUNNING))
            await store.save(TaskResult("task-1",TaskStatus.SUCCEEDED,output={"ok":True}))
            self.assertEqual((await store.get("task-1")).output,{"ok":True})
            with self.assertRaises(ValueError): await store.save(TaskResult("task-1",TaskStatus.RUNNING))
            self.assertTrue(await store.integrity_check())
            store.close()
        with tempfile.TemporaryDirectory() as d: asyncio.run(run(Path(d)/"state.db"))
    def test_recovery_marks_running_failed_without_replay(self):
        async def run(path):
            store=SQLiteStateStore(path)
            await store.create_if_absent(TaskResult("interrupted",TaskStatus.PENDING))
            await store.save(TaskResult("interrupted",TaskStatus.RUNNING))
            self.assertEqual(await store.recover_interrupted_tasks(),1)
            result=await store.get("interrupted")
            self.assertEqual(result.status,TaskStatus.FAILED)
            self.assertIn("human review",result.error)
            self.assertEqual(await store.recover_interrupted_tasks(),0)
            store.close()
        with tempfile.TemporaryDirectory() as d: asyncio.run(run(Path(d)/"state.db"))
    def test_two_connections_cannot_reserve_same_task(self):
        async def run(path):
            first=SQLiteStateStore(path); second=SQLiteStateStore(path)
            result=TaskResult("shared-task",TaskStatus.PENDING)
            outcomes=await asyncio.gather(first.create_if_absent(result),second.create_if_absent(result))
            self.assertEqual(sorted(outcomes),[False,True])
            first.close(); second.close()
        with tempfile.TemporaryDirectory() as d: asyncio.run(run(Path(d)/"state.db"))
    def test_pending_task_is_recovered_after_interrupted_admission(self):
        async def run(path):
            store=SQLiteStateStore(path)
            await store.create_if_absent(TaskResult("pending-task",TaskStatus.PENDING))
            self.assertEqual(await store.recover_interrupted_tasks(),1)
            recovered=await store.get("pending-task")
            self.assertEqual(recovered.status,TaskStatus.FAILED)
            store.close()
        with tempfile.TemporaryDirectory() as d: asyncio.run(run(Path(d)/"state.db"))
    def test_store_rejects_unknown_schema(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"state.db"; con=sqlite3.connect(path)
            con.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)")
            con.execute("INSERT INTO metadata VALUES('schema_version','999')"); con.commit(); con.close()
            with self.assertRaises(RuntimeError): SQLiteStateStore(path)
    def test_closed_store_rejects_access(self):
        with tempfile.TemporaryDirectory() as d:
            store=SQLiteStateStore(Path(d)/"state.db"); store.close()
            with self.assertRaises(RuntimeError): asyncio.run(store.get("missing"))

if __name__ == "__main__": unittest.main()
