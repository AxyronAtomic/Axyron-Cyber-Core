from __future__ import annotations
import asyncio
import tempfile
import unittest
import threading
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
    def test_cancellation_request_is_durable_and_rejected_for_terminal_tasks(self):
        async def run(path):
            store=SQLiteStateStore(path)
            await store.create_if_absent(TaskResult("cancel-me",TaskStatus.PENDING))
            self.assertTrue(await store.request_cancel("cancel-me"))
            self.assertTrue(await store.is_cancel_requested("cancel-me"))
            store.close()
            reopened=SQLiteStateStore(path)
            self.assertTrue(await reopened.is_cancel_requested("cancel-me"))
            await reopened.save(TaskResult("cancel-me",TaskStatus.RUNNING))
            await reopened.save(TaskResult("cancel-me",TaskStatus.CANCELLED))
            self.assertFalse(await reopened.request_cancel("cancel-me"))
            reopened.close()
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
    def test_checkpoints_are_append_only_sequenced_and_verifiable(self):
        async def run(path):
            store=SQLiteStateStore(path)
            await store.create_if_absent(TaskResult("checkpoint-task",TaskStatus.PENDING))
            await store.save(TaskResult("checkpoint-task",TaskStatus.RUNNING))
            first=await store.save_checkpoint("checkpoint-task",{"step":1,"cursor":"alpha"})
            second=await store.save_checkpoint("checkpoint-task",{"step":2,"cursor":"beta"})
            self.assertEqual([first.sequence,second.sequence],[1,2])
            self.assertTrue(await store.verify_checkpoint(first))
            self.assertEqual(len(await store.list_checkpoints("checkpoint-task")),2)
            forged=type(first)(first.checkpoint_id,first.task_id,first.sequence,{"step":99},first.digest,first.created_at)
            self.assertFalse(await store.verify_checkpoint(forged))
            self.assertTrue(await store.integrity_check())
            store.close()
        with tempfile.TemporaryDirectory() as d: asyncio.run(run(Path(d)/"state.db"))

    def test_checkpoint_requires_running_task_and_is_size_limited(self):
        async def run(path):
            store=SQLiteStateStore(path)
            await store.create_if_absent(TaskResult("pending",TaskStatus.PENDING))
            with self.assertRaises(ValueError):
                await store.save_checkpoint("pending",{"step":1})
            await store.save(TaskResult("pending",TaskStatus.RUNNING))
            with self.assertRaises(ValueError):
                await store.save_checkpoint("pending",{"blob":"x"*(1024*1024)})
            store.close()
        with tempfile.TemporaryDirectory() as d: asyncio.run(run(Path(d)/"state.db"))

    def test_schema_v1_migrates_to_cancellation_schema_v3(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"state.db"; con=sqlite3.connect(path)
            con.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)")
            con.execute("INSERT INTO metadata VALUES('schema_version','1')")
            con.commit(); con.close()
            store=SQLiteStateStore(path)
            version=store._connection.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()[0]
            self.assertEqual(version,"3")
            self.assertTrue(store._connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='checkpoints'").fetchone())
            self.assertTrue(store._connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cancellation_requests'").fetchone())
            store.close()

    def test_store_rejects_unknown_schema(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"state.db"; con=sqlite3.connect(path)
            con.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)")
            con.execute("INSERT INTO metadata VALUES('schema_version','999')"); con.commit(); con.close()
            with self.assertRaises(RuntimeError): SQLiteStateStore(path)

    def test_sqlite_io_does_not_block_event_loop(self):
        async def run(path):
            store=SQLiteStateStore(path)
            entered=threading.Event()
            release=threading.Event()
            def hold_lock():
                with store._lock:
                    entered.set()
                    release.wait(timeout=2)
            holder=threading.Thread(target=hold_lock)
            holder.start()
            self.assertTrue(await asyncio.to_thread(entered.wait,1))
            operation=asyncio.create_task(store.get("missing"))
            await asyncio.sleep(0.03)
            self.assertFalse(operation.done())
            heartbeat=asyncio.Event()
            asyncio.get_running_loop().call_soon(heartbeat.set)
            await asyncio.wait_for(heartbeat.wait(),timeout=0.2)
            release.set()
            holder.join(timeout=1)
            self.assertIsNone(await operation)
            store.close()
        with tempfile.TemporaryDirectory() as d:
            asyncio.run(run(Path(d)/"state.db"))

    def test_principal_scoped_task_metadata_is_atomic_and_isolated(self):
        async def run(path):
            store = SQLiteStateStore(path)
            from core.contracts import TaskRequest
            alice = TaskRequest("scan", "host-a", "alice", task_id="alice-task")
            bob = TaskRequest("scan", "host-b", "bob", task_id="bob-task")
            self.assertTrue(await store.create_task(alice, principal_id="alice"))
            self.assertTrue(await store.create_task(bob, principal_id="bob"))
            alice_rows = await store.list_task_views("alice")
            bob_rows = await store.list_task_views("bob")
            self.assertEqual(alice_rows[0][:5], ("alice-task", "scan", "host-a", "pending", "alice"))
            self.assertEqual([row[0] for row in alice_rows], ["alice-task"])
            self.assertEqual([row[0] for row in bob_rows], ["bob-task"])
            store.close()
        with tempfile.TemporaryDirectory() as d:
            asyncio.run(run(Path(d) / "state.db"))

    def test_schema_v4_migrates_to_task_metadata_schema_v5(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.db"
            con = sqlite3.connect(path)
            con.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)")
            con.execute("INSERT INTO metadata VALUES('schema_version','4')")
            con.commit()
            con.close()
            store = SQLiteStateStore(path)
            version = store._connection.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()[0]
            self.assertEqual(version, "5")
            self.assertTrue(store._connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_metadata'"
            ).fetchone())
            store.close()

    def test_closed_store_rejects_access(self):
        with tempfile.TemporaryDirectory() as d:
            store=SQLiteStateStore(Path(d)/"state.db"); store.close()
            with self.assertRaises(RuntimeError): asyncio.run(store.get("missing"))

if __name__ == "__main__": unittest.main()
