from __future__ import annotations
import asyncio, sqlite3, tempfile, unittest
from pathlib import Path
from core.memory import SQLiteOperationalMemoryStore

class OperationalMemoryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name)/"memory.sqlite3"
        self.store=SQLiteOperationalMemoryStore(self.path)
    def tearDown(self):
        asyncio.run(self.store.close())
        self.temp.cleanup()
    def test_append_query_and_verify_case_history(self):
        async def run():
            first=await self.store.append(case_id="case-1",task_id="task-1",principal_id="analyst",source="alert",content="Suspicious login",metadata={"severity":"high"})
            second=await self.store.append(case_id="case-1",task_id="task-2",principal_id="analyst",source="note",content="Reviewed event")
            items=await self.store.list_for_case("case-1",principal_id="analyst")
            self.assertEqual([x.memory_id for x in items],[first.memory_id,second.memory_id])
            self.assertEqual((await self.store.list_for_task("task-1",principal_id="analyst"))[0].content,"Suspicious login")
            self.assertTrue(await self.store.verify())
        asyncio.run(run())
    def test_rejects_invalid_and_oversized_entries(self):
        async def run():
            with self.assertRaises(ValueError):
                await self.store.append(case_id="",task_id="t",principal_id="p",source="alert",content="x")
            with self.assertRaises(ValueError):
                await self.store.append(case_id="c",task_id="t",principal_id="p",source="alert",content="x"*65537)
            with self.assertRaises(ValueError): await self.store.list_for_case("c",principal_id="p",limit=0)
        asyncio.run(run())
    def test_retrieval_isolated_by_principal(self):
        async def run():
            await self.store.append(case_id="shared",task_id="t1",principal_id="alice",source="note",content="Exposed service")
            await self.store.append(case_id="shared",task_id="t2",principal_id="bob",source="note",content="Exposed service")
            self.assertEqual([x.principal_id for x in await self.store.list_for_case("shared",principal_id="alice")],["alice"])
            self.assertEqual([x.principal_id for x in await self.store.search("exposed",principal_id="alice")],["alice"])
            self.assertEqual(await self.store.search("exposed",principal_id="mallory"),[])
            with self.assertRaises(ValueError):
                await self.store.search("exposed",principal_id="")
        asyncio.run(run())

    def test_detects_database_tampering(self):
        async def run():
            await self.store.append(case_id="c",task_id="t",principal_id="p",source="alert",content="Original")
            self.assertTrue(await self.store.verify())
            with sqlite3.connect(self.path) as db: db.execute("UPDATE operational_memory SET content='altered'")
            self.assertFalse(await self.store.verify())
        asyncio.run(run())
    def test_survives_reopen(self):
        async def run():
            await self.store.append(case_id="c",task_id="t",principal_id="p",source="finding",content="Persisted")
            await self.store.close()
            reopened=SQLiteOperationalMemoryStore(self.path)
            self.assertEqual((await reopened.list_for_case("c",principal_id="p"))[0].content,"Persisted")
            self.assertTrue(await reopened.verify())
            await reopened.close()
        asyncio.run(run())

if __name__=="__main__": unittest.main()
