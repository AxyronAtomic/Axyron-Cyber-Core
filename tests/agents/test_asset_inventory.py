"""Durable asset inventory integrity and lifecycle tests."""
import tempfile
import unittest
from pathlib import Path

from security.asset_discovery.inventory import SQLiteAssetInventoryStore

class AssetInventoryStoreTests(unittest.TestCase):
    def test_append_readback_reopen_and_hash_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventory.sqlite3"
            store = SQLiteAssetInventoryStore(path)
            first = store.append(task_id="task-1", principal_id="operator",
                                 target="example.com", result={"ports": [80]})
            second = store.append(task_id="task-2", principal_id="operator",
                                  target="example.com", result={"ports": [443]})
            self.assertEqual(len(store.list_for_target("example.com")), 2)
            self.assertEqual(len(store.list_for_task("task-1")), 1)
            self.assertEqual(second.previous_digest, first.digest)
            self.assertTrue(store.verify())
            store.close()
            reopened = SQLiteAssetInventoryStore(path)
            self.assertEqual(len(reopened.list_for_target("example.com")), 2)
            self.assertTrue(reopened.verify())
            reopened.close()

    def test_rejects_oversized_or_non_json_results(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteAssetInventoryStore(Path(directory) / "inventory.sqlite3")
            with self.assertRaises(ValueError):
                store.append(task_id="t", principal_id="p", target="host",
                             result={"large": "x" * 70000})
            with self.assertRaises(ValueError):
                store.append(task_id="t", principal_id="p", target="host",
                             result={"not_finite": float("nan")})
            store.close()


    def test_change_detection_is_conservative_for_partial_snapshots(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteAssetInventoryStore(Path(directory) / "inventory.sqlite3")
            first = store.append(task_id="t1", principal_id="p", target="host",
                                 result={"ports": [80], "service": {"name": "http", "banner": "v1"}})
            new_asset = store.compare_latest("new-host", {"ports": [22]})
            self.assertEqual(new_asset.status, "new")
            changed = store.compare_latest("host", {"ports": [80, 443],
                                                     "service": {"name": "http", "banner": "v2"}})
            self.assertEqual(changed.status, "changed")
            self.assertIn("ports", changed.changed_fields)
            self.assertIn("service.banner", changed.changed_fields)
            self.assertEqual(changed.baseline_observation_id, first.observation_id)
            # Omitted keys in a partial result are not reported as removals.
            partial = store.compare_latest("host", {"service": {"name": "http"}})
            self.assertEqual(partial.added_fields, ())
            self.assertEqual(partial.changed_fields, ())
            same = store.compare_latest("host", {"ports": [80], "service": {"name": "http", "banner": "v1"}})
            self.assertEqual(same.status, "unchanged")
            store.close()


    def test_latest_inventory_and_target_queries(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteAssetInventoryStore(Path(directory) / "inventory.sqlite3")
            store.append(task_id="t1", principal_id="p", target="a.example", result={"v": 1})
            latest = store.append(task_id="t2", principal_id="p", target="a.example", result={"v": 2})
            store.append(task_id="t3", principal_id="p", target="b.example", result={"v": 1})
            self.assertEqual(store.list_targets(), ("a.example", "b.example"))
            current = store.latest_for_target("a.example")
            self.assertEqual(current.observation_id, latest.observation_id)
            inventory = store.latest_inventory()
            self.assertEqual([item.target for item in inventory], ["a.example", "b.example"])
            self.assertEqual(inventory[0].result, {"v": 2})
            self.assertIsNone(store.latest_for_target("missing.example"))
            store.close()

    def test_closed_store_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteAssetInventoryStore(Path(directory) / "inventory.sqlite3")
            store.close()
            with self.assertRaises(RuntimeError):
                store.verify()
