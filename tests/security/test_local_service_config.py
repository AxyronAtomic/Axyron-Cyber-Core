from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from core.service.config import load_local_service_config


class LocalServiceConfigTests(unittest.TestCase):
    def test_loads_valid_loopback_config(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "service.json"
            path.write_text(json.dumps({
                "host": "127.0.0.1", "port": 9000,
                "state_db": "/tmp/state.db", "capability_db": "/tmp/cap.db",
            }), encoding="utf-8")
            cfg = load_local_service_config(path)
            self.assertEqual(cfg.port, 9000)
            self.assertEqual(cfg.capability_db, "/tmp/cap.db")

    def test_rejects_oversized_config(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "service.json"
            path.write_text(" " * (64 * 1024 + 1), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_local_service_config(path)

    @unittest.skipUnless(os.name == "posix", "O_NOFOLLOW enforcement is POSIX-specific")
    def test_rejects_symlinked_config(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            target = root / "trusted.json"
            link = root / "service.json"
            target.write_text("{}", encoding="utf-8")
            link.symlink_to(target)
            with self.assertRaises(OSError):
                load_local_service_config(link)

    def test_rejects_non_loopback_host(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "service.json"
            path.write_text(json.dumps({"host": "0.0.0.0"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_local_service_config(path)

    def test_rejects_secret_like_keys(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "service.json"
            path.write_text(json.dumps({"bearer_token": "secret"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_local_service_config(path)

    def test_rejects_unknown_keys(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "service.json"
            path.write_text(json.dumps({"unexpected": True}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_local_service_config(path)


if __name__ == "__main__":
    unittest.main()
