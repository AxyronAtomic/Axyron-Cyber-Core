from __future__ import annotations
import unittest
from core.service.local_api import serve


class LocalServiceSafetyTests(unittest.TestCase):
    def test_service_rejects_non_loopback_bind(self) -> None:
        with self.assertRaises(ValueError):
            serve(host="0.0.0.0", port=0)


if __name__ == "__main__":
    unittest.main()
