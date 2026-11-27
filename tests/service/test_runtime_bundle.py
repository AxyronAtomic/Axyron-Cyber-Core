import unittest
from core.service.runtime_bundle import check_runtime


class RuntimeBundleTests(unittest.TestCase):
    def test_current_runtime_ok(self):
        r = check_runtime(min_python=(3, 12))
        self.assertTrue(r.ok)

    def test_future_runtime_fails(self):
        r = check_runtime(min_python=(99, 0))
        self.assertFalse(r.ok)


if __name__ == "__main__":
    unittest.main()
