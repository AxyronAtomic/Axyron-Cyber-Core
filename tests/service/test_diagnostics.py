import json, unittest
from core.service.diagnostics import collect_diagnostics


class DiagnosticsTests(unittest.TestCase):
    def test_no_secret_keys(self):
        d = collect_diagnostics()
        s = json.dumps(d).lower()
        for k in ["password", "secret", "token", "credential", "api_key"]:
            self.assertNotIn(f'"{k}"', s)
        self.assertIn("python", d)
        self.assertIn("platform", d)


if __name__ == "__main__":
    unittest.main()
