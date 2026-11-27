import os
import unittest
from core.service.credential_store import EnvCredentialStore


class CredentialStoreTests(unittest.TestCase):
    def test_env_store_read_only(self):
        s = EnvCredentialStore()
        os.environ["AXYRON_SECRET_TEST"] = "v"
        try:
            self.assertEqual(s.get("test"), "v")
            with self.assertRaises(PermissionError):
                s.put("x", "y")
        finally:
            os.environ.pop("AXYRON_SECRET_TEST", None)


if __name__ == "__main__":
    unittest.main()
