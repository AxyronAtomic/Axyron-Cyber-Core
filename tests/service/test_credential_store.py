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


    def test_os_keyring_store_uses_only_supported_backend(self):
        from unittest.mock import patch
        from core.service.credential_store import OSKeyringCredentialStore

        class SecretServiceBackend:
            __module__ = "keyring.backends.SecretService"
            priority = 1

            def __init__(self):
                self.values = {}

            def get_password(self, service, username):
                return self.values.get((service, username))

            def set_password(self, service, username, password):
                self.values[(service, username)] = password

            def delete_password(self, service, username):
                import keyring.errors
                if (service, username) not in self.values:
                    raise keyring.errors.PasswordDeleteError("missing")
                del self.values[(service, username)]

        backend = SecretServiceBackend()
        with patch("keyring.get_keyring", return_value=backend):
            store = OSKeyringCredentialStore()
            store.put("core-service-refresh:test", "r" * 64)
            self.assertEqual(store.get("core-service-refresh:test"), "r" * 64)
            store.delete("core-service-refresh:test")
            self.assertIsNone(store.get("core-service-refresh:test"))
            store.delete("core-service-refresh:missing")


    def test_os_keyring_store_accepts_macos_keychain_backend(self):
        """The approved keyring macOS backend is the Keychain adapter."""
        from unittest.mock import patch
        from core.service.credential_store import OSKeyringCredentialStore

        class MacOSKeychainBackend:
            __module__ = "keyring.backends.macOS"
            priority = 1

            def __init__(self):
                self.values = {}

            def get_password(self, service, username):
                return self.values.get((service, username))

            def set_password(self, service, username, password):
                self.values[(service, username)] = password

            def delete_password(self, service, username):
                import keyring.errors
                if (service, username) not in self.values:
                    raise keyring.errors.PasswordDeleteError("missing")
                del self.values[(service, username)]

        backend = MacOSKeychainBackend()
        with patch("keyring.get_keyring", return_value=backend):
            store = OSKeyringCredentialStore()
            store.put("core-service-refresh:macos-test", "r" * 64)
            self.assertEqual(
                store.get("core-service-refresh:macos-test"), "r" * 64
            )
            store.delete("core-service-refresh:macos-test")
            self.assertIsNone(store.get("core-service-refresh:macos-test"))


    def test_os_keyring_store_rejects_file_backend(self):
        from unittest.mock import patch
        from core.service.credential_store import OSKeyringCredentialStore

        class FileBackend:
            __module__ = "keyring.backends.chainer"
            priority = 1

            def get_password(self, service, username):
                return None

            def set_password(self, service, username, password):
                pass

            def delete_password(self, service, username):
                pass

        with patch("keyring.get_keyring", return_value=FileBackend()):
            with self.assertRaises(RuntimeError):
                OSKeyringCredentialStore()

    def test_os_keyring_store_rejects_control_characters(self):
        from unittest.mock import patch
        from core.service.credential_store import OSKeyringCredentialStore

        class SecretServiceBackend:
            __module__ = "keyring.backends.SecretService"
            priority = 1

            def get_password(self, service, username):
                return None

            def set_password(self, service, username, password):
                pass

            def delete_password(self, service, username):
                pass

        with patch("keyring.get_keyring", return_value=SecretServiceBackend()):
            store = OSKeyringCredentialStore()
            with self.assertRaises(ValueError):
                store.put("core-service-refresh:test", "bad\nsecret")
            with self.assertRaises(ValueError):
                store.get("bad\nreference")


if __name__ == "__main__":
    unittest.main()
