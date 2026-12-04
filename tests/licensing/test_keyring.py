from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.licensing.keyring import load_trusted_public_keys


class TrustedPublicKeyringTests(unittest.TestCase):
    def test_loads_canonical_raw_ed25519_public_key(self):
        public = Ed25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        encoded = base64.urlsafe_b64encode(public).rstrip(b"=").decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "keys.json"
            path.write_text(json.dumps({"release-2026": encoded}), encoding="utf-8")
            self.assertEqual(load_trusted_public_keys(path), {"release-2026": public})

    def test_rejects_duplicate_ids_and_malformed_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "keys.json"
            path.write_text('{"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_trusted_public_keys(path)
            path.write_text(json.dumps({"key": "not-a-public-key"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_trusted_public_keys(path)

    @unittest.skipUnless(os.name == "posix", "O_NOFOLLOW enforcement is POSIX-specific")
    def test_rejects_symlinked_keyring(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "trusted.json"
            link = root / "keys.json"
            target.write_text("{}", encoding="utf-8")
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable on this platform")
            with self.assertRaises(ValueError):
                load_trusted_public_keys(link)

    def test_rejects_non_regular_keyring_path(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "keys-directory"
            target.mkdir()
            with self.assertRaises(ValueError):
                load_trusted_public_keys(target)

    def test_rejects_empty_and_oversized_keyrings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "keys.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_trusted_public_keys(path)
            path.write_text(" " * (16 * 1024 + 1), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_trusted_public_keys(path)


if __name__ == "__main__":
    unittest.main()
