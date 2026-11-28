from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from core.service.config import load_local_service_config


class LicenseServiceConfigTests(unittest.TestCase):
    def test_license_enforcement_requires_pinned_key_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "service.json"
            path.write_text(json.dumps({"license_required": True}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "license_public_keys_path is required"):
                load_local_service_config(path)

    def test_loads_explicit_license_enforcement_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "service.json"
            path.write_text(json.dumps({
                "license_required": True,
                "license_public_keys_path": "/opt/axyron/trust/core-license-keys.json",
            }), encoding="utf-8")
            config = load_local_service_config(path)
            self.assertTrue(config.license_required)
            self.assertEqual(
                config.license_public_keys_path,
                "/opt/axyron/trust/core-license-keys.json",
            )

    def test_rejects_non_boolean_license_required(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "service.json"
            path.write_text(json.dumps({
                "license_required": "yes",
                "license_public_keys_path": "/tmp/keys.json",
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "license_required must be a boolean"):
                load_local_service_config(path)


if __name__ == "__main__":
    unittest.main()
