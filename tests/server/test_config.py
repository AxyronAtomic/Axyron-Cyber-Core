"""Configuration must fail closed and never fall back to permissive values."""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.config import ServerConfigError, ServerSettings, is_valid_email, valid_environment_name

from tests.server.support import b64url, settings_env


class SettingsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _load(self, **overrides: str | None) -> ServerSettings:
        return ServerSettings.from_env(settings_env(self.root, **overrides))

    def assertRejected(self, **overrides: str | None) -> None:
        with self.assertRaises(ServerConfigError):
            self._load(**overrides)

    def test_minimal_development_configuration_is_valid(self) -> None:
        settings = self._load()
        self.assertEqual(settings.environment, "test")
        self.assertEqual(settings.auth_mode, "local")
        self.assertEqual(settings.bind_host, "127.0.0.1")
        self.assertEqual(settings.allowed_origins, ("http://127.0.0.1:8080",))
        self.assertEqual(settings.isolation_backend, "restricted-process")
        self.assertTrue(settings.cookie_secure)

    def test_database_url_is_required(self) -> None:
        self.assertRejected(AXYRON_SERVER_DATABASE_URL=None)

    def test_unsupported_database_scheme_is_rejected(self) -> None:
        self.assertRejected(AXYRON_SERVER_DATABASE_URL="mysql://localhost/db")

    def test_secret_key_is_required(self) -> None:
        self.assertRejected(AXYRON_SERVER_SECRET_KEY=None)

    def test_short_secret_key_is_rejected(self) -> None:
        self.assertRejected(AXYRON_SERVER_SECRET_KEY=b64url(b"short"))

    def test_non_base64_secret_key_is_rejected(self) -> None:
        self.assertRejected(AXYRON_SERVER_SECRET_KEY="not*base64*value")

    def test_public_base_url_is_required(self) -> None:
        self.assertRejected(AXYRON_SERVER_PUBLIC_BASE_URL=None)

    def test_public_base_url_must_be_https_outside_development(self) -> None:
        self.assertRejected(AXYRON_SERVER_ENV="staging", AXYRON_SERVER_PUBLIC_BASE_URL="http://example.com")

    def test_public_base_url_rejects_embedded_credentials(self) -> None:
        with self.assertRaises(ServerConfigError):
            ServerSettings.from_env(settings_env(
                self.root, AXYRON_SERVER_PUBLIC_BASE_URL="https://user:pass@example.com"))

    def test_environment_name_is_validated(self) -> None:
        self.assertRejected(AXYRON_SERVER_ENV="preview")

    def test_auth_mode_is_validated(self) -> None:
        self.assertRejected(AXYRON_SERVER_AUTH_MODE="oauth")

    def test_local_auth_is_forbidden_in_production(self) -> None:
        self.assertRejected(
            AXYRON_SERVER_ENV="production",
            AXYRON_SERVER_AUTH_MODE="local",
            AXYRON_SERVER_DATABASE_URL="postgresql://u:p@db/axyron?sslmode=require",
            AXYRON_SERVER_PUBLIC_BASE_URL="https://core.example.com",
            AXYRON_PLATFORM_BASE_URL="https://api.example.com",
            AXYRON_PLATFORM_ENTITLEMENT_URL="https://api.example.com/entitlements",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(self.root / "keys.json"),
        )

    def _production_self_hosted(self, **overrides: str | None) -> ServerSettings:
        values: dict[str, str | None] = {
            "AXYRON_SERVER_ENV": "production",
            "AXYRON_SERVER_AUTH_MODE": "self_hosted",
            "AXYRON_SERVER_DATABASE_URL": "postgresql://u:p@db/axyron?sslmode=require",
            "AXYRON_SERVER_PUBLIC_BASE_URL": "https://core.example.com",
            "AXYRON_SERVER_ISOLATION_BACKEND": "bwrap",
        }
        values.update(overrides)
        return self._load(**values)

    def test_self_hosted_is_allowed_in_production_without_platform_vars(self) -> None:
        settings = self._production_self_hosted()
        self.assertEqual(settings.auth_mode, "self_hosted")
        self.assertTrue(settings.local_auth)
        self.assertTrue(settings.self_hosted)
        # No AXYRON_PLATFORM_* variables are present: self-hosted mode must not
        # require Platform trust anchors or Platform URLs.
        self.assertIsNone(settings.platform_base_url)
        self.assertIsNone(settings.entitlement_url)
        self.assertIsNone(settings.entitlement_public_keys_path)

    def test_self_hosted_alias_is_normalized(self) -> None:
        settings = self._production_self_hosted(AXYRON_SERVER_AUTH_MODE="self-hosted")
        self.assertEqual(settings.auth_mode, "self_hosted")
        self.assertTrue(settings.self_hosted)

    def test_self_hosted_is_allowed_in_staging_without_platform_vars(self) -> None:
        settings = self._load(
            AXYRON_SERVER_ENV="staging",
            AXYRON_SERVER_AUTH_MODE="self_hosted",
            AXYRON_SERVER_DATABASE_URL="postgresql://u:p@db/axyron?sslmode=require",
            AXYRON_SERVER_PUBLIC_BASE_URL="https://core.example.com",
            AXYRON_SERVER_ISOLATION_BACKEND="bwrap",
        )
        self.assertEqual(settings.auth_mode, "self_hosted")
        self.assertIsNone(settings.entitlement_public_keys_path)

    def test_self_hosted_does_not_bypass_sandbox_or_tls_requirements(self) -> None:
        with self.assertRaises(ServerConfigError):
            self._production_self_hosted(AXYRON_SERVER_ISOLATION_BACKEND="restricted-process")
        with self.assertRaises(ServerConfigError):
            self._production_self_hosted(
                AXYRON_SERVER_DATABASE_URL="postgresql://u:p@db/axyron")

    def test_unknown_auth_mode_is_still_rejected(self) -> None:
        for mode in ("selfhosted", "hybrid", "platform-token"):
            with self.subTest(mode=mode):
                self.assertRejected(AXYRON_SERVER_AUTH_MODE=mode)

    def test_sqlite_is_forbidden_for_staging(self) -> None:
        self.assertRejected(
            AXYRON_SERVER_ENV="staging",
            AXYRON_SERVER_PUBLIC_BASE_URL="https://core.example.com",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(self.root / "keys.json"),
        )

    def test_postgres_requires_tls_outside_development(self) -> None:
        self.assertRejected(
            AXYRON_SERVER_ENV="production",
            AXYRON_SERVER_DATABASE_URL="postgresql://u:p@db/axyron",
            AXYRON_SERVER_PUBLIC_BASE_URL="https://core.example.com",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(self.root / "keys.json"),
        )

    def test_production_rejects_weak_postgres_sslmode(self) -> None:
        for mode in ("disable", "allow", "prefer"):
            with self.subTest(mode=mode):
                with self.assertRaises(ServerConfigError):
                    self._production_self_hosted(
                        AXYRON_SERVER_DATABASE_URL=(
                            f"postgresql://u:p@db/axyron?sslmode={mode}"
                        )
                    )
        for mode in ("require", "verify-ca", "verify-full"):
            with self.subTest(mode=mode):
                settings = self._production_self_hosted(
                    AXYRON_SERVER_DATABASE_URL=f"postgresql://u:p@db/axyron?sslmode={mode}"
                )
                self.assertEqual(settings.db_pool_size, 10)
        settings = self._production_self_hosted(
            AXYRON_SERVER_DATABASE_URL=(
                "postgresql://u:p@db/axyron?connect_timeout=5&sslmode=require"
            )
        )
        self.assertEqual(settings.db_pool_size, 10)

    def test_db_pool_size_bounds_are_enforced(self) -> None:
        self.assertEqual(self._load(AXYRON_SERVER_DB_POOL_SIZE="20").db_pool_size, 20)
        self.assertRejected(AXYRON_SERVER_DB_POOL_SIZE="0")
        self.assertRejected(AXYRON_SERVER_DB_POOL_SIZE="101")

    def test_production_refuses_public_bind_address(self) -> None:
        self.assertRejected(
            AXYRON_SERVER_ENV="production",
            AXYRON_SERVER_DATABASE_URL="postgresql://u:p@db/axyron?sslmode=require",
            AXYRON_SERVER_PUBLIC_BASE_URL="https://core.example.com",
            AXYRON_SERVER_BIND_HOST="0.0.0.0",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(self.root / "keys.json"),
        )

    def test_namespace_isolation_backend_is_rejected_until_attested(self) -> None:
        self.assertRejected(AXYRON_SERVER_ISOLATION_BACKEND="namespace")

    def test_unknown_isolation_backend_is_rejected(self) -> None:
        self.assertRejected(AXYRON_SERVER_ISOLATION_BACKEND="firejail")

    def test_wildcard_cors_origin_is_rejected(self) -> None:
        self.assertRejected(AXYRON_SERVER_ALLOWED_ORIGINS="*")

    def test_relative_artifact_root_is_rejected(self) -> None:
        self.assertRejected(AXYRON_SERVER_ARTIFACT_ROOT="relative/path")

    def test_artifact_backend_defaults_to_filesystem_and_accepts_database(self) -> None:
        self.assertEqual(self._load().artifact_backend, "filesystem")
        self.assertEqual(
            self._load(AXYRON_SERVER_ARTIFACT_BACKEND="database").artifact_backend,
            "database",
        )
        self.assertRejected(AXYRON_SERVER_ARTIFACT_BACKEND="s3")

    def test_platform_mode_requires_trust_anchors(self) -> None:
        self.assertRejected(
            AXYRON_SERVER_AUTH_MODE="platform",
            AXYRON_PLATFORM_BASE_URL="https://api.example.com",
            AXYRON_PLATFORM_ENTITLEMENT_URL="https://api.example.com/entitlements",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=None,
        )

    def test_platform_mode_requires_https_platform_url(self) -> None:
        self.assertRejected(
            AXYRON_SERVER_AUTH_MODE="platform",
            AXYRON_PLATFORM_BASE_URL="http://api.example.com",
            AXYRON_PLATFORM_ENTITLEMENT_URL="https://api.example.com/entitlements",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(self.root / "keys.json"),
        )

    def test_platform_configuration_is_valid(self) -> None:
        settings = self._load(
            AXYRON_SERVER_AUTH_MODE="platform",
            AXYRON_PLATFORM_BASE_URL="https://api.example.com",
            AXYRON_PLATFORM_ENTITLEMENT_URL="https://api.example.com/entitlements",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(self.root / "keys.json"),
        )
        self.assertTrue(settings.platform_base_url.startswith("https://"))

    def test_numeric_bounds_are_enforced(self) -> None:
        with self.assertRaises(ServerConfigError):
            self._load(AXYRON_SERVER_PORT="70000")
        with self.assertRaises(ServerConfigError):
            self._load(AXYRON_SERVER_ACCESS_TOKEN_TTL="5")
        with self.assertRaises(ServerConfigError):
            self._load(AXYRON_SERVER_WORKER_CONCURRENCY="0")

    def test_boolean_parsing_is_strict(self) -> None:
        with self.assertRaises(ServerConfigError):
            self._load(AXYRON_SERVER_COOKIE_SECURE="maybe")
        self.assertFalse(self._load(AXYRON_SERVER_COOKIE_SECURE="no").cookie_secure)

    def test_email_and_environment_helpers(self) -> None:
        self.assertTrue(is_valid_email("owner@example.com"))
        self.assertFalse(is_valid_email("not-an-email"))
        self.assertTrue(valid_environment_name("prod-eu_1"))
        self.assertFalse(valid_environment_name("Bad Name"))


if __name__ == "__main__":
    unittest.main()
