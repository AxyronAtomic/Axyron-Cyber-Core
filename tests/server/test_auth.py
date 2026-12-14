"""Identity, session rotation, and revocation."""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.auth import AuthError, AuthService
from core.server.config import ServerSettings

from tests.server.support import make_db, make_settings

PASSWORD = "correct horse battery staple"


class LocalAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.settings = make_settings(self.root)
        self.db = make_db(self.root)
        self.auth = AuthService(self.db, self.settings)
        self.tenant_id = self.auth.create_tenant("Tenant One")
        self.user_id = self.auth.create_local_user(
            tenant_id=self.tenant_id, email="owner@example.com",
            display_name="Owner", password=PASSWORD, role="owner",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _login(self, email: str = "owner@example.com", password: str = PASSWORD, **kwargs):
        return self.auth.login(
            email=email, password=password, device_name="test-device",
            platform="linux", ip="127.0.0.1", user_agent="unittest", **kwargs,
        )

    def test_login_issues_session_and_authenticates(self) -> None:
        tokens, account = self._login()
        self.assertEqual(account["tenant_id"], self.tenant_id)
        self.assertEqual(account["user_id"], self.user_id)
        self.assertTrue(tokens.refresh_token.startswith("rf1."))
        principal = self.auth.authenticate_access(tokens.access_token)
        self.assertEqual(principal.tenant_id, self.tenant_id)
        self.assertEqual(principal.role, "owner")
        self.assertTrue(principal.is_admin)
        self.assertEqual(principal.device_id, tokens.device_id)

    def test_password_is_not_stored_in_plaintext(self) -> None:
        row = self.db.query_one("SELECT password_hash FROM local_users WHERE id=?", (self.user_id,))
        self.assertNotEqual(row["password_hash"], PASSWORD)
        self.assertTrue(row["password_hash"].startswith("scrypt$"))

    def test_wrong_password_is_rejected(self) -> None:
        with self.assertRaises(AuthError) as ctx:
            self._login(password="wrong password value")
        self.assertEqual(ctx.exception.code, "invalid-credentials")

    def test_unknown_email_is_rejected(self) -> None:
        with self.assertRaises(AuthError):
            self._login(email="ghost@example.com")

    def test_invalid_email_shape_is_rejected(self) -> None:
        with self.assertRaises(AuthError):
            self._login(email="not-an-email")

    def test_duplicate_email_is_rejected(self) -> None:
        other = self.auth.create_tenant("Tenant Two")
        with self.assertRaises(Exception):
            self.auth.create_local_user(
                tenant_id=other, email="owner@example.com", display_name="Dup",
                password=PASSWORD,
            )

    def test_invalid_role_is_rejected(self) -> None:
        with self.assertRaises(AuthError):
            self.auth.create_local_user(
                tenant_id=self.tenant_id, email="second@example.com",
                display_name="Second", password=PASSWORD, role="superuser",
            )

    def test_invalid_device_platform_is_rejected(self) -> None:
        with self.assertRaises(AuthError):
            self.auth.login(
                email="owner@example.com", password=PASSWORD, device_name="x",
                platform="toaster", ip=None, user_agent=None,
            )

    def test_access_token_is_rejected_after_logout(self) -> None:
        tokens, _ = self._login()
        self.assertTrue(self.auth.logout(tokens.refresh_token))
        with self.assertRaises(AuthError):
            self.auth.authenticate_access(tokens.access_token)

    def test_logout_by_session_revokes_access(self) -> None:
        tokens, account = self._login()
        principal = self.auth.authenticate_access(tokens.access_token)
        self.assertTrue(self.auth.logout(session_id=principal.session_id, tenant_id=principal.tenant_id))
        with self.assertRaises(AuthError):
            self.auth.authenticate_access(tokens.access_token)

    def test_refresh_rotates_and_replay_is_rejected(self) -> None:
        tokens, _ = self._login()
        rotated, account = self.auth.refresh(tokens.refresh_token)
        self.assertNotEqual(rotated.refresh_token, tokens.refresh_token)
        self.assertEqual(account["tenant_id"], self.tenant_id)
        self.auth.authenticate_access(rotated.access_token)
        with self.assertRaises(AuthError) as ctx:
            self.auth.refresh(tokens.refresh_token)
        self.assertIn(ctx.exception.code, {"refresh-token-invalid", "refresh-token-replayed"})

    def test_revoking_device_revokes_its_sessions(self) -> None:
        tokens, _ = self._login()
        self.assertTrue(self.auth.revoke_device(self.tenant_id, self.user_id, tokens.device_id))
        with self.assertRaises(AuthError):
            self.auth.authenticate_access(tokens.access_token)

    def test_revoking_session(self) -> None:
        tokens, _ = self._login()
        self.assertTrue(self.auth.revoke_session(self.tenant_id, self.user_id, tokens.session_id))
        self.assertFalse(self.auth.revoke_session(self.tenant_id, self.user_id, tokens.session_id))
        with self.assertRaises(AuthError):
            self.auth.authenticate_access(tokens.access_token)

    def test_foreign_device_id_is_not_reused(self) -> None:
        first, _ = self._login()
        second, _ = self._login(device_id=first.device_id)
        self.assertEqual(second.device_id, first.device_id)
        foreign, _ = self._login(device_id="00000000-0000-0000-0000-000000000000")
        self.assertNotEqual(foreign.device_id, first.device_id)

    def test_devices_and_sessions_are_tenant_scoped(self) -> None:
        tokens, _ = self._login()
        other_tenant = self.auth.create_tenant("Other Tenant")
        other_user = self.auth.create_local_user(
            tenant_id=other_tenant, email="other@example.com",
            display_name="Other", password=PASSWORD,
        )
        self.assertEqual(self.auth.list_devices(other_tenant, other_user), [])
        self.assertEqual(len(self.auth.list_devices(self.tenant_id, self.user_id)), 1)
        # A foreign (tenant, user) pair cannot revoke the device by id.
        self.assertFalse(self.auth.revoke_device(other_tenant, other_user, tokens.device_id))
        self.auth.authenticate_access(tokens.access_token)

    def test_disabled_user_cannot_authenticate(self) -> None:
        tokens, _ = self._login()
        self.db.execute("UPDATE local_users SET status='disabled' WHERE id=?", (self.user_id,))
        with self.assertRaises(AuthError):
            self.auth.authenticate_access(tokens.access_token)

    def test_suspended_tenant_cannot_authenticate(self) -> None:
        tokens, _ = self._login()
        self.db.execute("UPDATE tenants SET status='suspended' WHERE id=?", (self.tenant_id,))
        with self.assertRaises(AuthError):
            self.auth.authenticate_access(tokens.access_token)

    def test_account_payload(self) -> None:
        tokens, _ = self._login()
        principal = self.auth.authenticate_access(tokens.access_token)
        payload = self.auth.account(principal)
        self.assertEqual(payload["email"], "owner@example.com")
        self.assertEqual(payload["auth_source"], "bearer")


class _FakePlatform:
    def __init__(self, user: dict) -> None:
        self._user = user

    def validate_session(self, token: str) -> dict:
        if token != "platform-valid":
            from core.server.platform import PlatformError

            raise PlatformError("invalid")
        return {"ok": True, "user": self._user}

    def fetch_entitlement_token(self, tenant_id: str) -> str:  # pragma: no cover - not used
        raise NotImplementedError


class PlatformAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.settings = make_settings(
            self.root,
            AXYRON_SERVER_AUTH_MODE="platform",
            AXYRON_PLATFORM_BASE_URL="https://api.example.com",
            AXYRON_PLATFORM_ENTITLEMENT_URL="https://api.example.com/entitlements",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(self.root / "keys.json"),
        )
        self.db = make_db(self.root)
        self.user = {
            "id": "platform-user-1", "tenantId": "platform-account-1",
            "email": "owner@example.com", "name": "Owner", "role": "owner",
            "tenantName": "Platform Tenant",
        }
        self.auth = AuthService(self.db, self.settings, platform=_FakePlatform(self.user))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_local_provisioning_and_login_are_disabled(self) -> None:
        with self.assertRaises(AuthError):
            self.auth.create_local_user(
                tenant_id="x", email="a@example.com", display_name="A", password=PASSWORD)
        with self.assertRaises(AuthError):
            self.auth.login(
                email="owner@example.com", password=PASSWORD, device_name="d",
                platform="linux", ip=None, user_agent=None,
            )

    def test_platform_login_provisions_tenant_and_session(self) -> None:
        tokens, account = self.auth.login_platform(
            platform_token="platform-valid", device_name="cli",
            platform="linux", ip=None, user_agent=None,
        )
        self.assertEqual(account["email"], "owner@example.com")
        principal = self.auth.authenticate_access(tokens.access_token)
        self.assertEqual(principal.tenant_id, account["tenant_id"])
        self.assertEqual(principal.role, "owner")
        row = self.db.query_one("SELECT tenant_id FROM entitlements")
        self.assertIsNone(row)  # login alone must not fabricate entitlements

    def test_invalid_platform_session_is_rejected(self) -> None:
        with self.assertRaises(AuthError):
            self.auth.login_platform(
                platform_token="platform-bad", device_name="cli",
                platform="linux", ip=None, user_agent=None,
            )

    def test_platform_login_is_stable_for_same_account(self) -> None:
        _, first = self.auth.login_platform(
            platform_token="platform-valid", device_name="a", platform="linux", ip=None, user_agent=None)
        _, second = self.auth.login_platform(
            platform_token="platform-valid", device_name="b", platform="linux", ip=None, user_agent=None)
        self.assertEqual(first["tenant_id"], second["tenant_id"])
        self.assertEqual(first["user_id"], second["user_id"])


if __name__ == "__main__":
    unittest.main()
