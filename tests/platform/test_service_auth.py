from __future__ import annotations

import unittest
from unittest.mock import patch
from uuid import UUID

from core.platform.client import PlatformAPIError
from core.platform.service_auth import CoreServiceAuth, CoreServiceAuthError

INSTALLATION_ID = "6f1f5e3d-24a1-4b73-9b37-20dfdb53f481"
INITIAL_REFRESH = "r" * 64
ROTATED_REFRESH = "s" * 64
ACCESS_TOKEN = "a" * 64


class MemoryCredentialStore:
    def __init__(self, initial: str | None = None) -> None:
        self.values = {}
        if initial is not None:
            self.values["core-service-refresh:" + INSTALLATION_ID] = initial

    def get(self, ref: str) -> str | None:
        return self.values.get(ref)

    def put(self, ref: str, value: str) -> None:
        self.values[ref] = value

    def delete(self, ref: str) -> None:
        self.values.pop(ref, None)


class FakeAPI:
    def __init__(self, response=None, error=None) -> None:
        self.response = response
        self.error = error
        self.calls = []

    async def post_json_public(self, endpoint, payload):
        self.calls.append((endpoint, payload))
        if self.error:
            raise self.error
        return self.response


def valid_response():
    return {
        "ok": True,
        "token": ACCESS_TOKEN,
        "tokenType": "Bearer",
        "expiresIn": 900,
        "refreshToken": ROTATED_REFRESH,
        "refreshExpiresIn": 2_592_000,
        "tokenScope": "core_service",
    }


class FakeRefreshLock:
    def __init__(self, installation_id, **kwargs):
        self.installation_id = installation_id

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return None


class CoreServiceAuthTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        patcher = patch("core.platform.service_auth.InstallationRefreshLock", FakeRefreshLock)
        patcher.start()
        self.addCleanup(patcher.stop)

    async def test_rotation_replaces_refresh_token_and_hides_access_token_repr(self):
        store = MemoryCredentialStore(INITIAL_REFRESH)
        api = FakeAPI(response=valid_response())
        auth = CoreServiceAuth(api, credential_store=store)

        result = await auth.refresh_access_token(installation_id=INSTALLATION_ID)

        self.assertEqual(result.access_token, ACCESS_TOKEN)
        self.assertEqual(result.expires_in, 900)
        self.assertNotIn(ACCESS_TOKEN, repr(result))
        self.assertEqual(store.get("core-service-refresh:" + INSTALLATION_ID), ROTATED_REFRESH)
        self.assertEqual(api.calls[0][0], "api/core/oauth/refresh")
        self.assertEqual(api.calls[0][1]["installationId"], INSTALLATION_ID)
        self.assertEqual(str(UUID(api.calls[0][1]["requestId"])), api.calls[0][1]["requestId"])

    async def test_rejected_refresh_clears_credential_for_401_and_403(self):
        for status in (401, 403):
            with self.subTest(status=status):
                store = MemoryCredentialStore(INITIAL_REFRESH)
                api = FakeAPI(error=PlatformAPIError("rejected", status_code=status))
                auth = CoreServiceAuth(api, credential_store=store)

                with self.assertRaises(CoreServiceAuthError) as raised:
                    await auth.refresh_access_token(installation_id=INSTALLATION_ID)

                self.assertTrue(raised.exception.reauthentication_required)
                self.assertIsNone(store.get("core-service-refresh:" + INSTALLATION_ID))
                self.assertIsNone(store.get("core-service-refresh-request:" + INSTALLATION_ID))

    async def test_transient_failure_keeps_refresh_credential(self):
        store = MemoryCredentialStore(INITIAL_REFRESH)
        api = FakeAPI(error=PlatformAPIError("unavailable", status_code=503))
        auth = CoreServiceAuth(api, credential_store=store)

        with self.assertRaises(CoreServiceAuthError) as raised:
            await auth.refresh_access_token(installation_id=INSTALLATION_ID)

        self.assertFalse(raised.exception.reauthentication_required)
        self.assertEqual(store.get("core-service-refresh:" + INSTALLATION_ID), INITIAL_REFRESH)

    async def test_transient_retry_reuses_the_same_idempotency_request_id(self):
        store = MemoryCredentialStore(INITIAL_REFRESH)
        api = FakeAPI(error=PlatformAPIError("unavailable", status_code=503))
        auth = CoreServiceAuth(api, credential_store=store)

        with self.assertRaises(CoreServiceAuthError):
            await auth.refresh_access_token(installation_id=INSTALLATION_ID)
        first_request_id = api.calls[0][1]["requestId"]

        api.error = None
        api.response = valid_response()
        await auth.refresh_access_token(installation_id=INSTALLATION_ID)

        self.assertEqual(api.calls[1][1]["requestId"], first_request_id)
        self.assertEqual(store.get("core-service-refresh:" + INSTALLATION_ID), ROTATED_REFRESH)

    async def test_non_object_rotation_response_is_rejected_without_replacing_credential(self):
        for response in (None, [], "invalid"):
            with self.subTest(response_type=type(response).__name__):
                store = MemoryCredentialStore(INITIAL_REFRESH)
                auth = CoreServiceAuth(FakeAPI(response=response), credential_store=store)

                with self.assertRaises(CoreServiceAuthError):
                    await auth.refresh_access_token(installation_id=INSTALLATION_ID)

                self.assertEqual(
                    store.get("core-service-refresh:" + INSTALLATION_ID),
                    INITIAL_REFRESH,
                )

    async def test_invalid_refresh_token_is_rejected_without_replacing_credential(self):
        store = MemoryCredentialStore(INITIAL_REFRESH)
        response = valid_response()
        response["refreshToken"] = "bad\\nrefresh"
        auth = CoreServiceAuth(FakeAPI(response=response), credential_store=store)

        with self.assertRaises(CoreServiceAuthError) as raised:
            await auth.refresh_access_token(installation_id=INSTALLATION_ID)

        self.assertIn("invalid refresh token", str(raised.exception))
        self.assertEqual(
            store.get("core-service-refresh:" + INSTALLATION_ID),
            INITIAL_REFRESH,
        )

    async def test_lost_refresh_response_replays_same_server_rotation(self):
        class CommitThenLoseResponseAPI:
            def __init__(self):
                self.calls = []
                self.committed_response = None
                self.rotation_count = 0

            async def post_json_public(self, endpoint, payload):
                self.calls.append((endpoint, dict(payload)))
                if self.committed_response is None:
                    self.rotation_count += 1
                    self.committed_response = valid_response()
                    raise PlatformAPIError("connection lost after server commit")
                previous = self.calls[-2][1]
                if (
                    payload["refreshToken"] != previous["refreshToken"]
                    or payload["requestId"] != previous["requestId"]
                    or payload["installationId"] != previous["installationId"]
                ):
                    raise PlatformAPIError("replay contract mismatch", status_code=401)
                return dict(self.committed_response)

        store = MemoryCredentialStore(INITIAL_REFRESH)
        api = CommitThenLoseResponseAPI()
        auth = CoreServiceAuth(api, credential_store=store)

        with self.assertRaises(CoreServiceAuthError):
            await auth.refresh_access_token(installation_id=INSTALLATION_ID)
        first_request_id = api.calls[0][1]["requestId"]
        self.assertEqual(store.get("core-service-refresh:" + INSTALLATION_ID), INITIAL_REFRESH)

        result = await auth.refresh_access_token(installation_id=INSTALLATION_ID)

        self.assertEqual(result.access_token, ACCESS_TOKEN)
        self.assertEqual(api.rotation_count, 1)
        self.assertEqual(api.calls[1][1]["requestId"], first_request_id)
        self.assertEqual(api.calls[1][1]["refreshToken"], INITIAL_REFRESH)
        self.assertEqual(store.get("core-service-refresh:" + INSTALLATION_ID), ROTATED_REFRESH)

    async def test_connection_reuses_one_service_auth_manager(self):
        import threading
        from core.platform.connection import CorePlatformConnection

        class FakeServiceAuth:
            def __init__(self, api):
                self.api = api

        connection = CorePlatformConnection.__new__(CorePlatformConnection)
        connection._lifecycle_lock = threading.RLock()
        connection._service_auth = None
        connection._api = object()

        with patch("core.platform.connection.CoreServiceAuth", FakeServiceAuth):
            first = connection._get_service_auth()
            second = connection._get_service_auth()

        self.assertIs(first, second)
        self.assertIs(first.api, connection._api)

    async def test_missing_refresh_credential_requires_sign_in(self):
        store = MemoryCredentialStore()
        auth = CoreServiceAuth(FakeAPI(response=valid_response()), credential_store=store)

        with self.assertRaises(CoreServiceAuthError) as raised:
            await auth.refresh_access_token(installation_id=INSTALLATION_ID)

        self.assertTrue(raised.exception.reauthentication_required)

    async def test_boolean_or_out_of_range_lifetime_metadata_is_rejected_before_persisting(self):
        invalid_values = [
            ("expiresIn", True),
            ("expiresIn", 0),
            ("expiresIn", 901),
            ("refreshExpiresIn", True),
            ("refreshExpiresIn", 59),
            ("refreshExpiresIn", 2_592_001),
            ("refreshExpiresIn", None),
        ]
        for field, value in invalid_values:
            with self.subTest(field=field, value=value):
                store = MemoryCredentialStore(INITIAL_REFRESH)
                response = valid_response()
                response[field] = value
                auth = CoreServiceAuth(FakeAPI(response=response), credential_store=store)

                with self.assertRaises(CoreServiceAuthError):
                    await auth.refresh_access_token(installation_id=INSTALLATION_ID)

                self.assertEqual(
                    store.get("core-service-refresh:" + INSTALLATION_ID),
                    INITIAL_REFRESH,
                    "invalid response metadata must not replace the existing refresh token",
                )

    async def test_connection_logout_revokes_remote_family_and_clears_local_credentials(self):
        import threading
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        from core.platform.connection import CorePlatformConnection

        class FakeState:
            def snapshot(self):
                return SimpleNamespace(installation_id=INSTALLATION_ID)

        class FakeSession:
            active = True
            def clear(self):
                self.active = False

        class FakeServiceAuth:
            def __init__(self):
                self.cleared = []
            def clear(self, *, installation_id):
                self.cleared.append(installation_id)

        class FakeAPI:
            def __init__(self):
                self.calls = []
            async def post_json(self, endpoint, payload, *, bearer_token, request_id):
                self.calls.append((endpoint, payload, bearer_token, request_id))
                return {"ok": True, "revoked": True}

        connection = CorePlatformConnection.__new__(CorePlatformConnection)
        connection._lifecycle_lock = threading.RLock()
        connection._active_operations = 0
        connection._lifecycle_generation = 0
        connection._close_requested = False
        connection._owns_state = False
        connection._state = FakeState()
        connection._session = FakeSession()
        connection._service_auth = FakeServiceAuth()
        connection._api = FakeAPI()
        connection._platform_unreachable = False
        connection._account_email = "core@test.local"
        connection._selected_model_id = "model-a"
        connection._models = (object(),)
        connection._capability_installation_id = INSTALLATION_ID

        with (
            patch.object(connection, "_platform_bearer", new=AsyncMock(return_value=ACCESS_TOKEN)),
            patch.object(connection, "_replace_capabilities") as replace_capabilities,
            patch.object(connection, "_replace_policy") as replace_policy,
        ):
            await connection.logout()

        self.assertEqual(connection._api.calls[0][0], "api/core/oauth/revoke")
        self.assertEqual(connection._api.calls[0][1], {})
        self.assertEqual(connection._api.calls[0][2], ACCESS_TOKEN)
        self.assertTrue(connection._api.calls[0][3].startswith("core-revoke-"))
        self.assertEqual(connection._service_auth.cleared, [INSTALLATION_ID])
        self.assertFalse(connection._session.active)
        self.assertIsNone(connection._account_email)
        self.assertIsNone(connection._selected_model_id)
        self.assertEqual(connection._models, ())
        self.assertIsNone(connection._capability_installation_id)
        replace_capabilities.assert_called_once_with(())
        replace_policy.assert_called_once_with(())

    async def test_connection_logout_keeps_credentials_on_transient_platform_failure(self):
        import threading
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        from core.platform.connection import CorePlatformConnection

        class FakeState:
            def snapshot(self):
                return SimpleNamespace(installation_id=INSTALLATION_ID)

        class FakeSession:
            active = True
            def clear(self):
                self.active = False

        class FakeServiceAuth:
            def __init__(self):
                self.cleared = False
            def clear(self, *, installation_id):
                self.cleared = True

        class FakeAPI:
            async def post_json(self, endpoint, payload, *, bearer_token, request_id):
                raise PlatformAPIError("temporary network failure", status_code=503)

        connection = CorePlatformConnection.__new__(CorePlatformConnection)
        connection._lifecycle_lock = threading.RLock()
        connection._active_operations = 0
        connection._lifecycle_generation = 0
        connection._close_requested = False
        connection._owns_state = False
        connection._state = FakeState()
        connection._session = FakeSession()
        connection._service_auth = FakeServiceAuth()
        connection._api = FakeAPI()
        connection._platform_unreachable = False
        connection._account_email = "core@test.local"
        connection._selected_model_id = "model-a"
        connection._models = (object(),)
        connection._capability_installation_id = INSTALLATION_ID

        with patch.object(connection, "_platform_bearer", new=AsyncMock(return_value=ACCESS_TOKEN)):
            with self.assertRaises(PlatformAPIError):
                await connection.logout()

        self.assertFalse(connection._service_auth.cleared)
        self.assertTrue(connection._session.active)
        self.assertEqual(connection._account_email, "core@test.local")
        self.assertEqual(connection._active_operations, 0)

if __name__ == "__main__":
    unittest.main()
