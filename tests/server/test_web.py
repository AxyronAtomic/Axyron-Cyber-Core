"""Web panel delivery: allowlisted static assets, CSP, and cookie scope."""
from __future__ import annotations

import http.client
import json
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.__main__ import Server
from core.server.app import ServerApp

from tests.server.support import make_keypair, make_settings, write_keystore

PASSWORD = "correct horse battery staple"


class PanelTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        _, public = make_keypair()
        self.app = ServerApp(make_settings(
            self.root,
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(
                write_keystore(self.root / "keys.json", public)),
        ))
        self.tenant = self.app.auth.create_tenant("Panel Tenant")
        self.user = self.app.auth.create_local_user(
            tenant_id=self.tenant, email="panel@example.com", display_name="Panel",
            password=PASSWORD, role="owner")
        self.server = Server(("127.0.0.1", 0), self.app)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self._tmp.cleanup()

    def request(self, method: str, path: str, *, body: dict | None = None,
                headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        response = conn.getresponse()
        payload = response.read()
        result = {
            "status": response.status,
            "headers": {key.lower(): value for key, value in response.getheaders()},
            "cookies": [value for key, value in response.getheaders() if key.lower() == "set-cookie"],
            "body": payload,
        }
        conn.close()
        return result

    def test_index_is_served_with_a_strict_csp(self) -> None:
        response = self.request("GET", "/")
        self.assertEqual(response["status"], 200)
        self.assertTrue(response["headers"]["content-type"].startswith("text/html"))
        csp = response["headers"]["content-security-policy"]
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertEqual(response["headers"]["x-frame-options"], "DENY")
        self.assertEqual(response["headers"]["x-content-type-options"], "nosniff")
        self.assertIn(b'<html lang="es">', response["body"])
        self.assertIn("Iniciar sesión".encode("utf-8"), response["body"])
        self.assertIn(b'id="boot"', response["body"])
        self.assertIn(b'id="home-view"', response["body"])
        self.assertIn(b'id="register-form"', response["body"])
        self.assertIn(b"<form id=\"login-form\"", response["body"])
        self.assertNotIn(b'id="platform-form"', response["body"])
        self.assertNotIn(b"Axyron", response["body"])
        self.assertNotIn(b"Platform", response["body"])
        self.assertNotIn(b"<script>", response["body"])
        self.assertNotIn(b"style=", response["body"])
        self.assertLess(
            response["body"].index(b"id=\"banner\""),
            response["body"].index(b"id=\"app-view\""),
        )

    def test_auth_methods_reports_the_enabled_sign_in(self) -> None:
        response = self.request("GET", "/api/v1/auth/methods")
        self.assertEqual(response["status"], 200)
        self.assertEqual(
            json.loads(response["body"]),
            {"local": True, "platform": False, "signup": False},
        )

    def test_public_info_lists_plans_without_authentication(self) -> None:
        response = self.request("GET", "/api/v1/public/info")
        self.assertEqual(response["status"], 200)
        payload = json.loads(response["body"])
        self.assertEqual(payload["product"], "Cyber Core")
        self.assertFalse(payload["auth"]["signup"])
        self.assertFalse(payload["billing"]["enabled"])
        plan_ids = [plan["plan_id"] for plan in payload["plans"]]
        self.assertEqual(plan_ids, [
            "starter", "professional", "advanced", "business",
            "business_plus", "enterprise",
        ])
        self.assertFalse(any(plan["purchasable"] for plan in payload["plans"]))

    def test_public_signup_is_disabled_by_default(self) -> None:
        response = self.request("POST", "/api/v1/auth/register", body={
            "organization_name": "Nueva Org",
            "display_name": "Nuevo Usuario",
            "email": "nuevo@example.com",
            "password": "correct horse battery staple",
        })
        self.assertEqual(response["status"], 403)
        self.assertEqual(
            json.loads(response["body"])["error"]["code"],
            "public-signup-disabled",
        )

    def test_platform_mode_offers_only_platform_sign_in(self) -> None:
        from core.server.http import Request

        settings = make_settings(
            self.root / "platform",
            AXYRON_SERVER_AUTH_MODE="platform",
            AXYRON_PLATFORM_BASE_URL="https://platform.example.com",
            AXYRON_PLATFORM_ENTITLEMENT_URL="https://platform.example.com/entitlements",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(
                write_keystore(self.root / "platform-keys.json", make_keypair()[1])),
        )
        app = ServerApp(settings)
        response = app.handle(Request(
            method="GET", path="/api/v1/auth/methods", raw_query="", headers={},
            body=b"", remote_ip="127.0.0.1", scheme="http", request_id="r1",
        ))
        self.assertEqual(response.status, 200)
        self.assertEqual(
            json.loads(response.body),
            {"local": False, "platform": True, "signup": False},
        )


    def test_assets_are_allowlisted(self) -> None:
        script = self.request("GET", "/assets/app.js")
        self.assertEqual(script["status"], 200)
        self.assertIn("javascript", script["headers"]["content-type"])
        style = self.request("GET", "/assets/styles.css")
        self.assertEqual(style["status"], 200)
        self.assertIn("text/css", style["headers"]["content-type"])
        self.assertEqual(self.request("GET", "/assets/missing.js")["status"], 404)
        traversal = self.request("GET", "/assets/..%2F..%2Fapp.py")
        self.assertEqual(traversal["status"], 404)

    def test_panel_entry_does_not_bypass_api_authentication(self) -> None:
        self.assertEqual(self.request("GET", "/")["status"], 200)
        self.assertEqual(self.request("GET", "/api/v1/me")["status"], 401)
        self.assertEqual(self.request("GET", "/api/v1/agents")["status"], 401)

    def test_login_cookies_scope_csrf_to_the_panel(self) -> None:
        response = self.request("POST", "/api/v1/auth/login", body={
            "email": "panel@example.com", "password": PASSWORD,
            "device_name": "test-browser", "platform": "other",
        })
        self.assertEqual(response["status"], 200, response["body"])
        cookies = {header.split("=", 1)[0]: header for header in response["cookies"]}
        self.assertIn("Path=/;", cookies["axyron_csrf"])
        self.assertNotIn("HttpOnly", cookies["axyron_csrf"])
        self.assertIn("Path=/api/v1", cookies["axyron_access"])
        self.assertIn("HttpOnly", cookies["axyron_access"])
        self.assertIn("Path=/api/v1/auth", cookies["axyron_refresh"])
        self.assertIn("SameSite=Strict", cookies["axyron_refresh"])

    def test_invalid_platform_is_rejected(self) -> None:
        response = self.request("POST", "/api/v1/auth/login", body={
            "email": "panel@example.com", "password": PASSWORD,
            "device_name": "test-browser", "platform": "web",
        })
        self.assertEqual(response["status"], 400, response["body"])
        self.assertEqual(json.loads(response["body"])["error"]["code"], "invalid-platform")


if __name__ == "__main__":
    unittest.main()
