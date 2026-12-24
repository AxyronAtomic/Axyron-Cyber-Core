"""End-to-end HTTP tests for the versioned server API."""
from __future__ import annotations

import http.client
import io
import json
import threading
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.__main__ import Server
from core.server.app import ServerApp

from tests.server.support import (
    entitlement_token,
    make_keypair,
    make_settings,
    write_keystore,
)

PASSWORD = "correct horse battery staple"
AGENT = "agent.python_engineering_agent"
SKILL = "skill.python_engineering.type_safety"


def make_zip(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def parse_cookies(set_cookies: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for header in set_cookies:
        first = header.split(";", 1)[0]
        if "=" in first:
            name, value = first.split("=", 1)
            result[name.strip()] = value.strip()
    return result


class ApiTestCase(unittest.TestCase):
    auth_rate_limit = 20

    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.private, public = make_keypair()
        self.keystore = write_keystore(self.root / "keys.json", public)
        self.settings = make_settings(
            self.root,
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(self.keystore),
            AXYRON_SERVER_AUTH_RATE_LIMIT=str(self.auth_rate_limit),
        )
        self.app = ServerApp(self.settings)
        self.server = Server(("127.0.0.1", 0), self.app)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.tenant = self.app.auth.create_tenant("Tenant One")
        self.user = self.app.auth.create_local_user(
            tenant_id=self.tenant, email="owner@example.com",
            display_name="Owner", password=PASSWORD, role="owner",
        )
        self.entitlement(plan_id="business_plus", agents=[AGENT])
        self.other_tenant = self.app.auth.create_tenant("Tenant Two")
        self.other_user = self.app.auth.create_local_user(
            tenant_id=self.other_tenant, email="other@example.com",
            display_name="Other", password=PASSWORD, role="owner",
        )
        self.entitlement(tenant_id=self.other_tenant, plan_id="business_plus", agents=[AGENT])

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self._tmp.cleanup()

    def entitlement(self, *, tenant_id: str | None = None, **kwargs):
        token = entitlement_token(
            self.private, tenant_id=tenant_id or self.tenant, **kwargs)
        return self.app.entitlements.ingest(
            token, expected_tenant_id=tenant_id or self.tenant)

    def http(self, method: str, path: str, *, json_body=None, body: bytes | None = None,
             token: str | None = None, headers: dict[str, str] | None = None,
             cookies: dict[str, str] | None = None) -> dict:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = dict(headers or {})
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        if cookies:
            hdrs["Cookie"] = "; ".join(f"{name}={value}" for name, value in cookies.items())
        data = body
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        response = conn.getresponse()
        payload = response.read()
        raw_headers = response.getheaders()
        result = {
            "status": response.status,
            "headers": {key.lower(): value for key, value in raw_headers},
            "set_cookies": [value for key, value in raw_headers if key.lower() == "set-cookie"],
            "raw": payload,
        }
        try:
            result["json"] = json.loads(payload) if payload else None
        except ValueError:
            result["json"] = None
        conn.close()
        return result

    def login(self, email: str = "owner@example.com", password: str = PASSWORD) -> dict:
        response = self.http("POST", "/api/v1/auth/login", json_body={
            "email": email, "password": password,
            "device_name": "test-device", "platform": "linux",
        })
        self.assertEqual(response["status"], 200, response["raw"])
        tokens = response["json"]
        tokens["cookies"] = parse_cookies(response["set_cookies"])
        tokens["set_cookies"] = response["set_cookies"]
        return tokens

    def upload_project(self, token: str, files: dict[str, str] | None = None) -> dict:
        content = make_zip(files or {"app.py": "print('hello')\n"})
        response = self.http(
            "POST", "/api/v1/artifacts", body=content, token=token,
            headers={"Content-Type": "application/octet-stream", "X-File-Name": "project.zip"},
        )
        self.assertEqual(response["status"], 201, response["raw"])
        return response["json"]["artifact"]

    def submit_job(self, token: str, artifact_id: str, *, key: str = "idempotency-key-1",
                   **overrides) -> dict:
        payload = {
            "agent_id": AGENT, "skill_id": SKILL, "mode": "analyze",
            "target": ".", "params": {}, "input_artifact_id": artifact_id,
            "idempotency_key": key,
        }
        payload.update(overrides)
        return self.http("POST", "/api/v1/jobs", json_body=payload, token=token)


class HealthTests(ApiTestCase):
    def test_live_and_ready(self) -> None:
        live = self.http("GET", "/api/v1/health/live")
        self.assertEqual(live["status"], 200)
        self.assertEqual(live["json"]["status"], "live")
        self.assertIn("version", live["json"])
        ready = self.http("GET", "/api/v1/health/ready")
        self.assertEqual(ready["status"], 200)
        self.assertEqual(ready["json"]["status"], "ready")
        self.assertEqual(ready["headers"]["x-frame-options"], "DENY")
        self.assertIn("content-security-policy", ready["headers"])
        self.assertIn("x-request-id", ready["headers"])

    def test_ready_fails_closed_without_trust_anchors(self) -> None:
        settings = make_settings(
            self.root / "other", AXYRON_SERVER_AUTH_MODE="platform",
            AXYRON_PLATFORM_BASE_URL="https://api.example.com",
            AXYRON_PLATFORM_ENTITLEMENT_URL="https://api.example.com/entitlements",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(self.keystore),
        )
        app = ServerApp(settings, database=self.app.db)
        app.entitlements._keys = {}  # simulate missing trust anchors
        app.entitlements._keys_path = None
        from core.server.http import Request

        response = app.handle(Request(
            method="GET", path="/api/v1/health/ready", raw_query="", headers={},
            body=b"", remote_ip="127.0.0.1", scheme="http", request_id="r1",
        ))
        self.assertEqual(response.status, 503)
        payload = json.loads(response.body)
        self.assertIn("entitlement-trust-anchors-missing", payload["reasons"])

    def test_unknown_route_and_method(self) -> None:
        self.assertEqual(self.http("GET", "/api/v1/nope")["status"], 404)
        self.assertEqual(self.http("PATCH", "/api/v1/me")["status"], 405)

    def test_cors_preflight(self) -> None:
        allowed = self.http("OPTIONS", "/api/v1/me", headers={"Origin": "http://127.0.0.1:8080"})
        self.assertEqual(allowed["status"], 204)
        self.assertEqual(allowed["headers"]["access-control-allow-origin"], "http://127.0.0.1:8080")
        denied = self.http("OPTIONS", "/api/v1/me", headers={"Origin": "https://evil.example"})
        self.assertEqual(denied["status"], 403)

    def test_unsupported_media_type_is_rejected(self) -> None:
        response = self.http(
            "POST", "/api/v1/auth/login", body=b"not-json",
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(response["status"], 415)
        self.assertEqual(response["json"]["error"]["code"], "unsupported-media-type")

    def test_job_unknown_field_is_rejected(self) -> None:
        tokens = self.login()
        artifact = self.upload_project(tokens["access_token"])
        response = self.submit_job(tokens["access_token"], artifact["id"], tenant_id="evil")
        self.assertEqual(response["status"], 400)
        self.assertEqual(response["json"]["error"]["code"], "unknown-field")


class AuthApiTests(ApiTestCase):
    def test_unauthenticated_requests_are_rejected(self) -> None:
        for path in ("/api/v1/me", "/api/v1/usage", "/api/v1/agents", "/api/v1/jobs"):
            response = self.http("GET", path)
            self.assertEqual(response["status"], 401, path)
            self.assertEqual(response["json"]["error"]["code"], "authentication-required")

    def test_invalid_credentials_are_rejected(self) -> None:
        response = self.http("POST", "/api/v1/auth/login", json_body={
            "email": "owner@example.com", "password": "wrong password value",
            "device_name": "cli", "platform": "linux",
        })
        self.assertEqual(response["status"], 401)
        self.assertEqual(response["json"]["error"]["code"], "invalid-credentials")

    def test_login_me_and_logout(self) -> None:
        tokens = self.login()
        self.assertIn("access_token", tokens)
        self.assertIn("refresh_token", tokens)
        self.assertIn("csrf_token", tokens)
        self.assertIn("axyron_access", tokens["cookies"])
        self.assertIn("axyron_refresh", tokens["cookies"])
        cookie_headers = " ".join(tokens["set_cookies"])
        self.assertIn("HttpOnly", cookie_headers)
        self.assertIn("SameSite=Strict", cookie_headers)
        me = self.http("GET", "/api/v1/me", token=tokens["access_token"])
        self.assertEqual(me["status"], 200)
        self.assertEqual(me["json"]["account"]["email"], "owner@example.com")
        self.assertEqual(me["json"]["tenant"]["id"], self.tenant)
        self.assertFalse(me["json"]["subscription_required"])
        self.assertEqual(me["json"]["subscription"]["plan_id"], "business_plus")
        self.assertEqual(me["json"]["quota"]["plan_id"], "business_plus")
        logout = self.http("POST", "/api/v1/auth/logout", token=tokens["access_token"])
        self.assertEqual(logout["status"], 200)
        self.assertTrue(logout["json"]["revoked"])
        after = self.http("GET", "/api/v1/me", token=tokens["access_token"])
        self.assertEqual(after["status"], 401)

    def test_refresh_rotates_and_rejects_replay(self) -> None:
        tokens = self.login()
        refreshed = self.http("POST", "/api/v1/auth/refresh", json_body={
            "refresh_token": tokens["refresh_token"]})
        self.assertEqual(refreshed["status"], 200)
        new_access = refreshed["json"]["access_token"]
        self.assertNotEqual(refreshed["json"]["refresh_token"], tokens["refresh_token"])
        self.assertEqual(self.http("GET", "/api/v1/me", token=new_access)["status"], 200)
        replay = self.http("POST", "/api/v1/auth/refresh", json_body={
            "refresh_token": tokens["refresh_token"]})
        self.assertEqual(replay["status"], 401)

    def test_cookie_authentication_and_csrf_enforcement(self) -> None:
        tokens = self.login()
        cookies = tokens["cookies"]
        me = self.http("GET", "/api/v1/me", cookies={"axyron_access": cookies["axyron_access"]})
        self.assertEqual(me["status"], 200)
        artifact = make_zip({"app.py": "print('x')\n"})
        without = self.http(
            "POST", "/api/v1/artifacts", body=artifact,
            cookies={"axyron_access": cookies["axyron_access"]},
            headers={"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(without["status"], 403)
        self.assertEqual(without["json"]["error"]["code"], "csrf-token-invalid")
        with_csrf = self.http(
            "POST", "/api/v1/artifacts", body=artifact,
            cookies={"axyron_access": cookies["axyron_access"], "axyron_csrf": cookies["axyron_csrf"]},
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": cookies["axyron_csrf"]},
        )
        self.assertEqual(with_csrf["status"], 201, with_csrf["raw"])

    def test_cookie_refresh_requires_csrf(self) -> None:
        tokens = self.login()
        cookies = tokens["cookies"]
        missing = self.http("POST", "/api/v1/auth/refresh", cookies={
            "axyron_refresh": cookies["axyron_refresh"], "axyron_csrf": cookies["axyron_csrf"]})
        self.assertEqual(missing["status"], 403)
        ok = self.http(
            "POST", "/api/v1/auth/refresh",
            cookies={"axyron_refresh": cookies["axyron_refresh"], "axyron_csrf": cookies["axyron_csrf"]},
            headers={"X-CSRF-Token": cookies["axyron_csrf"]},
        )
        self.assertEqual(ok["status"], 200, ok["raw"])
        self.assertIn("axyron_refresh", parse_cookies(ok["set_cookies"]))

    def test_no_subscription_blocks_protected_endpoints(self) -> None:
        tenant = self.app.auth.create_tenant("Unsubscribed")
        self.app.auth.create_local_user(
            tenant_id=tenant, email="free@example.com", display_name="Free",
            password=PASSWORD, role="owner",
        )
        tokens = self.login(email="free@example.com")
        me = self.http("GET", "/api/v1/me", token=tokens["access_token"])
        self.assertEqual(me["status"], 200)
        self.assertTrue(me["json"]["subscription_required"])
        self.assertIsNone(me["json"]["subscription"])
        self.assertIsNone(me["json"]["quota"])
        for path in ("/api/v1/usage", "/api/v1/agents", "/api/v1/tools"):
            response = self.http("GET", path, token=tokens["access_token"])
            self.assertEqual(response["status"], 402, path)
            self.assertEqual(response["json"]["error"]["code"],
                             "active-paid-subscription-required")

    def test_plans_list_excludes_free_tier(self) -> None:
        tokens = self.login()
        response = self.http("GET", "/api/v1/plans", token=tokens["access_token"])
        self.assertEqual(response["status"], 200)
        plan_ids = [plan["plan_id"] for plan in response["json"]["plans"]]
        self.assertEqual(plan_ids, [
            "starter", "professional", "advanced", "business", "business_plus", "enterprise"])
        self.assertTrue(all(plan["free_plan"] is False for plan in response["json"]["plans"]))

    def test_database_unavailable_returns_logged_503(self) -> None:
        from unittest.mock import patch

        from core.server.db import DatabaseUnavailable

        token = self.login()["access_token"]
        with patch.object(self.app.entitlements, "get",
                          side_effect=DatabaseUnavailable("database unavailable")), \
                patch("core.server.app.log_event") as log_event:
            response = self.http("GET", "/api/v1/agents", token=token)
        self.assertEqual(response["status"], 503)
        self.assertEqual(response["json"]["error"]["code"], "service-unavailable")
        logged = [call.args[2] for call in log_event.call_args_list]
        self.assertIn("database-unavailable", logged)


class JobApiTests(ApiTestCase):
    def test_catalog_endpoints(self) -> None:
        tokens = self.login()
        token = tokens["access_token"]
        agents = self.http("GET", "/api/v1/agents", token=token)
        self.assertEqual(agents["status"], 200)
        self.assertIn(AGENT, [item["agent_id"] for item in agents["json"]["agents"]])
        shown = self.http("GET", f"/api/v1/agents/{AGENT}", token=token)
        self.assertEqual(shown["status"], 200)
        self.assertIn(SKILL, [skill["skill_id"] for skill in shown["json"]["skills"]])
        tools = self.http("GET", "/api/v1/tools", token=token)
        self.assertEqual(tools["status"], 200)
        self.assertEqual(len(tools["json"]["tools"]), 70)
        unentitled = self.http("GET", "/api/v1/agents/agent.ai_security_agent", token=token)
        self.assertEqual(unentitled["status"], 403)

    def test_artifact_upload_list_download_and_capability(self) -> None:
        tokens = self.login()
        token = tokens["access_token"]
        artifact = self.upload_project(token, {"app.py": "print('hello')\n"})
        self.assertNotIn("storage_key", artifact)
        self.assertEqual(artifact["kind"], "project")
        listed = self.http("GET", "/api/v1/artifacts", token=token)
        self.assertEqual([item["id"] for item in listed["json"]["artifacts"]], [artifact["id"]])
        downloaded = self.http("GET", f"/api/v1/artifacts/{artifact['id']}/download", token=token)
        self.assertEqual(downloaded["status"], 200)
        self.assertIn("attachment", downloaded["headers"]["content-disposition"])
        self.assertGreater(len(downloaded["raw"]), 0)
        capability = self.http(
            "POST", f"/api/v1/artifacts/{artifact['id']}/download-token", token=token)
        self.assertEqual(capability["status"], 200)
        capability_url = capability["json"]["url"]
        path = capability_url.split("127.0.0.1:8080", 1)[1]
        public = self.http("GET", path)
        self.assertEqual(public["status"], 200)
        self.assertEqual(public["raw"], downloaded["raw"])
        tampered = self.http("GET", path[:-1] + ("A" if path[-1] != "A" else "B"))
        self.assertEqual(tampered["status"], 401)

    def test_invalid_archive_is_rejected_without_registration(self) -> None:
        tokens = self.login()
        response = self.http(
            "POST", "/api/v1/artifacts", body=make_zip({"../escape.txt": "bad"}),
            token=tokens["access_token"],
            headers={"Content-Type": "application/zip", "X-File-Name": "bad.zip"},
        )
        self.assertEqual(response["status"], 400)
        self.assertEqual(response["json"]["error"]["code"], "invalid-project-archive")
        listed = self.http("GET", "/api/v1/artifacts", token=tokens["access_token"])
        self.assertEqual(listed["json"]["artifacts"], [])

    def test_job_lifecycle_and_idempotency(self) -> None:
        tokens = self.login()
        token = tokens["access_token"]
        artifact = self.upload_project(token)
        created = self.submit_job(token, artifact["id"])
        self.assertEqual(created["status"], 201, created["raw"])
        job = created["json"]["job"]
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["tenant_id"], self.tenant)
        self.assertEqual(created["json"]["execution"]["tools"], ["static_analyzer"])
        replay = self.submit_job(token, artifact["id"])
        self.assertEqual(replay["status"], 200)
        self.assertFalse(replay["json"]["created"])
        self.assertEqual(replay["json"]["job"]["id"], job["id"])
        conflict = self.submit_job(token, artifact["id"], key="idempotency-key-1", params={"x": 1})
        self.assertEqual(conflict["status"], 409)
        listed = self.http("GET", "/api/v1/jobs", token=token)
        self.assertEqual([item["id"] for item in listed["json"]["jobs"]], [job["id"]])
        shown = self.http("GET", f"/api/v1/jobs/{job['id']}", token=token)
        self.assertEqual(shown["status"], 200)
        self.assertEqual([event["event_type"] for event in shown["json"]["events"]], ["job.created"])
        events = self.http("GET", f"/api/v1/jobs/{job['id']}/events", token=token)
        self.assertEqual(events["status"], 200)
        cancelled = self.http("POST", f"/api/v1/jobs/{job['id']}/cancel", token=token)
        self.assertEqual(cancelled["status"], 200)
        self.assertEqual(cancelled["json"]["job"]["status"], "cancelled")
        reservation = self.app.store.reservation_for_job(self.tenant, job["id"])
        self.assertEqual(reservation["status"], "released")

    def test_job_admission_validation(self) -> None:
        tokens = self.login()
        token = tokens["access_token"]
        artifact = self.upload_project(token)
        bad_mode = self.submit_job(token, artifact["id"], mode="execute")
        self.assertEqual(bad_mode["status"], 400)
        bad_target = self.submit_job(token, artifact["id"], target="../escape")
        self.assertEqual(bad_target["status"], 400)
        unentitled = self.submit_job(token, artifact["id"], agent_id="agent.ai_security_agent")
        self.assertEqual(unentitled["status"], 403)
        missing = self.submit_job(token, artifact["id"], input_artifact_id="missing")
        self.assertEqual(missing["status"], 404)

    def test_monthly_quota_is_enforced_by_the_api(self) -> None:
        tenant = self.app.auth.create_tenant("Quota Tenant")
        self.app.auth.create_local_user(
            tenant_id=tenant, email="quota@example.com", display_name="Quota",
            password=PASSWORD, role="owner",
        )
        self.entitlement(
            tenant_id=tenant, plan_id="business_plus", agents=[AGENT],
            limits={"executions_per_month": 1})
        tokens = self.login(email="quota@example.com")
        token = tokens["access_token"]
        artifact = self.upload_project(token)
        first = self.submit_job(token, artifact["id"], key="quota-key-1")
        self.assertEqual(first["status"], 201, first["raw"])
        second = self.submit_job(token, artifact["id"], key="quota-key-2")
        self.assertEqual(second["status"], 429)
        self.assertEqual(second["json"]["error"]["code"], "monthly-execution-quota-exceeded")
        self.assertIsNotNone(second["json"]["error"]["details"]["reset_at"])

    def test_cross_tenant_resources_are_not_found(self) -> None:
        tokens = self.login()
        artifact = self.upload_project(tokens["access_token"])
        job = self.submit_job(tokens["access_token"], artifact["id"])["json"]["job"]
        other = self.login(email="other@example.com")
        other_token = other["access_token"]
        for path in (
            f"/api/v1/jobs/{job['id']}", f"/api/v1/jobs/{job['id']}/events",
            f"/api/v1/artifacts/{artifact['id']}",
            f"/api/v1/artifacts/{artifact['id']}/download",
        ):
            response = self.http("GET", path, token=other_token)
            self.assertEqual(response["status"], 404, path)
        self.assertEqual(self.http("GET", "/api/v1/jobs", token=other_token)["json"]["jobs"], [])
        self.assertEqual(self.http("GET", "/api/v1/artifacts", token=other_token)["json"]["artifacts"], [])
        first_devices = self.http("GET", "/api/v1/devices", token=tokens["access_token"])["json"]["devices"]
        other_devices = self.http("GET", "/api/v1/devices", token=other_token)["json"]["devices"]
        self.assertTrue(first_devices and other_devices)
        self.assertFalse({item["id"] for item in first_devices}
                         & {item["id"] for item in other_devices})

    def test_audit_endpoint_requires_admin_and_chain_verifies(self) -> None:
        tokens = self.login()
        token = tokens["access_token"]
        artifact = self.upload_project(token)
        self.submit_job(token, artifact["id"])
        audit = self.http("GET", "/api/v1/audit?verify=1", token=token)
        self.assertEqual(audit["status"], 200)
        self.assertTrue(audit["json"]["chain_valid"])
        actions = [event["action"] for event in audit["json"]["events"]]
        self.assertIn("artifact.upload", actions)
        self.assertIn("job.submit", actions)
        self.app.auth.create_local_user(
            tenant_id=self.tenant, email="member@example.com", display_name="Member",
            password=PASSWORD, role="member",
        )
        member = self.login(email="member@example.com")
        denied = self.http("GET", "/api/v1/audit", token=member["access_token"])
        self.assertEqual(denied["status"], 403)

    def test_devices_and_sessions_can_be_revoked(self) -> None:
        first = self.login()
        second = self.login()
        token = first["access_token"]
        devices = self.http("GET", "/api/v1/devices", token=token)
        self.assertEqual(devices["status"], 200)
        self.assertEqual(len(devices["json"]["devices"]), 2)
        revoked = self.http(
            "DELETE", f"/api/v1/devices/{second['device_id']}", token=token)
        self.assertEqual(revoked["status"], 200)
        self.assertEqual(self.http("GET", "/api/v1/me", token=second["access_token"])["status"], 401)
        sessions = self.http("GET", "/api/v1/sessions", token=token)
        session_ids = [item["id"] for item in sessions["json"]["sessions"]]
        self.assertIn(first["session_id"], session_ids)
        self.assertEqual(self.http(
            "DELETE", f"/api/v1/sessions/{first['session_id']}", token=token)["status"], 200)
        self.assertEqual(self.http(
            "DELETE", f"/api/v1/sessions/{first['session_id']}", token=token)["status"], 401)


class RateLimitApiTests(ApiTestCase):
    auth_rate_limit = 2

    def test_auth_rate_limit(self) -> None:
        statuses = []
        for _ in range(3):
            response = self.http("POST", "/api/v1/auth/login", json_body={
                "email": "owner@example.com", "password": "wrong password value",
                "device_name": "cli", "platform": "linux",
            })
            statuses.append(response["status"])
        self.assertEqual(statuses, [401, 401, 429])


