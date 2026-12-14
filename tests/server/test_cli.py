"""End-to-end tests for the remote ``axyron`` CLI against the real API."""
from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from core.server.__main__ import Server
from core.server.app import ServerApp
from core.server.cli import main, validate_server_url
from core.server.worker import JobWorker

from tests.server.support import (
    entitlement_token,
    make_keypair,
    make_settings,
    write_keystore,
)

PASSWORD = "correct horse battery staple"
AGENT = "agent.python_engineering_agent"
SKILL = "skill.python_engineering.type_safety"


class CLITestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.config = self.root / "credentials.json"
        private, public = make_keypair()
        self.app = ServerApp(make_settings(
            self.root,
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(
                write_keystore(self.root / "keys.json", public)),
            AXYRON_SERVER_JOB_LEASE_SECONDS="60",
            AXYRON_SERVER_JOB_TIMEOUT_SECONDS="120",
        ))
        self.server = Server(("127.0.0.1", 0), self.app)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.server_url = f"http://127.0.0.1:{self.port}"
        self.tenant = self.app.auth.create_tenant("CLI Tenant")
        self.user = self.app.auth.create_local_user(
            tenant_id=self.tenant, email="cli@example.com", display_name="CLI",
            password=PASSWORD, role="owner")
        self.app.entitlements.ingest(
            entitlement_token(private, tenant_id=self.tenant,
                              plan_id="business_plus", agents=[AGENT]),
            expected_tenant_id=self.tenant,
        )
        self.env = mock.patch.dict(os.environ, {"AXYRON_CLI_NO_KEYRING": "1"})
        self.env.start()

    def tearDown(self) -> None:
        self.env.stop()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self._tmp.cleanup()

    def run_cli(self, *args: str, stdin: str | None = None) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        old_stdin = os.sys.stdin
        try:
            if stdin is not None:
                os.sys.stdin = io.StringIO(stdin)
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main([*args, "--config", str(self.config),
                             "--server", self.server_url])
        finally:
            os.sys.stdin = old_stdin
        return code, stdout.getvalue(), stderr.getvalue()

    def login(self) -> None:
        code, out, err = self.run_cli(
            "login", "--email", "cli@example.com", "--password-stdin", "--json",
            stdin=PASSWORD + "\n")
        self.assertEqual(code, 0, err)

    def payload(self, text: str):
        return json.loads(text)


class LoginAndCatalogTests(CLITestCase):
    def test_login_stores_credentials_with_restricted_permissions(self) -> None:
        self.login()
        self.assertTrue(self.config.is_file())
        mode = stat.S_IMODE(self.config.stat().st_mode)
        self.assertEqual(mode, 0o600)
        stored = json.loads(self.config.read_text())
        self.assertEqual(stored["server"], self.server_url)
        self.assertTrue(stored["refresh_token"].startswith("rf1."))

        code, out, err = self.run_cli("account", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.payload(out)["account"]["email"], "cli@example.com")

        code, out, err = self.run_cli("config", "--json")
        self.assertEqual(code, 0, err)
        config = self.payload(out)
        self.assertTrue(config["logged_in"])
        serialized = json.dumps(config)
        self.assertNotIn("access_token", serialized)
        self.assertNotIn("refresh_token", serialized)

    def test_catalog_usage_and_logout(self) -> None:
        self.login()
        code, out, err = self.run_cli("agents", "list", "--json")
        self.assertEqual(code, 0, err)
        agents = self.payload(out)["agents"]
        self.assertIn(AGENT, [item["agent_id"] for item in agents])

        code, out, err = self.run_cli("agents", "show", AGENT, "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.payload(out)["agent_id"], AGENT)

        code, out, err = self.run_cli("tools", "list", "--json")
        self.assertEqual(code, 0, err)
        self.assertTrue(self.payload(out)["tools"])

        code, out, err = self.run_cli("usage", "--json")
        self.assertEqual(code, 0, err)
        self.assertIn("plan_id", self.payload(out))

        code, out, err = self.run_cli("logout", "--json")
        self.assertEqual(code, 0, err)
        self.assertTrue(self.payload(out)["revoked"])
        self.assertFalse(self.config.exists())
        code, out, err = self.run_cli("account", "--json")
        self.assertEqual(code, 1)
        self.assertIn("not-logged-in", err)

    def test_wrong_password_fails_without_persisting(self) -> None:
        code, out, err = self.run_cli(
            "login", "--email", "cli@example.com", "--password-stdin",
            stdin="not-the-password\n")
        self.assertEqual(code, 1)
        self.assertIn("invalid-credentials", err)
        self.assertFalse(self.config.exists())

    def test_refresh_recovers_an_expired_access_token(self) -> None:
        self.login()
        stored = json.loads(self.config.read_text())
        stored["access_token"] = "ac1.invalid"
        stored["expires_at"] = 0
        self.config.write_text(json.dumps(stored))
        os.chmod(self.config, 0o600)

        code, out, err = self.run_cli("account", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.payload(out)["account"]["email"], "cli@example.com")
        refreshed = json.loads(self.config.read_text())
        self.assertNotEqual(refreshed["access_token"], "ac1.invalid")
        self.assertNotEqual(refreshed["refresh_token"], stored["refresh_token"])
        self.assertGreater(refreshed["expires_at"], 0)

    def test_devices_and_sessions(self) -> None:
        self.login()
        code, out, err = self.run_cli("devices", "list", "--json")
        self.assertEqual(code, 0, err)
        devices = self.payload(out)["devices"]
        self.assertTrue(devices)
        code, out, err = self.run_cli("sessions", "list", "--json")
        self.assertEqual(code, 0, err)
        self.assertTrue(self.payload(out)["sessions"])


class RunTests(CLITestCase):
    def test_run_uploads_executes_and_downloads_the_result(self) -> None:
        self.login()
        project = self.root / "project"
        project.mkdir()
        (project / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n")
        download = self.root / "result.json"
        worker = JobWorker(
            self.app.settings, database=self.app.db, store=self.app.store,
            artifacts=self.app.artifacts)
        errors: list[BaseException] = []

        def consume() -> None:
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    if worker.run_once():
                        return
                    time.sleep(0.1)
                raise AssertionError("worker did not claim the job")
            except BaseException as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        consumer = threading.Thread(target=consume, daemon=True)
        consumer.start()
        code, out, err = self.run_cli(
            "run", AGENT, "--target", str(project), "--skill", SKILL,
            "--poll", "0.2", "--timeout", "120", "--download", str(download),
            "--json")
        consumer.join(timeout=60)
        self.assertFalse(errors, errors)
        self.assertEqual(code, 0, err)
        payload = self.payload(out)
        self.assertEqual(payload["job"]["status"], "succeeded", payload)
        self.assertEqual(payload["result"]["status"], "succeeded")
        self.assertTrue(download.is_file())
        downloaded = json.loads(download.read_text())
        self.assertEqual(downloaded["status"], "succeeded")

    def test_run_no_wait_and_jobs_show(self) -> None:
        self.login()
        project = self.root / "project"
        project.mkdir()
        (project / "app.py").write_text("print('hello')\n")
        code, out, err = self.run_cli(
            "run", AGENT, "--target", str(project), "--skill", SKILL,
            "--no-wait", "--json")
        self.assertEqual(code, 0, err)
        job = self.payload(out)["job"]
        self.assertEqual(job["status"], "queued")

        code, out, err = self.run_cli("jobs", "list", "--json")
        self.assertEqual(code, 0, err)
        self.assertIn(job["id"], [item["id"] for item in self.payload(out)["jobs"]])

        code, out, err = self.run_cli("jobs", "show", job["id"], "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.payload(out)["job"]["id"], job["id"])

        code, out, err = self.run_cli("jobs", "cancel", job["id"], "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.payload(out)["job"]["status"], "cancelled")


class ServerURLTests(unittest.TestCase):
    def test_https_is_required_outside_loopback(self) -> None:
        self.assertEqual(validate_server_url("https://core.example.com"),
                         "https://core.example.com")
        self.assertEqual(validate_server_url("http://127.0.0.1:8080/"),
                         "http://127.0.0.1:8080")
        with self.assertRaises(Exception):
            validate_server_url("http://core.example.com")
        with self.assertRaises(Exception):
            validate_server_url("https://user:pass@core.example.com")


if __name__ == "__main__":
    unittest.main()
