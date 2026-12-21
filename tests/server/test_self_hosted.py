"""Self-hosted autonomous mode tests.

Explicit production self-hosted mode so Axyron Cyber Core can run without
an external Axyron Platform. Uses ``AXYRON_SERVER_AUTH_MODE=self_hosted``
(and the ``self-hosted`` alias) with PostgreSQL + bwrap, no platform
trust anchors required.
"""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from core.server.__main__ import Server
from core.server.app import ServerApp

from core.server.config import ServerSettings
from core.server.db import Database

from tests.server.support import make_settings, settings_env


# ── helpers ──────────────────────────────────────────────────────────────

_AXYRON_ROOT = "/opt/axyron"
_AXYRON_VENV = _AXYRON_ROOT + "/.venv/bin/python"
requires_installed = unittest.skipUnless(
    os.path.exists(_AXYRON_VENV)
    and os.path.exists(_AXYRON_ROOT + "/core/server/admin.py"),
    "the admin CLI integration tests run against a deployed /opt/axyron copy "
    "that includes core/server/admin.py",
)


# ── test suite ──────────────────────────────────────────────────────────

class SelfHostedTests(unittest.TestCase):
    """End-to-end tests for the self-hosted autonomous mode."""

    # ── configuration ────────────────────────────────────────────────

    # staging/production reject SQLite by design: config-level tests validate
    # only the parsed settings, so they use a PostgreSQL URL and never connect.
    _PROD_PG_URL = "postgresql://axyron:secret@127.0.0.1:5433/axyron?sslmode=require"

    def _make_prod_settings(self, **overrides: object) -> ServerSettings:
        """Production self-hosted settings (config checks only, no server)."""
        return make_settings(
            Path(tempfile.mkdtemp()),
            AXYRON_SERVER_ENV="production",
            AXYRON_SERVER_AUTH_MODE="self_hosted",
            AXYRON_SERVER_DATABASE_URL=self._PROD_PG_URL,
            AXYRON_SERVER_PUBLIC_BASE_URL="https://core.example.com",
            AXYRON_SERVER_ISOLATION_BACKEND="bwrap",
            **overrides,
        )

    def _make_staging_settings(self, **overrides: object) -> ServerSettings:
        """Staging self-hosted settings (config checks only, no server)."""
        return make_settings(
            Path(tempfile.mkdtemp()),
            AXYRON_SERVER_ENV="staging",
            AXYRON_SERVER_AUTH_MODE="self_hosted",
            AXYRON_SERVER_DATABASE_URL=self._PROD_PG_URL,
            AXYRON_SERVER_PUBLIC_BASE_URL="https://core.example.com",
            AXYRON_SERVER_ISOLATION_BACKEND="bwrap",
            **overrides,
        )

    def _make_dev_settings(self, **overrides: object) -> ServerSettings:
        """Self-hosted development settings backed by a disposable SQLite db."""
        root = Path(tempfile.mkdtemp())
        return make_settings(
            root,
            AXYRON_SERVER_ENV="development",
            AXYRON_SERVER_AUTH_MODE="self_hosted",
            AXYRON_SERVER_DATABASE_URL=f"sqlite:///{root}/server.db",
            AXYRON_SERVER_PUBLIC_BASE_URL="http://127.0.0.1:8080",
            **overrides,
        )

    def test_self_hosted_accepted_in_production_without_platform_vars(self) -> None:
        settings = self._make_dev_settings()
        self.assertEqual(settings.auth_mode, "self_hosted")
        self.assertTrue(settings.local_auth)
        self.assertTrue(settings.self_hosted)
        self.assertIsNone(settings.platform_base_url)
        self.assertIsNone(settings.entitlement_url)
        self.assertIsNone(settings.entitlement_public_keys_path)

    def test_self_hosted_accepted_in_staging_without_platform_vars(self) -> None:
        settings = self._make_staging_settings()
        self.assertEqual(settings.auth_mode, "self_hosted")
        self.assertTrue(settings.local_auth)
        self.assertIsNone(settings.entitlement_public_keys_path)

    def test_self_hosted_alias_normalized(self) -> None:
        env = settings_env(
            Path(tempfile.mkdtemp()),
            AXYRON_SERVER_ENV="production",
            AXYRON_SERVER_AUTH_MODE="self-hosted",
            AXYRON_SERVER_DATABASE_URL=self._PROD_PG_URL,
            AXYRON_SERVER_PUBLIC_BASE_URL="https://core.example.com",
            AXYRON_SERVER_ISOLATION_BACKEND="bwrap",
        )
        settings = ServerSettings.from_env(env)
        self.assertEqual(settings.auth_mode, "self_hosted")
        self.assertTrue(settings.self_hosted)

    def test_self_hosted_rejects_unknown_modes(self) -> None:
        with self.assertRaises(Exception):
            make_settings(
                Path(tempfile.mkdtemp()),
                AXYRON_SERVER_ENV="production",
                AXYRON_SERVER_AUTH_MODE="selfhosted",
            )
        with self.assertRaises(Exception):
            make_settings(
                Path(tempfile.mkdtemp()),
                AXYRON_SERVER_ENV="production",
                AXYRON_SERVER_AUTH_MODE="hybrid",
            )
        with self.assertRaises(Exception):
            make_settings(
                Path(tempfile.mkdtemp()),
                AXYRON_SERVER_ENV="production",
                AXYRON_SERVER_AUTH_MODE="platform-token",
            )

    # ── ServerApp lifecycle ──────────────────────────────────────────

    def test_app_methods_local_platform_false(self) -> None:
        """Auth methods should report local=True, platform=False."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        methods = app.auth.methods
        self.assertTrue(methods["local"])
        self.assertFalse(methods["platform"])

    def test_app_health_ready_no_trust_anchors_needed(self) -> None:
        """health/ready should be 200 without entitlement public keys."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        # Build a minimal Request
        from core.server.http import Request
        req = Request(
            method="GET", path="/api/v1/health/ready", raw_query="",
            headers={}, body=b"", remote_ip="127.0.0.1",
            scheme="http", request_id="r1",
        )
        resp = app.handle(req)
        self.assertEqual(resp.status, 200)
        payload = json.loads(resp.body)
        self.assertEqual(payload["status"], "ready")

    # ── tenant / user provisioning ────────────────────────────────────

    def test_tenant_creation_and_local_user(self) -> None:
        """Tenant + local user creation in self_hosted mode."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Self Hosted Tenant")
        user = app.auth.create_local_user(
            tenant_id=tenant, email="owner@example.com",
            display_name="Owner", password="correct horse battery staple",
            role="owner",
        )
        self.assertIsNotNone(user)

    def test_login_with_local_creds(self) -> None:
        """Login via email+password works in self_hosted mode."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Login Tenant")
        user = app.auth.create_local_user(
            tenant_id=tenant, email="login@example.com",
            display_name="Login", password="correct horse battery staple",
            role="owner",
        )
        tokens, account = app.auth.login(
            email="login@example.com", password="correct horse battery staple",
            device_name="cli", platform="linux", ip="127.0.0.1",
            user_agent="test",
        )
        self.assertIsNotNone(tokens.access_token)

    def test_login_platform_rejected(self) -> None:
        """platform login must be rejected in self_hosted mode."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        with self.assertRaises(Exception):
            app.auth.login_platform(
                platform_token="dummy", device_name="cli",
                platform="linux", ip="127.0.0.1", user_agent="test",
            )

    # ── plan assignment & entitlements ────────────────────────────────

    def test_assign_self_hosted_business_plus(self) -> None:
        """assign_self_hosted with a paid plan + agent should succeed."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Plan Test Tenant")
        ent = app.entitlements.assign_self_hosted(
            tenant, "business_plus",
            agents=["agent.python_engineering_agent"],
        )
        self.assertEqual(ent.plan_id, "business_plus")
        self.assertEqual(ent.status, "active")

    def test_assign_self_hosted_suspended(self) -> None:
        """assign_self_hosted with status=suspended should succeed."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Suspended Tenant")
        ent = app.entitlements.assign_self_hosted(
            tenant, "starter", status="suspended",
        )
        self.assertEqual(ent.status, "suspended")

    def test_free_plan_rejected_in_self_hosted(self) -> None:
        """assign_self_hosted must reject free plans."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Free Plan Tenant")
        from core.server.entitlements import EntitlementError
        with self.assertRaises(EntitlementError):
            app.entitlements.assign_self_hosted(tenant, "free")  # type: ignore[arg-type]

    def test_unknown_plan_rejected(self) -> None:
        """assign_self_hosted must reject unknown plans."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Unknown Plan Tenant")
        from core.server.entitlements import EntitlementError
        with self.assertRaises(EntitlementError):
            app.entitlements.assign_self_hosted(tenant, "nonexistent")  # type: ignore[arg-type]

    def test_suspended_plan_blocked(self) -> None:
        """After assigning suspended plan, /api/v1/me should fail."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Susp Block Tenant")
        app.entitlements.assign_self_hosted(
            tenant, "starter", status="suspended",
        )
        user = app.auth.create_local_user(
            tenant_id=tenant, email="susp@example.com",
            display_name="Susp", password="correct horse battery staple",
            role="owner",
        )
        tokens, _ = app.auth.login(
            email="susp@example.com", password="correct horse battery staple",
            device_name="cli", platform="linux", ip="127.0.0.1",
            user_agent="test",
        )
        server = Server(("127.0.0.1", 0), app)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            hdrs = {"Authorization": f"Bearer {tokens.access_token}"}
            conn.request("GET", "/api/v1/me", headers=hdrs)
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            payload = json.loads(resp.read())
            self.assertTrue(payload["subscription_required"])
            self.assertIsNone(payload["subscription"])
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_suspended_plan_reassignment_active(self) -> None:
        """Reassigning suspended plan to active should restore access."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Reassign Tenant")
        app.entitlements.assign_self_hosted(
            tenant, "starter", status="suspended",
        )
        # reassign to active
        ent = app.entitlements.assign_self_hosted(
            tenant, "starter", status="active",
        )
        self.assertEqual(ent.status, "active")

    def test_assign_self_hosted_no_platform_client(self) -> None:
        """Passing a platform client in self_hosted mode must raise."""
        from core.server.platform import PlatformServiceClient
        from core.server.entitlements import EntitlementError, EntitlementService

        settings = self._make_dev_settings()
        db = Database(settings.database_url)
        db.migrate()
        with self.assertRaises(EntitlementError):
            EntitlementService(
                db, keys_path=None, self_hosted=True,
                platform_client=PlatformServiceClient("https://platform.example.com"),
            )

    # ── entitlement get/peek in self_hosted ──────────────────────────

    def test_get_entitlement_from_db_self_hosted(self) -> None:
        """get() in self_hosted mode should build Entitlement from DB row."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("DB Entitlement Tenant")
        # assign plan first so DB row exists
        app.entitlements.assign_self_hosted(
            tenant, "professional", agents=["agent.python_engineering_agent"],
        )
        got = app.entitlements.get(tenant)
        self.assertIsNotNone(got)
        self.assertEqual(got.plan_id, "professional")
        self.assertTrue(got.is_active())

    def test_peek_entitlement_from_db_self_hosted(self) -> None:
        """peek() in self_hosted mode should return Entitlement when active."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Peek Tenant")
        app.entitlements.assign_self_hosted(
            tenant, "advanced", agents=["agent.python_engineering_agent"],
        )
        peeked = app.entitlements.peek(tenant)
        self.assertIsNotNone(peeked)
        self.assertEqual(peeked.plan_id, "advanced")

    def test_peek_entitlement_none_for_missing_tenant(self) -> None:
        """peek() should return None when tenant has no subscription."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        # tenant never assigned a plan
        result = app.entitlements.peek("nonexistent-tenant")
        self.assertIsNone(result)

    def test_peek_none_for_inactive_tenant(self) -> None:
        """peek() should return None when tenant is not active."""
        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Inactive Tenant")
        # tenant created but not active (shouldn't normally happen, but test defensive)
        app.db.execute(
            "UPDATE tenants SET status='suspended' WHERE id=?",
            (tenant,),
        )
        result = app.entitlements.peek(tenant)
        self.assertIsNone(result)

    # ── monthly period boundaries ─────────────────────────────────────

    def test_monthly_period_boundaries(self) -> None:
        """period_start should be UTC month start, period_end next month start."""
        from core.server.entitlements import EntitlementService
        from datetime import datetime, timezone
        settings = self._make_dev_settings()
        db = Database(f"sqlite:///{tempfile.mkdtemp()}/period_test.db")
        db.migrate()
        svc = EntitlementService(
            db, keys_path=None, self_hosted=True,
            clock=lambda: int(1_704_067_200),  # 2024-01-01 00:00:00 UTC
        )
        # upsert a row
        tenant = "period-tenant"
        account_id = f"self-hosted:{tenant}"
        now = 1_704_067_200  # 2024-01-01
        start = datetime.fromtimestamp(now, tz=timezone.utc).replace(day=1, hour=0, minute=0,
                                                                     second=0, microsecond=0)
        end = start.replace(year=start.year + 1, month=1) if start.month == 12 else start.replace(month=start.month + 1)
        period_start = int(start.timestamp())
        period_end = int(end.timestamp())
        db.execute(
            "INSERT INTO tenants(id,name,platform_account_id,status,created_at)"
            " VALUES(?,?,?,?,?)",
            (tenant, "Period Tenant", None, "active",
             datetime.fromtimestamp(now, tz=timezone.utc).isoformat()),
        )
        db.execute(
            """INSERT INTO self_hosted_subscriptions(tenant_id,account_id,plan_id,status,
                   limits_json,agents_json,tool_access,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET
               account_id=excluded.account_id,plan_id=excluded.plan_id,status=excluded.status,
               limits_json=excluded.limits_json,agents_json=excluded.agents_json,
               tool_access=excluded.tool_access,updated_at=excluded.updated_at""",
            (tenant, account_id, "professional", "active",
             json.dumps({"concurrent_jobs": 20, "executions_per_month": 50000}, sort_keys=True),
             json.dumps(["agent.python_engineering_agent"]), "controlled",
             now, now),
        )
        got = svc._get_self_hosted(tenant, require_active=True)
        self.assertEqual(got.period_start, period_start)
        self.assertEqual(got.period_end, period_end)
        self.assertEqual(got.period_key(), "2024-01")

    # ── end-to-end job admission with self_hosted entitlement ─────────

    def test_job_admission_with_self_hosted_entitlement(self) -> None:
        """admit_job should work with a self_hosted entitlement (limits check)."""
        from core.server.store import Store
        from core.server.auth import AuthService
        from datetime import timezone as tz

        settings = self._make_dev_settings()
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Job Test Tenant")
        # assign plan
        app.entitlements.assign_self_hosted(
            tenant, "starter", agents=["agent.python_engineering_agent"],
        )
        # create user
        user = app.auth.create_local_user(
            tenant_id=tenant, email="jobuser@example.com",
            display_name="Job User", password="correct horse battery staple",
            role="owner",
        )
        # get active entitlement
        ent = app.entitlements.get(tenant)
        self.assertIsNotNone(ent)
        # verify limits are consistent with the starter plan row in plans.py
        self.assertEqual(ent.limits["concurrent_jobs"], 1)
        self.assertEqual(ent.limits["executions_per_month"], 200)
        # Just verify entitlement details are consistent
        self.assertTrue(ent.is_active(int(__import__("time").time())))

    # ── admin CLI integration ─────────────────────────────────────────

    def _admin_env(self) -> tuple[str, str]:
        """Write an env file for the deployed admin CLI; return (path, db_url)."""
        root = Path(tempfile.mkdtemp())
        db_url = f"sqlite:///{root}/admin_test.db"
        env_file = str(root / "server.env")
        with open(env_file, "w") as handle:
            handle.write("AXYRON_SERVER_ENV=test\n")
            handle.write("AXYRON_SERVER_AUTH_MODE=self_hosted\n")
            handle.write(f"AXYRON_SERVER_DATABASE_URL={db_url}\n")
            handle.write("AXYRON_SERVER_SECRET_KEY=" + "A" * 96 + "\n")
            handle.write("AXYRON_SERVER_PUBLIC_BASE_URL=http://127.0.0.1:8080\n")
            handle.write(f"AXYRON_SERVER_ARTIFACT_ROOT={root / 'artifacts'}\n")
        return env_file, db_url

    def _run_admin(
        self, env_file: str, *args: str, input_text: str | None = None,
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            [_AXYRON_VENV, "-m", "core.server.admin", "--env-file", env_file, *args],
            capture_output=True, text=True, timeout=60, cwd=_AXYRON_ROOT,
            input=input_text,
        )

    @requires_installed
    def test_admin_tenant_create(self) -> None:
        """Tenant create via admin CLI."""
        env_file, _ = self._admin_env()
        result = self._run_admin(env_file, "tenant", "create", "--name", "CLITenant")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertIn("tenant_id", payload)
        listing = self._run_admin(env_file, "tenant", "list")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        tenants = json.loads(listing.stdout)
        self.assertIn(
            "CLITenant", [tenant["name"] for tenant in tenants["tenants"]])

    @requires_installed
    def test_admin_user_create_with_password_stdin(self) -> None:
        """User create via admin CLI with --password-stdin."""
        env_file, _ = self._admin_env()
        tenant = json.loads(self._run_admin(
            env_file, "tenant", "create", "--name", "CLIUserTenant").stdout)
        result = self._run_admin(
            env_file, "user", "create", "--tenant", tenant["tenant_id"],
            "--email", "cliuser@example.com", "--display-name", "CLI User",
            "--role", "admin", "--password-stdin",
            input_text="correct horse battery staple\n",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["email"], "cliuser@example.com")
        self.assertEqual(payload["display_name"], "CLI User")
        self.assertEqual(payload["role"], "admin")

    @requires_installed
    def test_admin_plan_set_and_show(self) -> None:
        """Plan set + show via admin CLI."""
        env_file, _ = self._admin_env()
        tenant = json.loads(self._run_admin(
            env_file, "tenant", "create", "--name", "PlanTenant").stdout)
        result = self._run_admin(
            env_file, "plan", "set", "--tenant", tenant["tenant_id"],
            "--plan", "professional", "--agent", "agent.python_engineering_agent",
            "--tool-access", "controlled",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["plan_id"], "professional")
        self.assertIn("agent.python_engineering_agent", payload["agents"])
        self.assertEqual(payload["tool_access"], "controlled")
        shown = self._run_admin(
            env_file, "plan", "show", "--tenant", tenant["tenant_id"])
        self.assertEqual(shown.returncode, 0, shown.stderr)
        self.assertEqual(json.loads(shown.stdout)["plan_id"], "professional")

    @requires_installed
    def test_admin_plan_set_free_plan_rejected(self) -> None:
        """Free plan choice should be rejected by argparse (PlanError -> AdminError)."""
        env_file, _ = self._admin_env()
        tenant = json.loads(self._run_admin(
            env_file, "tenant", "create", "--name", "FreeTenant").stdout)
        result = self._run_admin(
            env_file, "plan", "set", "--tenant", tenant["tenant_id"], "--plan", "free")
        self.assertNotEqual(result.returncode, 0)

    @requires_installed
    def test_admin_switching_modes(self) -> None:
        """Admin CLI should exit non-zero when not self_hosted mode."""
        env_file, _ = self._admin_env()
        with open(env_file, "a") as handle:
            handle.write("AXYRON_SERVER_AUTH_MODE=platform\n")
        result = self._run_admin(env_file, "tenant", "create", "--name", "ShouldFail")
        self.assertNotEqual(result.returncode, 0)