"""Real bubblewrap sandbox verification.

Skipped unless ``AXYRON_TEST_BWRAP=1``. An infrastructure runner with
unprivileged user namespaces enabled executes it to prove what the development
environment cannot: attestation, namespace confinement (no egress, read-only
system paths) and a complete job through :class:`JobWorker` inside bwrap.

Once enabled, an unavailable or broken sandbox is a failure, never a skip:
that is exactly the condition the worker must refuse to run under.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.app import ServerApp
from core.server.isolation import LaunchSpec, make_sandbox
from core.server.worker import JobWorker

from tests.server.support import (
    entitlement_token,
    make_keypair,
    make_settings,
    write_keystore,
)

AGENT = "agent.python_engineering_agent"
SKILL = "skill.python_engineering.type_safety"
ENABLED = os.environ.get("AXYRON_TEST_BWRAP") == "1"


def make_zip(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


@unittest.skipUnless(ENABLED, "set AXYRON_TEST_BWRAP=1 on a host with user namespaces")
@unittest.skipUnless(shutil.which("bwrap"), "bubblewrap is not installed")
class BubblewrapSandboxTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.settings = make_settings(
            self.root,
            AXYRON_SERVER_ISOLATION_BACKEND="bwrap",
            AXYRON_SERVER_REQUIRE_NONROOT_WORKER="0",
        )
        self.workspace = self.root / "probe"
        self.workspace.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def probe(self, code: str) -> subprocess.CompletedProcess[bytes]:
        sandbox = make_sandbox(self.settings)
        launch = LaunchSpec(
            argv=[sys.executable, "-s", "-B", "-c", code],
            workspace=self.workspace,
            memory_mb=512,
            timeout_seconds=30.0,
            max_output_bytes=64 * 1024,
        )
        command, limits = sandbox.wrap(launch)
        return subprocess.run(
            command, cwd=self.workspace, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=60, preexec_fn=limits,
            env={"PATH": "/usr/bin:/bin"},
        )

    def test_attestation_succeeds(self) -> None:
        sandbox = make_sandbox(self.settings)
        self.assertEqual(sandbox.name, "bwrap")
        self.assertTrue(sandbox.verified)
        sandbox.attest(self.settings)

    def test_sandbox_blocks_egress_and_protects_system_paths(self) -> None:
        host_only = self.root / "host-only.txt"
        host_only.write_text("host-secret", encoding="utf-8")
        completed = self.probe(
            "import socket\n"
            "sock = socket.socket()\n"
            "sock.settimeout(2.0)\n"
            "try:\n"
            "    sock.connect(('1.1.1.1', 53))\n"
            "    print('network-reachable')\n"
            "except OSError:\n"
            "    print('network-blocked')\n"
            "try:\n"
            "    open('/etc/passwd', 'a').write('x')\n"
            "    print('system-writable')\n"
            "except OSError:\n"
            "    print('system-readonly')\n"
            "try:\n"
            "    open(" + repr(str(host_only)) + ").read()\n"
            "    print('host-visible')\n"
            "except OSError:\n"
            "    print('host-hidden')\n"
            "open('probe.txt', 'w').write('ok')\n"
            "print('workspace-writable')\n"
        )
        output = completed.stdout.decode("utf-8", "replace")
        self.assertEqual(completed.returncode, 0, completed.stderr.decode("utf-8", "replace"))
        self.assertIn("network-blocked", output)
        self.assertIn("system-readonly", output)
        self.assertIn("host-hidden", output)
        self.assertIn("workspace-writable", output)
        self.assertNotIn("network-reachable", output)
        self.assertNotIn("system-writable", output)
        self.assertNotIn("host-visible", output)

    def test_job_executes_and_settles_inside_bwrap(self) -> None:
        private, public = make_keypair()
        settings = make_settings(
            self.root,
            AXYRON_SERVER_ISOLATION_BACKEND="bwrap",
            AXYRON_SERVER_REQUIRE_NONROOT_WORKER="0",
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(
                write_keystore(self.root / "keys.json", public)),
        )
        app = ServerApp(settings)
        tenant = app.auth.create_tenant("Bwrap Tenant")
        user = app.auth.create_local_user(
            tenant_id=tenant, email="bwrap@example.com", display_name="Bwrap",
            password="correct horse battery staple", role="owner",
        )
        entitlement = app.entitlements.ingest(
            entitlement_token(private, tenant_id=tenant, plan_id="business_plus",
                              agents=[AGENT]),
            expected_tenant_id=tenant,
        )
        content = make_zip({
            "app.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
            "tests/test_app.py": (
                "from app import add\n\n"
                "def test_add():\n"
                "    assert add(1, 2) == 3\n"
            ),
        })
        stored = app.artifacts.save_bytes(
            tenant, content, max_bytes=settings.upload_max_bytes)
        artifact_id = app.store.register_artifact(
            tenant_id=tenant, job_id=None, kind="project",
            storage_key=stored.storage_key, filename="project.zip",
            size_bytes=stored.size_bytes, sha256=stored.sha256,
            media_type="application/zip",
        )
        job, created = app.store.admit_job(
            tenant_id=tenant, user_id=user, entitlement=entitlement,
            agent_id=AGENT, skill_id=SKILL, mode="analyze", target=".",
            params={}, input_artifact_id=artifact_id,
            idempotency_key="bwrap-job-1", request_hash="hash-bwrap-job-1",
            approval_required=False,
        )
        self.assertTrue(created)

        worker = JobWorker(
            settings, database=app.db, store=app.store, artifacts=app.artifacts)
        worker.attest()
        self.assertTrue(worker.run_once())

        finished = app.store.get_job(tenant, job["id"])
        assert finished is not None
        self.assertEqual(finished["status"], "succeeded", finished)
        self.assertIsNotNone(finished["result_artifact_id"])
        reservation = app.store.reservation_for_job(tenant, job["id"])
        assert reservation is not None
        self.assertEqual(reservation["status"], "committed")
        self.assertEqual(reservation["outcome"], "completed")

        artifact = app.store.get_artifact(tenant, finished["result_artifact_id"])
        assert artifact is not None
        payload = json.loads(app.artifacts.read_bytes(
            tenant, artifact["storage_key"],
            max_bytes=settings.max_agent_output_bytes))
        self.assertEqual(payload["status"], "succeeded")


if __name__ == "__main__":
    unittest.main()
