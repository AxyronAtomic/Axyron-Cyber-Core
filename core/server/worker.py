"""Durable multi-tenant job worker.

The worker is a separate process from the API. It claims one queued job at a
time per concurrency slot, materialises the tenant's uploaded project inside a
private workspace, and launches ``core.server.job_runner`` in an isolation
backend. The API process never executes agent code.

Exactly-once accounting: claiming marks the job ``running`` and its reservation
``started`` in one transaction. Termination and settlement happen in one
transaction guarded by ``worker_id`` and ``status='running'``. A worker that
loses its lease stops execution and leaves recovery to the queue reconciler,
which commits the reservation as failed at most once.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.server.config import ServerSettings, ServerConfigError
from core.server.db import Database
from core.server.isolation import (
    IsolationError,
    LaunchSpec,
    make_sandbox,
)
from core.server.logging import configure_logging, log_event
from core.server.security import redact_text
from core.server.storage import ArtifactStore, ArchiveLimits, StorageError, artifact_store_for
from core.server.store import Store, StoreError

MAX_ERROR_DETAIL = 800
SPEC_NAME = ".axyron-job-spec.json"
RESULT_NAME = "result.json"


class WorkerError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class RunOutcome:
    status: str  # succeeded | failed | cancelled | abandoned
    error_code: str | None = None
    error_detail: str | None = None
    result: bytes | None = None


def _execution_tools(agent_id: str, skill_id: str) -> tuple[list[str], float]:
    """Recompute read-only tools at execution time from the catalog.

    The job row stores the agent and skill only. The worker never trusts a
    persisted tool list and filters out every non read-only tool.
    """
    from core.catalog.tool_policy import tool_risk
    from core.server.catalog import registries

    agents, _ = registries()
    spec = agents.get_agent(agent_id)
    if spec is None:
        raise WorkerError("agent-not-found")
    skill = agents.get_skill(skill_id)
    if skill is None or skill.agent_id != agent_id:
        raise WorkerError("skill-not-found-for-agent")
    tools = [
        tool for tool in skill.allowed_tools
        if tool in spec.allowed_tools and tool_risk(tool) == "read_only"
    ]
    if not tools:
        raise WorkerError("no-read-only-tool-for-analyze-mode")
    return tools, float(spec.timeout_seconds)


def _child_environment(workspace: Path, repo_root: Path) -> dict[str, str]:
    """A scrubbed environment: no database URL, tokens, or proxy secrets."""
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(workspace),
        "TMPDIR": str(workspace / "tmp"),
        "PYTHONPATH": str(repo_root),
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C.UTF-8",
        "TZ": "UTC",
    }


def _terminate(process: subprocess.Popen[bytes], *, grace_seconds: float = 3.0) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        try:
            process.terminate()
        except ProcessLookupError:
            return
    try:
        process.wait(timeout=grace_seconds)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            process.kill()
        except ProcessLookupError:
            pass


class JobWorker:
    def __init__(self, settings: ServerSettings, *, sandbox: Any | None = None,
                 database: Database | None = None, store: Store | None = None,
                 artifacts: ArtifactStore | None = None,
                 logger: logging.Logger | None = None) -> None:
        self.settings = settings
        self.database = database or Database(
            settings.database_url, pool_size=settings.db_pool_size
        )
        self.store = store or Store(self.database)
        self.artifacts = artifacts or artifact_store_for(settings, self.database)
        self.sandbox = sandbox or make_sandbox(settings)
        self.logger = logger or configure_logging(settings.log_level)
        self.worker_id = (
            f"{socket.gethostname()}-{os.getpid()}-{secrets.token_hex(4)}"
        )
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._children: dict[str, subprocess.Popen[bytes]] = {}

    # -- lifecycle ------------------------------------------------------
    def attest(self) -> None:
        self.sandbox.attest(self.settings)

    def request_stop(self) -> None:
        self._stop.set()

    def stop(self) -> None:
        self.request_stop()
        with self._lock:
            children = list(self._children.items())
        for _, process in children:
            _terminate(process)

    def run_forever(self) -> None:
        self.attest()
        self.database.migrate()
        log_event(self.logger, logging.INFO, "worker.started", worker_id=self.worker_id,
                  isolation=self.settings.isolation_backend,
                  concurrency=self.settings.worker_concurrency)
        threads = [
            threading.Thread(target=self._loop, name=f"worker-{index}", daemon=True)
            for index in range(self.settings.worker_concurrency)
        ]
        for thread in threads:
            thread.start()
        try:
            while any(thread.is_alive() for thread in threads):
                for thread in threads:
                    thread.join(timeout=0.5)
                if self._stop.is_set():
                    break
        finally:
            self.stop()
            for thread in threads:
                thread.join(timeout=5)
            log_event(self.logger, logging.INFO, "worker.stopped", worker_id=self.worker_id)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                claimed = self.run_once()
            except (StoreError, StorageError, IsolationError, WorkerError) as exc:
                log_event(self.logger, logging.ERROR, "worker.loop_error",
                          worker_id=self.worker_id, error=type(exc).__name__)
                self._stop.wait(self.settings.worker_poll_seconds)
                continue
            except Exception as exc:  # pragma: no cover - defensive
                log_event(self.logger, logging.ERROR, "worker.unexpected_error",
                          worker_id=self.worker_id, error=type(exc).__name__)
                self._stop.wait(self.settings.worker_poll_seconds)
                continue
            if not claimed:
                self._stop.wait(self.settings.worker_poll_seconds)

    def run_once(self) -> bool:
        job = self.store.claim_job(
            self.worker_id, lease_seconds=self.settings.job_lease_seconds)
        if job is None:
            return False
        log_event(self.logger, logging.INFO, "job.claimed", worker_id=self.worker_id,
                  job_id=job["id"], tenant_id=job["tenant_id"])
        try:
            self.execute(job)
        except (StorageError, WorkerError, StoreError) as exc:
            code = getattr(exc, "code", "worker-error")
            self._finish(job, "failed", code, str(exc)[:MAX_ERROR_DETAIL])
        except Exception as exc:  # pragma: no cover - defensive
            self._finish(job, "failed", "worker-internal-error",
                         f"{type(exc).__name__}: {exc}"[:MAX_ERROR_DETAIL])
        return True

    # -- execution ------------------------------------------------------
    def execute(self, job: dict[str, Any]) -> None:
        tenant_id = str(job["tenant_id"])
        job_id = str(job["id"])
        if self.store.job_cancel_requested(job_id):
            self._finish(job, "cancelled", "cancelled", "cancel requested before launch")
            return
        artifact = self.store.get_artifact(tenant_id, str(job.get("input_artifact_id") or ""))
        if artifact is None or artifact["kind"] != "project":
            raise WorkerError("input-artifact-missing")
        try:
            tools, agent_timeout = _execution_tools(
                str(job["agent_id"]), str(job["skill_id"]))
        except WorkerError as exc:
            raise WorkerError(exc.code, "catalog no longer permits this execution") from None

        workspace = self.artifacts.create_workspace(job_id)
        try:
            try:
                root = self.artifacts.extract_archive(
                    tenant_id, str(artifact["storage_key"]), workspace / "input",
                    max_bytes=self.settings.upload_max_bytes,
                    limits=ArchiveLimits(
                        max_total_bytes=self.settings.upload_max_bytes,
                        max_file_bytes=self.settings.artifact_max_bytes,
                    ),
                )
            except StorageError as exc:
                raise WorkerError("project-archive-invalid", str(exc)) from None

            timeout = min(
                float(self.settings.job_timeout_seconds),
                max(10.0, agent_timeout),
            )
            max_output = int(self.settings.max_agent_output_bytes)
            spec = {
                "job_id": job_id,
                "tenant_id": tenant_id,
                "user_id": str(job["user_id"]),
                "agent_id": str(job["agent_id"]),
                "skill_id": str(job["skill_id"]),
                "mode": str(job["mode"]),
                "target": str(job["target"]),
                "params": dict(job.get("params") or {}),
                "timeout_seconds": timeout,
                "max_output_bytes": max_output,
                "tools": tools,
            }
            spec_path = root / SPEC_NAME
            spec_path.write_text(
                json.dumps(spec, sort_keys=True, separators=(",", ":")), encoding="utf-8")
            os.chmod(spec_path, 0o600)

            outcome = self._run(job, root, workspace, timeout=timeout,
                                max_output=max_output)
            if outcome.status == "abandoned":
                log_event(self.logger, logging.WARNING, "job.lease_lost",
                          worker_id=self.worker_id, job_id=job_id)
                return
            result_artifact_id = None
            if outcome.result is not None:
                result_artifact_id = self._save_result(tenant_id, job_id, outcome.result)
            self._finish(job, outcome.status, outcome.error_code, outcome.error_detail,
                         result_artifact_id=result_artifact_id)
        finally:
            self.artifacts.remove_workspace(workspace)

    def _run(self, job: dict[str, Any], root: Path, workspace: Path,
             *, timeout: float, max_output: int) -> RunOutcome:
        job_id = str(job["id"])
        repo_root = Path(__file__).resolve().parents[2]
        for directory in (workspace / "tmp", workspace / "logs"):
            directory.mkdir(mode=0o700, exist_ok=True)
        stdout_path = workspace / "logs" / "stdout.log"
        stderr_path = workspace / "logs" / "stderr.log"
        argv = [
            sys.executable, "-s", "-B", "-m", "core.server.job_runner", str(root / SPEC_NAME),
        ]
        launch = LaunchSpec(
            argv=argv, workspace=root, memory_mb=self.settings.worker_memory_mb,
            timeout_seconds=timeout, max_output_bytes=max_output,
        )
        command, preexec = self.sandbox.wrap(launch)
        environment = _child_environment(workspace, repo_root)

        with stdout_path.open("wb") as out, stderr_path.open("wb") as err:
            process = subprocess.Popen(
                command, cwd=str(root), env=environment, stdin=subprocess.DEVNULL,
                stdout=out, stderr=err, start_new_session=True,
                preexec_fn=preexec, close_fds=True, umask=0o077,
            )
            with self._lock:
                self._children[job_id] = process
            try:
                return self._supervise(job, root, process, timeout=timeout,
                                       max_output=max_output, stderr_path=stderr_path)
            finally:
                with self._lock:
                    self._children.pop(job_id, None)

    def _supervise(self, job: dict[str, Any], root: Path, process: subprocess.Popen[bytes],
                   *, timeout: float, max_output: int,
                   stderr_path: Path) -> RunOutcome:
        job_id = str(job["id"])
        lease_lost = threading.Event()
        heartbeat_stop = threading.Event()
        interval = max(1.0, self.settings.job_lease_seconds / 3.0)

        def heartbeat() -> None:
            while not heartbeat_stop.wait(interval):
                try:
                    if not self.store.heartbeat(
                        self.worker_id, job_id,
                        lease_seconds=self.settings.job_lease_seconds,
                    ):
                        lease_lost.set()
                        return
                except Exception:
                    lease_lost.set()
                    return

        beat = threading.Thread(target=heartbeat, name=f"hb-{job_id[:8]}", daemon=True)
        beat.start()
        deadline = time.monotonic() + timeout
        cancelled = False
        timed_out = False
        try:
            while process.poll() is None:
                if lease_lost.is_set() or self._stop.is_set():
                    _terminate(process)
                    break
                if self.store.job_cancel_requested(job_id):
                    cancelled = True
                    _terminate(process)
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    _terminate(process)
                    break
                time.sleep(0.2)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:  # pragma: no cover - defensive
                _terminate(process)
                process.wait(timeout=5)
        finally:
            heartbeat_stop.set()
            beat.join(timeout=interval + 5)

        if lease_lost.is_set():
            return RunOutcome("abandoned")
        if cancelled:
            return RunOutcome("cancelled", "cancelled", "cancel requested during execution")
        if timed_out:
            return RunOutcome("failed", "job-timeout",
                              f"execution exceeded {int(timeout)} seconds")

        detail = self._stderr_tail(stderr_path)
        result_path = root / RESULT_NAME
        if not result_path.is_file():
            return RunOutcome("failed", "runner-failed", detail or "runner produced no result")
        if result_path.stat().st_size > max_output:
            return RunOutcome("failed", "result-too-large", "result exceeds the output limit")
        data = result_path.read_bytes()
        try:
            payload = json.loads(data)
        except ValueError:
            return RunOutcome("failed", "runner-result-invalid", detail)
        if not isinstance(payload, dict):
            return RunOutcome("failed", "runner-result-invalid", detail)
        status = str(payload.get("status") or "")
        if process.returncode == 0 and status == "succeeded":
            return RunOutcome("succeeded", result=data)
        error = payload.get("error")
        message = error if isinstance(error, str) and error else detail
        code = "agent-failed" if status else "runner-failed"
        return RunOutcome("failed", code,
                          redact_text(message or "agent execution failed")[:MAX_ERROR_DETAIL],
                          result=data)

    @staticmethod
    def _stderr_tail(path: Path, *, limit: int = MAX_ERROR_DETAIL) -> str:
        try:
            with path.open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(0, size - limit))
                raw = handle.read(limit)
        except OSError:
            return ""
        return redact_text(raw.decode("utf-8", "replace").strip())[:limit]

    def _save_result(self, tenant_id: str, job_id: str, data: bytes) -> str:
        stored = self.artifacts.save_bytes(
            tenant_id, data, max_bytes=self.settings.max_agent_output_bytes)
        return self.store.register_artifact(
            tenant_id=tenant_id, job_id=job_id, kind="result",
            storage_key=stored.storage_key, filename=RESULT_NAME,
            size_bytes=stored.size_bytes, sha256=stored.sha256,
            media_type="application/json",
        )

    def _finish(self, job: dict[str, Any], status: str, error_code: str | None,
                error_detail: str | None = None, *, result_artifact_id: str | None = None) -> bool:
        outcome = {"succeeded": "completed", "failed": "failed",
                   "cancelled": "canceled"}.get(status)
        if outcome is None:
            raise ValueError("invalid worker job status")
        finished = self.store.finish_job(
            worker_id=self.worker_id, job_id=str(job["id"]), status=status,
            error_code=error_code,
            error_detail=redact_text(error_detail or "")[:MAX_ERROR_DETAIL] or None,
            result_artifact_id=result_artifact_id, settle_outcome=outcome,
        )
        log_event(self.logger, logging.INFO, "job.finished", worker_id=self.worker_id,
                  job_id=job["id"], tenant_id=job["tenant_id"], status=status,
                  error_code=error_code, settled=finished)
        return finished


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args:
        print("usage: python -m core.server.worker", file=sys.stderr)
        return 2
    try:
        settings = ServerSettings.from_env()
        worker = JobWorker(settings)
        worker.attest()
    except (ServerConfigError, IsolationError) as exc:
        print(f"worker refused to start: {exc}", file=sys.stderr)
        return 2
    if settings.require_nonroot_worker and os.geteuid() == 0:
        print("worker refused to start: non-root execution is required", file=sys.stderr)
        return 2

    def _handle_signal(signum: int, frame: Any) -> None:
        worker.request_stop()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    try:
        worker.run_forever()
    finally:
        worker.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
