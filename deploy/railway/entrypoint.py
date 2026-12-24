#!/usr/bin/env python3
"""Container entrypoint for the single-service Railway deployment.

Runs as root only to prepare the writable state directory, render the internal
nginx config and supervise three processes. The API and the job worker are
launched as the unprivileged ``axyron`` user (uid/gid 10001). Artifact objects
can live in PostgreSQL (``AXYRON_SERVER_ARTIFACT_BACKEND=database``) so no
persistent volume is required; local workspaces stay ephemeral. The worker
still runs its own bubblewrap attestation and exits non-zero when namespaces
are unavailable; in that case this entrypoint stops the whole container so a
broken sandbox is never silently left serving jobs that can never run.
"""
from __future__ import annotations

import os
import pwd
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

APP_ROOT = Path("/opt/axyron")
TEMPLATE = APP_ROOT / "deploy/railway/nginx.conf.template"
VOLUME_ROOT = Path("/var/lib/axyron")
ARTIFACT_ROOT = VOLUME_ROOT / "artifacts"
NGINX_TMP = Path("/tmp/axyron-nginx")
CONFIG_PATH = NGINX_TMP / "nginx.conf"
RUN_USER = "axyron"


def _port(value: str, name: str) -> int:
    if not value.isdigit():
        raise SystemExit(f"[entrypoint] {name} must be a TCP port number")
    port = int(value)
    if not 1 <= port <= 65535:
        raise SystemExit(f"[entrypoint] {name} is outside the TCP port range")
    return port


def _api_workers() -> int:
    raw = os.environ.get("AXYRON_SERVER_API_WORKERS", "2").strip()
    if not raw.isdigit():
        raise SystemExit("[entrypoint] AXYRON_SERVER_API_WORKERS must be an integer")
    workers = int(raw)
    if not 1 <= workers <= 8:
        raise SystemExit("[entrypoint] AXYRON_SERVER_API_WORKERS must be between 1 and 8")
    return workers


def _prepare() -> tuple[int, int, int, tuple[int, ...]]:
    if os.geteuid() != 0:
        raise SystemExit("[entrypoint] must start as root to prepare the state directory")
    try:
        account = pwd.getpwnam(RUN_USER)
    except KeyError:
        raise SystemExit(f"[entrypoint] missing runtime user: {RUN_USER}") from None
    uid, gid = account.pw_uid, account.pw_gid
    edge_port = _port(os.environ.get("PORT", "8080"), "PORT")
    api_port = _port(os.environ.get("AXYRON_SERVER_PORT", "8081"), "AXYRON_SERVER_PORT")
    workers = _api_workers()
    api_ports = tuple(api_port + index for index in range(workers))
    if api_ports[-1] > 65535:
        raise SystemExit("[entrypoint] AXYRON_SERVER_PORT range exceeds TCP port 65535")
    if edge_port in api_ports:
        raise SystemExit(
            "[entrypoint] PORT and AXYRON_SERVER_PORT range must differ: "
            "nginx is the public edge, the API stays on loopback"
        )

    for directory in (VOLUME_ROOT, ARTIFACT_ROOT):
        directory.mkdir(parents=True, exist_ok=True)
        os.chown(directory, uid, gid)
    os.chmod(VOLUME_ROOT, 0o750)
    os.chmod(ARTIFACT_ROOT, 0o700)

    if NGINX_TMP.exists():
        shutil.rmtree(NGINX_TMP)
    NGINX_TMP.mkdir(parents=True, mode=0o755)
    for name in ("client_temp", "proxy_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"):
        path = NGINX_TMP / name
        path.mkdir(mode=0o700)
        os.chown(path, uid, gid)
    template = TEMPLATE.read_text(encoding="utf-8")
    upstream = "\n".join(f"        server 127.0.0.1:{port};" for port in api_ports)
    rendered = template.replace("__API_UPSTREAM__", upstream).replace(
        "__EDGE_PORT__", str(edge_port)
    )
    CONFIG_PATH.write_text(rendered, encoding="utf-8")
    os.chmod(CONFIG_PATH, 0o644)
    return uid, gid, edge_port, api_ports


def _terminate(process: subprocess.Popen[bytes] | None, *, timeout: float = 10.0) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        process.terminate()
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _wait_ready(api_port: int, api: subprocess.Popen[bytes], *,
                timeout_seconds: float = 180.0) -> bool:
    """Wait for API startup and migrations before starting the worker."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = f"http://127.0.0.1:{api_port}/api/v1/health/ready"
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if api.poll() is not None:
            return False
        try:
            with opener.open(url, timeout=3) as response:
                if response.status == 200:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(0.5)
    return False


def main() -> int:
    uid, gid, edge_port, api_ports = _prepare()

    base_env = os.environ.copy()
    base_env.update(
        {
            "HOME": str(VOLUME_ROOT),
            "TMPDIR": "/tmp",
            "PYTHONPATH": "",
            "PYTHONNOUSERSITE": "1",
        }
    )
    subprocess.run(
        ["nginx", "-t", "-c", str(CONFIG_PATH)],
        check=True,
        env=base_env,
    )

    print(
        f"[entrypoint] edge_port={edge_port} api_ports={list(api_ports)} "
        f"api_bind=127.0.0.1 worker_user={RUN_USER}",
        flush=True,
    )

    nginx: subprocess.Popen[bytes] | None = None
    apis: list[subprocess.Popen[bytes]] = []
    worker: subprocess.Popen[bytes] | None = None
    stopped = False

    def _all_processes() -> list[tuple[str, subprocess.Popen[bytes]]]:
        items: list[tuple[str, subprocess.Popen[bytes]]] = []
        if nginx is not None:
            items.append(("nginx", nginx))
        items.extend((f"api-{index}", process) for index, process in enumerate(apis))
        if worker is not None:
            items.append(("worker", worker))
        return items

    def _request_stop(signum: int, _frame: object) -> None:
        nonlocal stopped
        stopped = True
        for _, process in _all_processes():
            _terminate(process)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    try:
        for index, api_port in enumerate(api_ports):
            api_env = base_env.copy()
            api_env["AXYRON_SERVER_PORT"] = str(api_port)
            api = subprocess.Popen(
                [sys.executable, "-m", "core.server"],
                cwd=str(APP_ROOT),
                env=api_env,
                user=uid,
                group=gid,
                extra_groups=[],
            )
            apis.append(api)
            if not _wait_ready(api_port, api):
                code = api.poll()
                print(
                    f"[entrypoint] API worker {index} on port {api_port} did not become ready; "
                    "stopping container"
                    + (f" (exit code {code})" if code is not None else ""),
                    file=sys.stderr,
                    flush=True,
                )
                return code if code not in (None, 0) else 1

        # Only bind the public edge after every API worker has migrated the
        # schema and passed readiness. Starting nginx first would expose 502s
        # during startup and mark healthy upstreams as failed.
        nginx = subprocess.Popen(
            ["nginx", "-c", str(CONFIG_PATH), "-g", "daemon off;"],
            env=base_env,
        )

        worker = subprocess.Popen(
            [sys.executable, "-m", "core.server.worker"],
            cwd=str(APP_ROOT),
            env=base_env,
            user=uid,
            group=gid,
            extra_groups=[],
        )

        processes = _all_processes()
        while True:
            if stopped:
                return 0
            for name, process in processes:
                code = process.poll()
                if code is not None:
                    print(
                        f"[entrypoint] {name} exited with code {code}; stopping container",
                        file=sys.stderr,
                        flush=True,
                    )
                    for other_name, other in processes:
                        if other_name != name:
                            _terminate(other)
                    return code if code != 0 else 1
            time.sleep(0.25)
    finally:
        for _, process in _all_processes():
            _terminate(process)


if __name__ == "__main__":
    raise SystemExit(main())
