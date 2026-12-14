"""Remote ``axyron`` command-line client for a deployed Cyber Core server.

The CLI talks to the same versioned API as the web panel. It never reuses the
desktop loopback service and never disables TLS verification. Tokens are stored
in the OS keyring when available, otherwise in a 0600 file under the user's
config directory, and are renewed only when the short-lived access token is
close to expiry or the server rejects it.
"""
from __future__ import annotations

import argparse
import getpass
import io
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

CLI_VERSION = "0.1.0"
DEFAULT_SERVER = "https://api.axyronatomic.com"
REFRESH_SKEW_SECONDS = 60
ARCHIVE_MAX_BYTES = 200 * 1024 * 1024
ARCHIVE_MAX_FILE_BYTES = 64 * 1024 * 1024
_ARCHIVE_SKIP = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".idea",
}
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class CLIError(RuntimeError):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.message = message or code


# -- credential storage -------------------------------------------------
@dataclass(slots=True)
class Credentials:
    server: str
    access_token: str
    refresh_token: str
    expires_at: int
    device_id: str
    session_id: str
    email: str = ""
    tenant_id: str = ""
    user_id: str = ""
    role: str = ""

    def redacted(self) -> dict[str, Any]:
        payload = asdict(self)
        for key in ("access_token", "refresh_token"):
            payload.pop(key, None)
        payload["token_expires_in"] = max(0, self.expires_at - int(time.time()))
        return payload


def default_config_path() -> Path:
    override = os.environ.get("AXYRON_CLI_CONFIG", "").strip()
    if override:
        return Path(override).expanduser()
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "axyron" / "credentials.json"


def _keyring_module():
    if os.environ.get("AXYRON_CLI_NO_KEYRING") == "1":
        return None
    try:
        import keyring  # type: ignore
        return keyring
    except ImportError:
        return None


class CredentialStore:
    """Persist a single server session. Secrets never touch stdout."""

    KEYRING_SERVICE = "axyron-cli"

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path or default_config_path()).expanduser()
        self._keyring = _keyring_module()

    @property
    def backend(self) -> str:
        return "keyring" if self._keyring is not None else "file"

    def _keyring_username(self, server: str | None = None) -> str:
        return "default-session"

    def load(self) -> Credentials | None:
        if self._keyring is not None:
            try:
                raw = self._keyring.get_password(
                    self.KEYRING_SERVICE, self._keyring_username())
            except Exception:
                raw = None
            if raw:
                return Credentials(**json.loads(raw))
        if not self.path.is_file():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        try:
            return Credentials(**data)
        except TypeError:
            return None

    def save(self, credentials: Credentials) -> None:
        blob = json.dumps(asdict(credentials), sort_keys=True)
        if self._keyring is not None:
            try:
                self._keyring.set_password(
                    self.KEYRING_SERVICE, self._keyring_username(), blob)
                return
            except Exception:
                pass
        self._write_file(blob)

    def clear(self, *, server: str | None = None) -> None:
        if self._keyring is not None:
            try:
                self._keyring.delete_password(
                    self.KEYRING_SERVICE, self._keyring_username())
            except Exception:
                pass
        self.path.unlink(missing_ok=True)

    def _write_file(self, blob: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.path.parent, 0o700)
        temporary = self.path.with_name(self.path.name + f".{os.getpid()}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(temporary, flags, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(blob)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
        finally:
            temporary.unlink(missing_ok=True)


# -- HTTP client --------------------------------------------------------
def validate_server_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value.strip())
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise CLIError("invalid-server", "server URL must not contain credentials, query, or fragment")
    if not parsed.hostname:
        raise CLIError("invalid-server", "server URL has no host")
    if parsed.scheme == "https":
        return value.rstrip("/")
    if parsed.scheme == "http" and parsed.hostname in _LOOPBACK_HOSTS:
        return value.rstrip("/")
    raise CLIError("insecure-server", "the CLI requires HTTPS (plain HTTP is allowed only on loopback)")


class APIClient:
    def __init__(self, server: str, store: CredentialStore, *, timeout: int = 30) -> None:
        self.server = validate_server_url(server)
        self.store = store
        self.timeout = timeout
        self.credentials = store.load()
        if self.credentials is not None and self.credentials.server != self.server:
            # A saved session belongs to one server only.
            self.credentials = None

    # -- transport ------------------------------------------------------
    def _url(self, path: str) -> str:
        return f"{self.server}{path}"

    def _raw(self, method: str, path: str, *, body: bytes | None = None,
             headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        request = urllib.request.Request(
            self._url(path), data=body, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read()
        except urllib.error.HTTPError as exc:
            payload = exc.read()
            try:
                error = json.loads(payload).get("error", {})
            except (ValueError, AttributeError):
                error = {}
            code = error.get("code") if isinstance(error, dict) else None
            message = error.get("message") if isinstance(error, dict) else None
            raise CLIError(str(code or f"http-{exc.code}"), str(message or "")) from None
        except urllib.error.URLError as exc:
            raise CLIError("network-error", str(exc.reason)[:200]) from None
        except TimeoutError:
            raise CLIError("network-timeout", "the server did not respond in time") from None

    def request(self, method: str, path: str, *, json_body: Any | None = None,
                body: bytes | None = None, headers: dict[str, str] | None = None,
                auth: bool = True, retry_auth: bool = True) -> bytes:
        hdrs = dict(headers or {})
        if json_body is not None:
            body = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if auth:
            token = self._access_token()
            hdrs["Authorization"] = f"Bearer {token}"
        try:
            _, _, payload = self._raw(method, path, body=body, headers=hdrs)
            return payload
        except CLIError as exc:
            if auth and retry_auth and exc.code in {
                "access-token-invalid", "authentication-required", "session-expired",
                "session-revoked", "principal-disabled", "invalid-token",
            }:
                self._refresh()
                return self.request(method, path, json_body=json_body, body=body,
                                    headers=headers, auth=auth, retry_auth=False)
            raise

    def json(self, method: str, path: str, **kwargs: Any) -> Any:
        payload = self.request(method, path, **kwargs)
        try:
            return json.loads(payload) if payload else None
        except ValueError:
            raise CLIError("invalid-response", "server returned a non-JSON response") from None

    # -- session --------------------------------------------------------
    def _access_token(self) -> str:
        if self.credentials is None:
            raise CLIError("not-logged-in", "run 'axyron login' first")
        if self.credentials.expires_at - int(time.time()) <= REFRESH_SKEW_SECONDS:
            self._refresh()
        assert self.credentials is not None
        return self.credentials.access_token

    def _refresh(self) -> None:
        if self.credentials is None:
            raise CLIError("not-logged-in", "run 'axyron login' first")
        payload = self._raw(
            "POST", "/api/v1/auth/refresh",
            body=json.dumps({"refresh_token": self.credentials.refresh_token}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )[2]
        try:
            data = json.loads(payload)
        except ValueError:
            raise CLIError("session-expired", "run 'axyron login' again") from None
        self._store_session(data)

    def _store_session(self, data: dict[str, Any]) -> None:
        account = data.get("account") or {}
        credentials = Credentials(
            server=self.server,
            access_token=str(data.get("access_token") or ""),
            refresh_token=str(data.get("refresh_token") or ""),
            expires_at=int(time.time()) + int(data.get("expires_in") or 0),
            device_id=str(data.get("device_id") or ""),
            session_id=str(data.get("session_id") or ""),
            email=str(account.get("email") or ""),
            tenant_id=str(account.get("tenant_id") or ""),
            user_id=str(account.get("user_id") or ""),
            role=str(account.get("role") or ""),
        )
        if not credentials.access_token or not credentials.refresh_token:
            raise CLIError("invalid-response", "server did not return session tokens")
        self.store.save(credentials)
        self.credentials = credentials

    def login(self, *, email: str, password: str, device_name: str,
              platform: str) -> dict[str, Any]:
        data = self.json("POST", "/api/v1/auth/login", auth=False, json_body={
            "email": email, "password": password,
            "device_name": device_name, "platform": platform,
        })
        self._store_session(data)
        return data

    def login_platform(self, *, platform_token: str, device_name: str,
                       platform: str) -> dict[str, Any]:
        data = self.json("POST", "/api/v1/auth/platform", auth=False, json_body={
            "platform_token": platform_token,
            "device_name": device_name, "platform": platform,
        })
        self._store_session(data)
        return data

    def logout(self) -> bool:
        revoked = False
        if self.credentials is not None:
            try:
                data = self.json("POST", "/api/v1/auth/logout", auth=True, retry_auth=False)
                revoked = bool(data.get("revoked")) if isinstance(data, dict) else False
            except CLIError:
                revoked = False
        self.store.clear(server=self.credentials.server if self.credentials else None)
        self.credentials = None
        return revoked

    # -- convenience ----------------------------------------------------
    def upload_project(self, archive: bytes, *, filename: str = "project.zip") -> dict[str, Any]:
        data = self.json("POST", "/api/v1/artifacts", body=archive, headers={
            "Content-Type": "application/octet-stream", "X-File-Name": filename,
        })
        artifact = data.get("artifact") if isinstance(data, dict) else None
        if not isinstance(artifact, dict) or not artifact.get("id"):
            raise CLIError("invalid-response", "upload did not return an artifact")
        return artifact

    def download_artifact(self, artifact_id: str) -> bytes:
        return self.request("GET", f"/api/v1/artifacts/{urllib.parse.quote(artifact_id)}/download")


# -- local archives -----------------------------------------------------
def build_archive(root: Path) -> bytes:
    if not root.is_dir():
        raise CLIError("invalid-target", f"not a directory: {root}")
    root = root.resolve()
    buffer = io.BytesIO()
    total = 0
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for directory, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(
                name for name in dirnames
                if name not in _ARCHIVE_SKIP and not name.startswith(".axyron-")
            )
            for name in sorted(filenames):
                path = Path(directory) / name
                if path.is_symlink() or not path.is_file():
                    continue
                size = path.stat().st_size
                if size > ARCHIVE_MAX_FILE_BYTES:
                    raise CLIError("target-too-large", f"{path} exceeds the per-file limit")
                total += size
                if total > ARCHIVE_MAX_BYTES:
                    raise CLIError("target-too-large", "project exceeds the archive size limit")
                archive.write(path, path.relative_to(root).as_posix())
    if total == 0:
        raise CLIError("empty-target", "the target directory has no files to upload")
    return buffer.getvalue()


def _json_value(value: str) -> Any:
    try:
        return json.loads(value)
    except ValueError:
        return value


def _parse_params(values: list[str]) -> dict[str, Any]:
    params: dict[str, Any] = {}
    for item in values:
        if "=" not in item:
            raise CLIError("invalid-parameter", f"expected KEY=VALUE, got {item!r}")
        key, raw = item.split("=", 1)
        if not key.strip():
            raise CLIError("invalid-parameter", "parameter name is empty")
        params[key.strip()] = _json_value(raw)
    return params


# -- output -------------------------------------------------------------
@dataclass(slots=True)
class Output:
    as_json: bool

    def emit(self, payload: Any, human: str | None = None) -> None:
        if self.as_json or human is None:
            print(json.dumps(payload, indent=2, sort_keys=True, default=str))
        else:
            print(human)

    def info(self, message: str) -> None:
        if not self.as_json:
            print(message, file=sys.stderr)


def _write_download(path: str, data: bytes) -> None:
    if path == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return
    destination = Path(path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(destination, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    print(str(destination), file=sys.stderr)


# -- command plumbing ---------------------------------------------------
def _store(args: argparse.Namespace) -> CredentialStore:
    return CredentialStore(Path(getattr(args, "config", None) or default_config_path()))


def _client(args: argparse.Namespace) -> APIClient:
    store = _store(args)
    saved = store.load()
    server = getattr(args, "server", None) or os.environ.get("AXYRON_API_URL", "").strip()
    server = server or (saved.server if saved else DEFAULT_SERVER)
    return APIClient(server, store)


def _client_for_login(args: argparse.Namespace) -> APIClient:
    store = _store(args)
    server = getattr(args, "server", None) or os.environ.get("AXYRON_API_URL", "").strip()
    if not server and store.load() is not None:
        server = store.load().server  # type: ignore[union-attr]
    return APIClient(server or DEFAULT_SERVER, store)


def _platform_name() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if os.environ.get("PREFIX", "").startswith("/data/data/com.termux"):
        return "termux"
    return "linux"


def cmd_login(args: argparse.Namespace, output: Output) -> int:
    client = _client_for_login(args)
    device_name = (args.device_name or socket.gethostname() or "axyron-cli")[:120]
    if args.platform_token_stdin:
        token = sys.stdin.readline().strip()
        if not token:
            raise CLIError("missing-platform-token", "no platform token was provided on stdin")
        data = client.login_platform(
            platform_token=token, device_name=device_name, platform=_platform_name())
    else:
        if not args.email:
            raise CLIError("email-required", "pass --email or use --platform-token-stdin")
        if args.password_stdin:
            password = sys.stdin.readline().rstrip("\n")
        else:
            password = getpass.getpass("Password: ")
        if not password:
            raise CLIError("password-required", "an empty password is not allowed")
        data = client.login(email=args.email, password=password,
                            device_name=device_name, platform=_platform_name())
    account = data.get("account") or {}
    output.emit({"account": account, "server": client.server},
                f"Logged in as {account.get('email')} on {client.server}")
    return 0


def cmd_logout(args: argparse.Namespace, output: Output) -> int:
    client = _client(args)
    if client.credentials is None:
        output.emit({"ok": True, "revoked": False}, "No saved session.")
        return 0
    revoked = client.logout()
    output.emit({"ok": True, "revoked": revoked},
                "Logged out." if revoked else "Local session removed; server revocation failed.")
    return 0


def cmd_account(args: argparse.Namespace, output: Output) -> int:
    client = _client(args)
    data = client.json("GET", "/api/v1/me")
    account = data.get("account") or {}
    human = "\n".join([
        f"Email: {account.get('email')}",
        f"Role: {account.get('role')}",
        f"Tenant: {account.get('tenant_id')}",
        f"Device: {account.get('device_id')}",
    ])
    output.emit(data, human)
    return 0


def cmd_agents(args: argparse.Namespace, output: Output) -> int:
    client = _client(args)
    if args.agents_command == "show":
        data = client.json("GET", f"/api/v1/agents/{urllib.parse.quote(args.agent_id)}")
        output.emit(data, None if output.as_json else json.dumps(data, indent=2, sort_keys=True))
        return 0
    data = client.json("GET", "/api/v1/agents")
    agents = data.get("agents") or []
    human = "\n".join(f"{item['agent_id']}\t{item.get('name', '')}" for item in agents)
    output.emit(data, human or "No agents are enabled for this plan.")
    return 0


def cmd_tools(args: argparse.Namespace, output: Output) -> int:
    client = _client(args)
    data = client.json("GET", "/api/v1/tools")
    tools = data.get("tools") or []
    human = "\n".join(
        f"{item['tool_id']}\t{item.get('risk')}\t"
        f"{'executable' if item.get('executable_on_server') else 'approval-gated'}"
        for item in tools)
    output.emit(data, human or "No tools are available.")
    return 0


def _result_artifact(client: APIClient, job_id: str) -> dict[str, Any] | None:
    data = client.json("GET", f"/api/v1/jobs/{urllib.parse.quote(job_id)}/artifacts")
    for artifact in data.get("artifacts") or []:
        if isinstance(artifact, dict) and artifact.get("kind") == "result":
            return artifact
    return None


def _wait_for_job(client: APIClient, job_id: str, *, poll: float,
                  timeout: float, output: Output) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last = None
    while True:
        data = client.json("GET", f"/api/v1/jobs/{urllib.parse.quote(job_id)}")
        job = data.get("job") or {}
        status = job.get("status")
        if status != last:
            output.info(f"job {job_id}: {status}")
            last = status
        if status in {"succeeded", "failed", "cancelled"}:
            return data
        if time.monotonic() >= deadline:
            raise CLIError("job-wait-timeout", f"job {job_id} is still {status}")
        time.sleep(max(0.5, poll))


def cmd_run(args: argparse.Namespace, output: Output) -> int:
    if args.mode != "analyze":
        raise CLIError("unsupported-mode", "only --mode analyze is supported")
    client = _client(args)
    archive = build_archive(Path(args.target))
    output.info(f"Uploading {len(archive)} bytes from {args.target}")
    artifact = client.upload_project(archive, filename=f"{Path(args.target).name or 'project'}.zip")
    params = _parse_params(args.param)
    job_request = {
        "agent_id": args.agent_id,
        "mode": args.mode,
        "target": ".",
        "params": params,
        "input_artifact_id": artifact["id"],
        "idempotency_key": args.idempotency_key or uuid.uuid4().hex,
    }
    if args.skill:
        job_request["skill_id"] = args.skill
    created = client.json("POST", "/api/v1/jobs", json_body=job_request)
    job = created.get("job") or {}
    job_id = job.get("id")
    if not job_id:
        raise CLIError("invalid-response", "job creation returned no id")
    output.info(f"job {job_id}: {job.get('status')}")
    if args.no_wait:
        output.emit(created, f"Submitted {job_id} ({job.get('status')})")
        return 0

    detail = _wait_for_job(client, str(job_id), poll=args.poll,
                           timeout=args.timeout, output=output)
    job = detail.get("job") or {}
    result = None
    download_path = args.download
    artifact_meta = _result_artifact(client, str(job_id))
    if artifact_meta is not None:
        raw = client.download_artifact(str(artifact_meta["id"]))
        try:
            result = json.loads(raw)
        except ValueError:
            result = None
        if download_path:
            _write_download(download_path, raw)
    payload = {"job": job, "result": result, "artifacts": detail.get("artifacts") or []}
    if output.as_json:
        output.emit(payload)
    elif result is not None:
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
    else:
        output.emit(payload, f"Job {job_id} finished with status {job.get('status')}")
    if job.get("status") != "succeeded":
        raise CLIError(str(job.get("error_code") or "job-failed"),
                       str(job.get("error_detail") or ""))
    return 0


def cmd_jobs(args: argparse.Namespace, output: Output) -> int:
    client = _client(args)
    if args.jobs_command == "list":
        query = {"limit": str(args.limit)}
        if args.status:
            query["status"] = args.status
        data = client.json("GET", "/api/v1/jobs?" + urllib.parse.urlencode(query))
        jobs = data.get("jobs") or []
        human = "\n".join(
            f"{item['id']}\t{item['status']}\t{item['agent_id']}\t{item.get('created_at', '')}"
            for item in jobs)
        output.emit(data, human or "No jobs found.")
        return 0
    if args.jobs_command == "cancel":
        data = client.json("POST", f"/api/v1/jobs/{urllib.parse.quote(args.job_id)}/cancel")
        job = data.get("job") or {}
        output.emit(data, f"Job {job.get('id')} is {job.get('status')}")
        return 0
    data = client.json("GET", f"/api/v1/jobs/{urllib.parse.quote(args.job_id)}")
    job = data.get("job") or {}
    if args.download:
        artifact_meta = _result_artifact(client, args.job_id)
        if artifact_meta is None:
            raise CLIError("result-not-found", "this job has no result artifact")
        _write_download(args.download, client.download_artifact(str(artifact_meta["id"])))
    human = "\n".join([
        f"Job: {job.get('id')}",
        f"Status: {job.get('status')}",
        f"Agent: {job.get('agent_id')} ({job.get('skill_id')})",
        f"Target: {job.get('target')}",
        f"Error: {job.get('error_code') or '-'}",
        f"Created: {job.get('created_at')}",
        f"Finished: {job.get('finished_at') or '-'}",
    ])
    output.emit(data, human)
    return 0


def cmd_approvals(args: argparse.Namespace, output: Output) -> int:
    client = _client(args)
    if args.approvals_command == "list":
        query = {}
        if args.status:
            query["status"] = args.status
        path = "/api/v1/approvals"
        if query:
            path += "?" + urllib.parse.urlencode(query)
        data = client.json("GET", path)
        approvals = data.get("approvals") or []
        human = "\n".join(
            f"{item['id']}\t{item['status']}\t{item.get('action')}\t{item.get('resource')}"
            for item in approvals)
        output.emit(data, human or "No approvals found.")
        return 0
    approved = args.approvals_command == "approve"
    reason = args.reason or ("approved via axyron CLI" if approved else "rejected via axyron CLI")
    data = client.json(
        "POST", f"/api/v1/approvals/{urllib.parse.quote(args.approval_id)}/decision",
        json_body={"approved": approved, "reason": reason})
    approval = data.get("approval") or {}
    output.emit(data, f"Approval {approval.get('id')} is {approval.get('status')}")
    return 0


def cmd_usage(args: argparse.Namespace, output: Output) -> int:
    client = _client(args)
    data = client.json("GET", "/api/v1/usage")
    quota = data.get("quota") or data
    limits = quota.get("limits") or {}
    human = "\n".join([
        f"Plan: {quota.get('plan_id')}",
        f"Executions used: {quota.get('executions_used')} / {limits.get('executions_per_month')}",
        f"In flight: {quota.get('executions_in_flight')}",
        f"Storage: {quota.get('storage_bytes_used')} bytes",
        f"Period ends: {quota.get('period_end')}",
    ])
    output.emit(data, human)
    return 0


def cmd_devices(args: argparse.Namespace, output: Output) -> int:
    client = _client(args)
    if args.devices_command == "list":
        data = client.json("GET", "/api/v1/devices")
        devices = data.get("devices") or []
        human = "\n".join(
            f"{item.get('id')}\t{item.get('name', '')}\t{item.get('platform', '')}\t"
            f"{'revoked' if item.get('revoked_at') else 'active'}"
            for item in devices)
        output.emit(data, human or "No devices registered.")
        return 0
    data = client.json("DELETE", f"/api/v1/devices/{urllib.parse.quote(args.device_id)}")
    output.emit(data, f"Device {args.device_id} revoked")
    return 0


def cmd_sessions(args: argparse.Namespace, output: Output) -> int:
    client = _client(args)
    if args.sessions_command == "list":
        data = client.json("GET", "/api/v1/sessions")
        sessions = data.get("sessions") or []
        human = "\n".join(
            f"{item.get('id')}\tdevice={item.get('device_id', '')}\t"
            f"seen={item.get('last_seen_at', '')}\t"
            f"{'revoked' if item.get('revoked_at') else 'active'}"
            for item in sessions)
        output.emit(data, human or "No sessions.")
        return 0
    data = client.json("DELETE", f"/api/v1/sessions/{urllib.parse.quote(args.session_id)}")
    output.emit(data, f"Session {args.session_id} revoked")
    return 0


def cmd_config(args: argparse.Namespace, output: Output) -> int:
    store = _store(args)
    saved = store.load()
    payload = {
        "config_path": str(store.path),
        "credential_backend": store.backend,
        "server": getattr(args, "server", None) or (
            saved.server if saved else os.environ.get("AXYRON_API_URL", "") or DEFAULT_SERVER),
        "logged_in": saved is not None,
        "account": saved.redacted() if saved else None,
    }
    human = "\n".join([
        f"Config: {payload['config_path']}",
        f"Credential backend: {payload['credential_backend']}",
        f"Server: {payload['server']}",
        f"Logged in: {'yes' if saved else 'no'}",
    ])
    output.emit(payload, human)
    return 0


def cmd_version(args: argparse.Namespace, output: Output) -> int:
    output.emit({"name": "axyron", "version": CLI_VERSION, "api": "/api/v1"},
                f"axyron {CLI_VERSION} (API /api/v1)")
    return 0


# -- parser -------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    def common() -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(add_help=False)
        parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                            help="print machine-readable JSON")
        parser.add_argument("--server", default=argparse.SUPPRESS,
                            help="API base URL (default: AXYRON_API_URL or saved session)")
        parser.add_argument("--config", default=argparse.SUPPRESS,
                            help="credential file path override")
        return parser

    parser = argparse.ArgumentParser(
        prog="axyron", description="Axyron Cyber Core remote client",
        parents=[common()])
    commands = parser.add_subparsers(dest="command", required=True)

    login = commands.add_parser("login", parents=[common()],
                                help="authenticate and store a device session")
    login.add_argument("--email")
    login.add_argument("--password-stdin", action="store_true",
                       help="read the password from stdin instead of prompting")
    login.add_argument("--platform-token-stdin", action="store_true",
                       help="read a Platform session token from stdin")
    login.add_argument("--device-name", default=None)
    login.set_defaults(func=cmd_login)

    logout = commands.add_parser("logout", parents=[common()],
                                 help="revoke the session and remove credentials")
    logout.set_defaults(func=cmd_logout)

    account = commands.add_parser("account", parents=[common()],
                                  help="show the authenticated account")
    account.set_defaults(func=cmd_account)

    agents = commands.add_parser("agents", parents=[common()],
                                 help="list entitled agents or show one")
    agent_commands = agents.add_subparsers(dest="agents_command", required=True)
    agent_commands.add_parser("list", parents=[common()], help="list entitled agents")
    agent_show = agent_commands.add_parser("show", parents=[common()], help="show one agent")
    agent_show.add_argument("agent_id")
    agents.set_defaults(func=cmd_agents)

    tools = commands.add_parser("tools", parents=[common()], help="tool catalog")
    tool_commands = tools.add_subparsers(dest="tools_command", required=True)
    tool_commands.add_parser("list", parents=[common()], help="list tools")
    tools.set_defaults(func=cmd_tools)

    run = commands.add_parser("run", parents=[common()],
                              help="upload a project and start an analysis")
    run.add_argument("agent_id")
    run.add_argument("--target", required=True, help="local project directory")
    run.add_argument("--mode", default="analyze", choices=["analyze"])
    run.add_argument("--skill", default=None)
    run.add_argument("--param", action="append", default=[], metavar="KEY=VALUE")
    run.add_argument("--idempotency-key", default=None)
    run.add_argument("--no-wait", action="store_true")
    run.add_argument("--poll", type=float, default=2.0)
    run.add_argument("--timeout", type=float, default=900.0)
    run.add_argument("--download", default=None, metavar="PATH",
                     help="write the result artifact to PATH ('-' for stdout)")
    run.set_defaults(func=cmd_run)

    jobs = commands.add_parser("jobs", parents=[common()], help="list, show, or cancel jobs")
    job_commands = jobs.add_subparsers(dest="jobs_command", required=True)
    job_list = job_commands.add_parser("list", parents=[common()], help="list jobs")
    job_list.add_argument("--status", default=None)
    job_list.add_argument("--limit", type=int, default=50)
    job_show = job_commands.add_parser("show", parents=[common()], help="show one job")
    job_show.add_argument("job_id")
    job_show.add_argument("--download", default=None, metavar="PATH")
    job_cancel = job_commands.add_parser("cancel", parents=[common()], help="cancel a job")
    job_cancel.add_argument("job_id")
    jobs.set_defaults(func=cmd_jobs)

    approvals = commands.add_parser("approvals", parents=[common()],
                                    help="list or decide approvals")
    approval_commands = approvals.add_subparsers(dest="approvals_command", required=True)
    approval_list = approval_commands.add_parser("list", parents=[common()],
                                                 help="list approvals")
    approval_list.add_argument("--status", default=None)
    for name in ("approve", "reject"):
        decision = approval_commands.add_parser(name, parents=[common()],
                                                help=f"{name} a pending approval")
        decision.add_argument("approval_id")
        decision.add_argument("--reason", default=None)
    approvals.set_defaults(func=cmd_approvals)

    usage = commands.add_parser("usage", parents=[common()], help="plan quota and usage")
    usage.set_defaults(func=cmd_usage)

    devices = commands.add_parser("devices", parents=[common()],
                                  help="list or revoke bound devices")
    device_commands = devices.add_subparsers(dest="devices_command", required=True)
    device_commands.add_parser("list", parents=[common()], help="list devices")
    device_revoke = device_commands.add_parser("revoke", parents=[common()],
                                               help="revoke a device")
    device_revoke.add_argument("device_id")
    devices.set_defaults(func=cmd_devices)

    sessions = commands.add_parser("sessions", parents=[common()],
                                   help="list or revoke sessions")
    session_commands = sessions.add_subparsers(dest="sessions_command", required=True)
    session_commands.add_parser("list", parents=[common()], help="list sessions")
    session_revoke = session_commands.add_parser("revoke", parents=[common()],
                                                 help="revoke a session")
    session_revoke.add_argument("session_id")
    sessions.set_defaults(func=cmd_sessions)

    config = commands.add_parser("config", parents=[common()],
                                 help="show CLI configuration without secrets")
    config.set_defaults(func=cmd_config)

    version = commands.add_parser("version", parents=[common()], help="print the CLI version")
    version.set_defaults(func=cmd_version)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    output = Output(as_json=bool(getattr(args, "json", False)))
    try:
        return int(args.func(args, output))
    except CLIError as exc:
        message = f"{exc.code}: {exc.message}" if exc.message and exc.message != exc.code else exc.code
        print(f"axyron: {message}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("axyron: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
