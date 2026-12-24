"""Server entrypoint: ``python -m core.server``.

The process binds only the configured private interface; the reverse proxy is
the public edge.
"""
from __future__ import annotations

import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from core.server.app import ServerApp
from core.server.config import ServerConfigError, ServerSettings
from core.server.http import HTTPError, Request, Response, split_target
from core.server.logging import configure_logging, log_event


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "axyron-core-server/0.1"
    sys_version = ""
    disable_nagle_algorithm = True

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    def _body_limit(self, path: str) -> int:
        app: ServerApp = self.server.app  # type: ignore[attr-defined]
        if path == "/api/v1/artifacts":
            return app.settings.upload_max_bytes
        return app.settings.request_body_max_bytes

    def _read_body(self, path: str) -> bytes:
        if self.headers.get("transfer-encoding", "").lower() not in {"", "identity"}:
            raise HTTPError(411, "length-required")
        raw_length = self.headers.get("content-length")
        if raw_length is None:
            return b""
        try:
            length = int(raw_length)
        except ValueError:
            raise HTTPError(400, "invalid-content-length") from None
        if length < 0:
            raise HTTPError(400, "invalid-content-length")
        limit = self._body_limit(path)
        if length > limit:
            self.close_connection = True
            raise HTTPError(413, "request-body-too-large")
        if length == 0:
            return b""
        return self.rfile.read(length)

    def _dispatch(self, method: str) -> None:
        app: ServerApp = self.server.app  # type: ignore[attr-defined]
        request: Request | None = None
        try:
            path, query = split_target(self.path)
            request_id = (self.headers.get("x-request-id") or "").strip()
            if not request_id or len(request_id) > 64:
                request_id = secrets.token_hex(8)
            request = Request(
                method=method, path=path, raw_query=query,
                headers={key.lower(): value for key, value in self.headers.items()},
                body=b"", remote_ip=self.client_address[0],
                scheme="https" if self.headers.get("x-forwarded-proto") == "https" else "http",
                request_id=request_id,
            )
            if method != "OPTIONS":
                request.body = self._read_body(path)
            response = app.preflight(request) if method == "OPTIONS" else app.handle(request)
        except HTTPError as exc:
            if request is None:
                request = Request(method=method, path=self.path[:400], raw_query="",
                                  headers={}, body=b"", remote_ip=self.client_address[0],
                                  scheme="http", request_id=secrets.token_hex(8))
            response = app._error_response(exc, request)
            app._finalise(request, response, 0.0)
        except Exception as exc:  # noqa: BLE001 - never leak a traceback to a client
            log_event(app.logger, 40, "request-pipeline-failure", path=self.path[:400],
                      error_type=type(exc).__name__)
            response = Response.json({"error": {"code": "internal-error"}}, status=500)
            if request is not None:
                app._finalise(request, response, 0.0)
        self._send(response, method)

    def _send(self, response: Response, method: str) -> None:
        body = b"" if method == "HEAD" else response.body
        self.send_response(response.status)
        self.send_header("Content-Type", response.media_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in response.headers.items():
            self.send_header(name, value)
        for cookie in response.cookies:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if body and method != "HEAD":
            self.wfile.write(body)
        self.wfile.flush()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 4096

    def __init__(self, address: tuple[str, int], app: ServerApp) -> None:
        self.app = app
        super().__init__(address, _Handler)


def create_server(settings: ServerSettings, *,
                  app: ServerApp | None = None) -> Server:
    application = app or ServerApp(settings)
    return Server((settings.bind_host, settings.bind_port), application)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args:
        print("usage: python -m core.server", file=sys.stderr)
        return 2
    try:
        settings = ServerSettings.from_env()
    except ServerConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    app: ServerApp | None = None
    try:
        app = ServerApp(settings)
        server = Server((settings.bind_host, settings.bind_port), app)
    except Exception as exc:  # noqa: BLE001 - startup failure must be explicit
        print(f"startup error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    log_event(app.logger, 20, "server-listening", host=settings.bind_host,
              port=settings.bind_port, environment=settings.environment,
              auth_mode=settings.auth_mode)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
