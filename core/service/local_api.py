"""Read-only loopback health endpoint with local state recovery at startup."""
from __future__ import annotations
import asyncio
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from core.state.paths import default_state_db_path, prepare_state_directory
from core.state.sqlite_store import SQLiteStateStore

class _Handler(BaseHTTPRequestHandler):
    server_version = "AxyronCoreLocal/0.1"
    def do_GET(self) -> None:
        if self.path != "/health":
            self.send_error(404)
            return
        body = json.dumps({"service": "axyron-core", "status": "ok", "api": "v1"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt: str, *args: object) -> None:
        return

def initialize_local_state(database_path: str | Path | None = None) -> SQLiteStateStore:
    """Open and validate local state; fail startup rather than serving corrupt state."""
    path = prepare_state_directory(database_path or default_state_db_path())
    store = SQLiteStateStore(path)
    try:
        if not asyncio.run(store.integrity_check()):
            raise RuntimeError("local state database integrity check failed")
        asyncio.run(store.recover_interrupted_tasks())
        return store
    except Exception:
        store.close()
        raise

def serve(host: str = "127.0.0.1", port: int = 8765, state_db: str | Path | None = None) -> None:
    if host != "127.0.0.1":
        raise ValueError("The control service may bind only to loopback by default.")
    store = initialize_local_state(state_db)
    try:
        server = ThreadingHTTPServer((host, port), _Handler)
    except Exception:
        store.close()
        raise
    try:
        server.serve_forever()
    finally:
        server.server_close()
        store.close()
