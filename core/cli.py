"""Command-line entry point for local Axyron-Core control."""
from __future__ import annotations
import argparse
import json
from urllib.error import URLError
from urllib.request import urlopen
from core.service.local_api import serve

def main() -> int:
    parser = argparse.ArgumentParser(prog="axyron-core", description="Local cybersecurity engine control")
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("serve", help="start the loopback-only local control service")
    start.add_argument("--port", type=int, default=8765)
    start.add_argument("--state-db", default=None, help="override the per-user SQLite state database path")
    start.add_argument("--identity-db", default=None, help="override the per-user SQLite identity database path")
    start.add_argument("--audit-db", default=None, help="override the per-user SQLite security audit database path")
    status = commands.add_parser("status", help="query the local service health endpoint")
    status.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if args.command == "serve":
        serve(port=args.port, state_db=args.state_db, identity_db=args.identity_db, audit_db=args.audit_db)
        return 0
    try:
        with urlopen(f"http://127.0.0.1:{args.port}/health", timeout=2) as response:
            print(json.dumps(json.loads(response.read()), indent=2))
        return 0
    except (URLError, TimeoutError, ValueError) as exc:
        print(f"Axyron-Core local service unavailable: {exc}")
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
