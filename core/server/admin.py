"""Operator provisioning CLI for explicit self-hosted deployments.

The HTTP API never exposes tenant creation, user creation, or paid-plan
assignment. In ``self_hosted`` mode the VPS operator runs this module with the
server environment file (for example over SSH as root) to provision local
accounts and plans directly in PostgreSQL.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from core.server.auth import AuthError, AuthService
from core.server.config import ServerConfigError, ServerSettings
from core.server.db import Database
from core.server.entitlements import Entitlement, EntitlementError, EntitlementService
from core.server.plans import PAID_PLAN_IDS

_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class AdminError(RuntimeError):
    """A safe, operator-facing provisioning error."""


def _read_env_file(path: str) -> dict[str, str]:
    target = Path(path).expanduser()
    try:
        lines = target.read_text(encoding="utf-8").splitlines()
    except OSError:
        raise AdminError("cannot read the environment file") from None
    values: dict[str, str] = {}
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            raise AdminError("invalid line in the environment file")
        key, value = line.split("=", 1)
        key = key.strip()
        if not _ENV_KEY.fullmatch(key):
            raise AdminError("invalid key in the environment file")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        values[key] = value
    return values


def _settings(env_file: str | None) -> ServerSettings:
    env = dict(os.environ)
    if env_file:
        env.update(_read_env_file(env_file))
    settings = ServerSettings.from_env(env)
    if settings.auth_mode != "self_hosted":
        raise AdminError(
            "admin provisioning requires AXYRON_SERVER_AUTH_MODE=self_hosted"
        )
    return settings


def _services(settings: ServerSettings) -> tuple[Database, AuthService, EntitlementService]:
    database = Database(settings.database_url, pool_size=settings.db_pool_size)
    database.migrate()
    auth = AuthService(database, settings)
    entitlements = EntitlementService(database, keys_path=None, self_hosted=True)
    return database, auth, entitlements


def _plan_summary(entitlement: Entitlement) -> dict[str, Any]:
    return {
        "tenant_id": entitlement.tenant_id,
        "account_id": entitlement.account_id,
        "plan_id": entitlement.plan_id,
        "status": entitlement.status,
        "period_key": entitlement.period_key(),
        "period_start": entitlement.period_start,
        "period_end": entitlement.period_end,
        "limits": entitlement.limits,
        "agents": list(entitlement.agents),
        "tool_access": entitlement.tool_access,
    }


def cmd_tenant_create(args: argparse.Namespace) -> dict[str, Any]:
    settings = _settings(args.env_file)
    _, auth, _ = _services(settings)
    tenant_id = auth.create_tenant(args.name)
    return {"tenant_id": tenant_id, "name": args.name.strip()}


def cmd_tenant_list(args: argparse.Namespace) -> dict[str, Any]:
    settings = _settings(args.env_file)
    database, _, _ = _services(settings)
    rows = database.query_all(
        "SELECT id,name,status,created_at FROM tenants ORDER BY created_at,id"
    )
    return {"tenants": [dict(row) for row in rows]}


def cmd_user_create(args: argparse.Namespace) -> dict[str, Any]:
    settings = _settings(args.env_file)
    _, auth, _ = _services(settings)
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Password: ")
    if not password:
        raise AdminError("an empty password is not allowed")
    try:
        user_id = auth.create_local_user(
            tenant_id=args.tenant,
            email=args.email,
            display_name=args.display_name,
            password=password,
            role=args.role,
        )
    except ValueError as exc:
        raise AdminError(str(exc)) from None
    return {
        "user_id": user_id,
        "tenant_id": args.tenant,
        "email": args.email.strip().lower(),
        "display_name": args.display_name.strip(),
        "role": args.role,
    }


def cmd_user_password(args: argparse.Namespace) -> dict[str, Any]:
    settings = _settings(args.env_file)
    _, auth, _ = _services(settings)
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("New password: ")
    if not password:
        raise AdminError("an empty password is not allowed")
    try:
        changed = auth.set_local_password(
            tenant_id=args.tenant, email=args.email, password=password,
        )
    except ValueError as exc:
        raise AdminError(str(exc)) from None
    if not changed:
        raise AdminError("local user not found for this tenant")
    return {
        "changed": True,
        "tenant_id": args.tenant,
        "email": args.email.strip().lower(),
        "sessions_revoked": True,
    }


def cmd_plan_set(args: argparse.Namespace) -> dict[str, Any]:
    settings = _settings(args.env_file)
    _, _, entitlements = _services(settings)
    limits: dict[str, Any] | None = None
    if args.limits_json is not None:
        try:
            parsed = json.loads(args.limits_json)
        except json.JSONDecodeError:
            raise AdminError("--limits-json must be a JSON object") from None
        if not isinstance(parsed, dict):
            raise AdminError("--limits-json must be a JSON object")
        limits = parsed
    agents = list(args.agent) if args.agent else None
    entitlement = entitlements.assign_self_hosted(
        args.tenant,
        args.plan,
        status=args.status,
        limits=limits,
        agents=agents,
        tool_access=args.tool_access,
    )
    return _plan_summary(entitlement)


def cmd_plan_show(args: argparse.Namespace) -> dict[str, Any]:
    settings = _settings(args.env_file)
    _, _, entitlements = _services(settings)
    entitlement = entitlements.get(args.tenant)
    return _plan_summary(entitlement)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m core.server.admin",
        description="Axyron Cyber Core self-hosted provisioning CLI",
    )
    parser.add_argument(
        "--env-file", default=None,
        help="Optional KEY=VALUE environment file (e.g. /etc/axyron/server.env)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    tenant = commands.add_parser("tenant", help="manage self-hosted tenants")
    tenant_commands = tenant.add_subparsers(dest="tenant_command", required=True)
    tenant_create = tenant_commands.add_parser("create", help="create a tenant")
    tenant_create.add_argument("--name", required=True)
    tenant_create.set_defaults(func=cmd_tenant_create)
    tenant_list = tenant_commands.add_parser("list", help="list tenants")
    tenant_list.set_defaults(func=cmd_tenant_list)

    user = commands.add_parser("user", help="manage local accounts")
    user_commands = user.add_subparsers(dest="user_command", required=True)
    user_create = user_commands.add_parser("create", help="create a local account")
    user_create.add_argument("--tenant", required=True)
    user_create.add_argument("--email", required=True)
    user_create.add_argument("--display-name", required=True)
    user_create.add_argument("--role", choices=("owner", "admin", "member"), default="owner")
    user_create.add_argument(
        "--password-stdin", action="store_true",
        help="read the password from stdin instead of prompting",
    )
    user_create.set_defaults(func=cmd_user_create)
    user_password = user_commands.add_parser(
        "password", help="rotate a local account password and revoke its sessions",
    )
    user_password.add_argument("--tenant", required=True)
    user_password.add_argument("--email", required=True)
    user_password.add_argument(
        "--password-stdin", action="store_true",
        help="read the new password from stdin instead of prompting",
    )
    user_password.set_defaults(func=cmd_user_password)

    plan = commands.add_parser("plan", help="manage self-hosted paid plans")
    plan_commands = plan.add_subparsers(dest="plan_command", required=True)
    plan_set = plan_commands.add_parser("set", help="assign or update a tenant plan")
    plan_set.add_argument("--tenant", required=True)
    plan_set.add_argument("--plan", required=True, choices=PAID_PLAN_IDS)
    plan_set.add_argument(
        "--agent", action="append", default=[],
        help="Repeatable entitled agent id; omit to enable catalog defaults",
    )
    plan_set.add_argument("--limits-json", default=None, help="Optional limit overrides JSON")
    plan_set.add_argument(
        "--tool-access", choices=("read_only_proposals", "controlled", "contract"),
        default=None,
    )
    plan_set.add_argument("--status", choices=("active", "suspended"), default="active")
    plan_set.set_defaults(func=cmd_plan_set)
    plan_show = plan_commands.add_parser("show", help="show a tenant's active plan")
    plan_show.add_argument("--tenant", required=True)
    plan_show.set_defaults(func=cmd_plan_show)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    try:
        payload = args.func(args)
    except ServerConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except (AdminError, AuthError, EntitlementError, ValueError) as exc:
        print(f"admin error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(payload, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
