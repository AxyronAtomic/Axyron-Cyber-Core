"""Read-only Railway Public API client for the cloud_manager catalog tool.

Only GraphQL queries are exposed. No mutations, CLI shelling, or secret output.
"""
from __future__ import annotations

import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

RAILWAY_GRAPHQL_URL = "https://backboard.railway.com/graphql/v2"
_MAX_RESPONSE_BYTES = 2_000_000
_TIMEOUT_SECONDS = 12


class RailwayAPIError(RuntimeError):
    """Sanitized Railway API failure."""


def _token_config() -> tuple[str | None, str | None]:
    project_token = os.environ.get("RAILWAY_PROJECT_TOKEN", "").strip()
    account_token = os.environ.get("RAILWAY_API_TOKEN", "").strip()
    if project_token:
        return project_token, "project"
    if account_token:
        return account_token, "account"
    return None, None


def _graphql(query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
    token, token_kind = _token_config()
    if not token or not token_kind:
        raise RailwayAPIError("railway-token-not-configured")

    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token_kind == "project":
        headers["Project-Access-Token"] = token
    else:
        headers["Authorization"] = f"Bearer {token}"

    body = json.dumps({"query": query, "variables": variables or {}}).encode("utf-8")
    request = Request(RAILWAY_GRAPHQL_URL, data=body, headers=headers, method="POST")
    try:
        with urlopen(request, timeout=_TIMEOUT_SECONDS) as response:
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        if exc.code in (401, 403):
            raise RailwayAPIError("railway-authentication-or-scope-denied") from None
        if exc.code == 429:
            raise RailwayAPIError("railway-rate-limited") from None
        raise RailwayAPIError(f"railway-http-error-{exc.code}") from None
    except (URLError, TimeoutError, OSError):
        raise RailwayAPIError("railway-network-unavailable") from None

    if len(raw) > _MAX_RESPONSE_BYTES:
        raise RailwayAPIError("railway-response-too-large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RailwayAPIError("railway-invalid-json-response") from None
    if not isinstance(payload, dict):
        raise RailwayAPIError("railway-invalid-response-envelope")
    errors = payload.get("errors")
    if errors:
        messages = []
        for item in errors[:3] if isinstance(errors, list) else []:
            if isinstance(item, dict):
                # Do not echo request headers, variables, or token material.
                messages.append(str(item.get("extensions", {}).get("code") or "graphql-query-failed")[:80])
        raise RailwayAPIError(";".join(messages) or "railway-graphql-query-failed")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise RailwayAPIError("railway-empty-data")
    return data


def _project_scope(project_id: str | None) -> tuple[str | None, str | None]:
    token, kind = _token_config()
    if kind == "project":
        data = _graphql("query { projectToken { projectId environmentId } }")
        scope = data.get("projectToken") or {}
        scoped_project = scope.get("projectId")
        scoped_environment = scope.get("environmentId")
        if project_id and project_id != scoped_project:
            raise RailwayAPIError("project-id-outside-token-scope")
        return scoped_project, scoped_environment
    return project_id, None


def railway_read(action: str, *, project_id: str | None = None,
                 environment_id: str | None = None, service_id: str | None = None,
                 limit: int = 10) -> dict[str, Any]:
    """Execute a bounded read-only Railway query."""
    allowed = {"list", "describe", "status"}
    if action not in allowed:
        raise RailwayAPIError("railway-read-only-action-not-allowed")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 25:
        raise ValueError("limit must be an integer between 1 and 25")

    token, token_kind = _token_config()
    if not token:
        raise RailwayAPIError("railway-token-not-configured")

    if action == "list" and token_kind == "account" and not project_id:
        data = _graphql(
            "query { projects { edges { node { id name description createdAt updatedAt } } } }"
        )
        edges = (data.get("projects") or {}).get("edges") or []
        return {"action": action, "scope": "account", "projects": [
            edge.get("node", {}) for edge in edges if isinstance(edge, dict)
        ]}

    project_id, scoped_environment = _project_scope(project_id)
    if not project_id:
        raise RailwayAPIError("project-id-required-for-token-scope")
    if environment_id and scoped_environment and environment_id != scoped_environment:
        raise RailwayAPIError("environment-id-outside-token-scope")

    if action in {"list", "describe"}:
        data = _graphql(
            "query project($id: String!) { project(id: $id) { id name description "
            "services { edges { node { id name icon } } } "
            "environments { edges { node { id name } } } } }",
            {"id": project_id},
        )
        project = data.get("project")
        if not isinstance(project, dict):
            raise RailwayAPIError("railway-project-not-found-or-not-authorized")
        services = [
            edge.get("node", {}) for edge in (project.get("services") or {}).get("edges", [])
            if isinstance(edge, dict)
        ]
        environments = [
            edge.get("node", {}) for edge in (project.get("environments") or {}).get("edges", [])
            if isinstance(edge, dict)
        ]
        if action == "list":
            return {"action": action, "scope": "project", "project": {
                "id": project.get("id"), "name": project.get("name")
            }, "services": services, "environments": environments}
        return {"action": action, "project": {
            key: project.get(key) for key in ("id", "name", "description")
        }, "services": services, "environments": environments}

    effective_environment = environment_id or scoped_environment
    query = (
        "query deployments($input: DeploymentListInput!, $first: Int) { "
        "deployments(input: $input, first: $first) { edges { node { "
        "id status createdAt } } } }"
    )
    deployment_input: dict[str, Any] = {"projectId": project_id}
    if effective_environment:
        deployment_input["environmentId"] = effective_environment
    if service_id:
        deployment_input["serviceId"] = service_id
    data = _graphql(query, {"input": deployment_input, "first": limit})
    edges = (data.get("deployments") or {}).get("edges") or []
    return {
        "action": "status",
        "project_id": project_id,
        "environment_id": effective_environment,
        "service_id": service_id,
        "deployments": [
            edge.get("node", {}) for edge in edges if isinstance(edge, dict)
        ],
    }
