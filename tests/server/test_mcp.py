"""MCP endpoint tests: JSON-RPC 2.0 over POST /mcp with the same bearer auth."""
from __future__ import annotations

import base64
import unittest

from tests.server.test_api import AGENT, PASSWORD, SKILL, ApiTestCase, make_zip


class McpTests(ApiTestCase):
    def rpc(self, method: str, params=None, *, id_: int = 1, token: str | None = None,
            session: str | None = None, raw=None) -> dict:
        if raw is not None:
            body = raw
        else:
            body = {"jsonrpc": "2.0", "id": id_, "method": method}
            if params is not None:
                body["params"] = params
        headers = {"Mcp-Session-Id": session} if session else None
        return self.http("POST", "/mcp", json_body=body, token=token, headers=headers)

    def tools_call(self, token: str, name: str, arguments: dict, **kwargs) -> dict:
        return self.rpc("tools/call", {"name": name, "arguments": arguments},
                        token=token, **kwargs)

    def token_for(self, email: str = "owner@example.com") -> str:
        return self.login(email)["access_token"]

    def initialize(self, token: str) -> dict:
        return self.rpc("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "axyron-test", "version": "0.0.1"},
        }, token=token)


class InitializeTests(McpTests):
    def test_initialize_returns_server_info_and_session_header(self) -> None:
        response = self.initialize(self.token_for())
        self.assertEqual(response["status"], 200)
        result = response["json"]["result"]
        self.assertEqual(result["protocolVersion"], "2025-06-18")
        self.assertEqual(result["serverInfo"]["name"], "axyron-cyber-core")
        self.assertEqual(result["capabilities"], {"tools": {"listChanged": False}})
        session = response["headers"]["mcp-session-id"]
        self.assertEqual(len(session), 32)
        int(session, 16)

    def test_initialize_echoes_supported_protocol_version(self) -> None:
        response = self.rpc("initialize", {"protocolVersion": "2030-01-01"},
                            token=self.token_for())
        self.assertEqual(response["json"]["result"]["protocolVersion"], "2030-01-01")

    def test_authentication_is_required(self) -> None:
        response = self.rpc("tools/list")
        self.assertEqual(response["status"], 401)

    def test_invalid_session_header_is_rejected(self) -> None:
        response = self.rpc("ping", token=self.token_for(), session="not-hex")
        self.assertEqual(response["status"], 400)

    def test_ping_with_session_header(self) -> None:
        token = self.token_for()
        session = self.initialize(token)["headers"]["mcp-session-id"]
        response = self.rpc("ping", token=token, session=session)
        self.assertEqual(response["status"], 200)
        self.assertEqual(response["json"]["result"], {})

    def test_notification_returns_202_empty(self) -> None:
        response = self.http("POST", "/mcp", json_body={
            "jsonrpc": "2.0", "method": "notifications/initialized",
        }, token=self.token_for())
        self.assertEqual(response["status"], 202)
        self.assertIsNone(response["json"])

    def test_parse_error(self) -> None:
        response = self.http("POST", "/mcp", body=b"{not json", token=self.token_for(),
                             headers={"Content-Type": "application/json"})
        self.assertEqual(response["status"], 400)
        self.assertEqual(response["json"]["error"]["code"], -32700)

    def test_non_object_body_is_invalid_request(self) -> None:
        response = self.http("POST", "/mcp", json_body=[{"jsonrpc": "2.0"}],
                             token=self.token_for())
        self.assertEqual(response["status"], 400)
        self.assertEqual(response["json"]["error"]["code"], -32600)

    def test_unknown_method_returns_error_envelope(self) -> None:
        response = self.rpc("resources/list", {}, token=self.token_for())
        self.assertEqual(response["status"], 200)
        self.assertEqual(response["json"]["error"]["code"], -32601)


class ToolsTests(McpTests):
    EXPECTED_TOOLS = {
        "agents_list", "agents_show", "tools_catalog", "artifacts_upload",
        "jobs_create", "jobs_list", "jobs_status", "jobs_cancel",
        "artifacts_download", "approvals_list", "approvals_decide",
    }

    def test_tools_list(self) -> None:
        response = self.rpc("tools/list", token=self.token_for())
        names = {tool["name"] for tool in response["json"]["result"]["tools"]}
        self.assertEqual(self.EXPECTED_TOOLS, names)
        for tool in response["json"]["result"]["tools"]:
            self.assertEqual(tool["inputSchema"]["type"], "object")

    def test_unknown_tool_is_invalid_params(self) -> None:
        response = self.tools_call(self.token_for(), "nope", {})
        self.assertEqual(response["status"], 200)
        self.assertEqual(response["json"]["error"]["code"], -32602)
        self.assertEqual(response["json"]["error"]["data"]["code"], "unknown-tool")

    def test_missing_arguments_are_invalid_params(self) -> None:
        response = self.tools_call(self.token_for(), "jobs_create", {})
        self.assertEqual(response["json"]["error"]["code"], -32602)

    def test_agents_list_and_show(self) -> None:
        token = self.token_for()
        listing = self.tools_call(token, "agents_list", {})
        result = listing["json"]["result"]
        self.assertFalse(result["isError"])
        agents = result["structuredContent"]["agents"]
        self.assertIn(AGENT, [agent["agent_id"] for agent in agents])
        shown = self.tools_call(token, "agents_show", {"agent_id": AGENT})
        self.assertEqual(
            shown["json"]["result"]["structuredContent"]["agent_id"], AGENT)

    def test_agents_show_unentitled_is_tool_error(self) -> None:
        response = self.tools_call(
            self.token_for(), "agents_show", {"agent_id": "agent.web_recon_agent"})
        result = response["json"]["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["code"], "agent-not-entitled")

    def test_subscription_required_is_tool_error(self) -> None:
        tenant = self.app.auth.create_tenant("No Plan Tenant")
        self.app.auth.create_local_user(
            tenant_id=tenant, email="noplan@example.com",
            display_name="No Plan", password=PASSWORD, role="owner")
        response = self.tools_call(
            self.token_for("noplan@example.com"), "agents_list", {})
        result = response["json"]["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["code"],
                         "active-paid-subscription-required")

    def test_artifacts_upload_then_jobs_create_and_status(self) -> None:
        token = self.token_for()
        content = base64.b64encode(make_zip({"app.py": "print('hi')\n"})).decode("ascii")
        uploaded = self.tools_call(token, "artifacts_upload", {
            "filename": "project.zip", "content_base64": content,
        })
        artifact = uploaded["json"]["result"]["structuredContent"]["artifact"]
        self.assertEqual(artifact["kind"], "project")
        artifact_id = artifact["id"]
        created = self.tools_call(token, "jobs_create", {
            "agent_id": AGENT, "skill_id": SKILL, "mode": "analyze",
            "target": ".", "input_artifact_id": artifact_id,
            "idempotency_key": "mcp-job-key-0001",
        })
        result = created["json"]["result"]
        self.assertFalse(result["isError"])
        self.assertTrue(result["structuredContent"]["created"])
        job_id = result["structuredContent"]["job"]["id"]
        replay = self.tools_call(token, "jobs_create", {
            "agent_id": AGENT, "skill_id": SKILL, "mode": "analyze",
            "target": ".", "input_artifact_id": artifact_id,
            "idempotency_key": "mcp-job-key-0001",
        })
        self.assertFalse(replay["json"]["result"]["structuredContent"]["created"])
        status = self.tools_call(token, "jobs_status", {"job_id": job_id})
        self.assertEqual(
            status["json"]["result"]["structuredContent"]["job"]["id"], job_id)
        listing = self.tools_call(token, "jobs_list", {})
        self.assertIn(
            job_id,
            [job["id"] for job in listing["json"]["result"]["structuredContent"]["jobs"]],
        )

    def test_jobs_create_without_artifact_is_tool_error(self) -> None:
        response = self.tools_call(self.token_for(), "jobs_create", {
            "agent_id": AGENT, "mode": "analyze", "target": ".",
            "input_artifact_id": "00000000-0000-0000-0000-000000000000",
            "idempotency_key": "mcp-missing-art",
        })
        result = response["json"]["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["code"], "project-artifact-not-found")

    def test_invalid_base64_is_invalid_params(self) -> None:
        response = self.tools_call(self.token_for(), "artifacts_upload", {
            "filename": "project.zip", "content_base64": "!!!not-base64!!!",
        })
        self.assertEqual(response["json"]["error"]["code"], -32602)

    def test_artifacts_download_issues_capability_url(self) -> None:
        token = self.token_for()
        artifact = self.upload_project(token)
        response = self.tools_call(
            token, "artifacts_download", {"artifact_id": artifact["id"]})
        payload = response["json"]["result"]["structuredContent"]
        self.assertEqual(payload["expires_in"], 300)
        self.assertTrue(payload["url"].startswith(self.settings.public_base_url))
        download = self.http("GET", payload["url"].replace(
            self.settings.public_base_url, ""))
        self.assertEqual(download["status"], 200)

    def test_jobs_cancel(self) -> None:
        token = self.token_for()
        artifact = self.upload_project(token)
        created = self.tools_call(token, "jobs_create", {
            "agent_id": AGENT, "skill_id": SKILL, "mode": "analyze",
            "target": ".", "input_artifact_id": artifact["id"],
            "idempotency_key": "mcp-cancel-key-1",
        })
        job_id = created["json"]["result"]["structuredContent"]["job"]["id"]
        cancelled = self.tools_call(token, "jobs_cancel", {"job_id": job_id})
        self.assertEqual(
            cancelled["json"]["result"]["structuredContent"]["job"]["status"],
            "cancelled")

    def test_approvals_list_roundtrip(self) -> None:
        response = self.tools_call(self.token_for(), "approvals_list", {})
        self.assertFalse(response["json"]["result"]["isError"])
        self.assertEqual(
            response["json"]["result"]["structuredContent"]["approvals"], [])

    def test_tools_catalog(self) -> None:
        response = self.tools_call(self.token_for(), "tools_catalog", {})
        payload = response["json"]["result"]["structuredContent"]
        self.assertEqual(payload["tool_access"], "controlled")
        self.assertTrue(payload["tools"])

    def test_database_unavailable_returns_logged_jsonrpc_error(self) -> None:
        from unittest.mock import patch

        from core.server.db import DatabaseUnavailable

        with patch.object(self.app.entitlements, "get",
                          side_effect=DatabaseUnavailable("database unavailable")), \
                patch("core.server.mcp_api.log_event") as log_event:
            response = self.tools_call(self.token_for(), "agents_list", {})
        self.assertEqual(response["status"], 200)
        error = response["json"]["error"]
        self.assertEqual(error["message"], "service-unavailable")
        self.assertEqual(error["data"], {"code": "service-unavailable"})
        logged = [call.args[2] for call in log_event.call_args_list]
        self.assertIn("database-unavailable", logged)


if __name__ == "__main__":
    unittest.main()
