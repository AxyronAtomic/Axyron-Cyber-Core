import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, PropertyMock, patch

from core.platform.client import PlatformAPIClient
from core.platform.cloud_manager import AuthorizedCloudManagerTool
from core.platform.connection import CorePlatformConnection
from core.platform.desktop_runtime import build_desktop_security_runtime


class _Resource:
    def close(self):
        pass


class _Provider:
    def generate(self, request):
        raise AssertionError("generation is outside this wiring test")

    def set_submission_observer(self, observer):
        self.observer = observer


class _ContextAwareHandler:
    def execute_authorized(self, invocation, arguments):
        raise AssertionError("the injected production adapter is not invoked in this test")


class DesktopRuntimeProductionWiringTests(unittest.TestCase):
    def test_desktop_production_composition_injects_platform_railway_handler(self):
        # Exercise the same builder used by the desktop application. Only durable
        # storage boundaries are replaced; handler selection and argument wiring
        # are the production implementation.
        connection = object.__new__(CorePlatformConnection)
        handler = _ContextAwareHandler()
        handle = SimpleNamespace(runtime=object(), close=lambda: None)
        provider = _Provider()

        with (
            patch.object(connection, "cloud_manager_tool", return_value=handler),
            patch.object(CorePlatformConnection, "license_guard", new_callable=PropertyMock, return_value=object()),
            patch.object(connection, "capabilities_for_principal", return_value=object()),
            patch("core.platform.desktop_runtime.provision_catalog_access") as provision,
            patch("core.platform.desktop_runtime.initialize_local_security_runtime", return_value=handle) as initialize,
            patch("core.platform.desktop_runtime.EncryptedFileSecretStore", return_value=_Resource()),
            patch("core.platform.desktop_runtime.PendingInferenceStore", return_value=_Resource()),
            patch("core.platform.desktop_runtime.SubmissionIntentStore", return_value=_Resource()),
            patch("core.platform.desktop_runtime.CompletedInferenceStore", return_value=_Resource()),
        ):
            runtime = build_desktop_security_runtime(connection, provider, owner_id="production-user")

        provision.assert_called_once()
        self.assertIs(provision.call_args.kwargs["tool_handlers"]["cloud_manager"], handler)
        initialize.assert_called_once()
        self.assertIs(initialize.call_args.kwargs["cloud_manager_handler"], handler)
        self.assertIs(initialize.call_args.kwargs["inference_provider"], provider)
        self.assertEqual(initialize.call_args.kwargs["platform_capabilities"], connection.capabilities_for_principal.return_value)
        self.assertIs(runtime.runtime, handle.runtime)
        runtime.close()

    def test_real_railway_adapter_dispatches_authenticated_read_through_platform_api(self):
        api = PlatformAPIClient("https://api.axyronatomic.com")
        response = {
            "ok": True,
            "provider": "railway",
            "projects": [{"id": "project-1", "name": "Axyron"}],
        }
        with patch.object(api, "post_json", new=AsyncMock(return_value=response)) as post:
            adapter = AuthorizedCloudManagerTool(
                api,
                lambda: "ephemeral-session-token",
                SimpleNamespace(verify=lambda: True),
                lambda: "installation-1",
            )
            principal = SimpleNamespace(principal_id="production-user")
            invocation = SimpleNamespace(
                tool_id="cloud_manager",
                action="execute",
                auth_context=SimpleNamespace(principal=principal),
                principal_id="production-user",
                skill_id="skill.cloud.infrastructure",
                resource="railway:project:project-1",
                platform_resource="railway:project:project-1",
                agent_id="agent.cloud_infrastructure_agent",
                task_id="production-railway-read",
            )
            result = adapter.execute_authorized(
                invocation,
                {"provider": "railway", "action": "list", "project_id": "project-1"},
            )

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["provider"], "railway")
        post.assert_awaited_once()
        args, kwargs = post.call_args
        self.assertEqual(args[0], "api/cloud/railway/query")
        self.assertEqual(kwargs["bearer_token"], "ephemeral-session-token")
        self.assertEqual(kwargs["payload"]["installation_id"], "installation-1")
        self.assertEqual(kwargs["payload"]["resource"], "railway:project:project-1")
        self.assertEqual(kwargs["payload"]["action"], "list")

    def test_real_railway_adapter_rejects_cross_project_scope_before_network(self):
        api = PlatformAPIClient("https://api.axyronatomic.com")
        with patch.object(api, "post_json", new=AsyncMock()) as post:
            adapter = AuthorizedCloudManagerTool(
                api,
                lambda: "ephemeral-session-token",
                SimpleNamespace(verify=lambda: True),
                lambda: "installation-1",
            )
            principal = SimpleNamespace(principal_id="production-user")
            invocation = SimpleNamespace(
                tool_id="cloud_manager",
                action="execute",
                auth_context=SimpleNamespace(principal=principal),
                principal_id="production-user",
                skill_id="skill.cloud.infrastructure",
                resource="railway:project:project-1",
                platform_resource="railway:project:project-1",
                agent_id="agent.cloud_infrastructure_agent",
                task_id="production-railway-scope-denial",
            )
            with self.assertRaisesRegex(PermissionError, "resource-must-match-project-scope"):
                adapter.execute_authorized(
                    invocation,
                    {"provider": "railway", "action": "status", "project_id": "project-2"},
                )
        post.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
