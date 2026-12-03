import os
import unittest
from unittest.mock import patch

from core.catalog.railway_client import RailwayAPIError, railway_read
from core.catalog.tools import build_tool_specs


class RailwayCloudManagerTests(unittest.TestCase):
    def _tool(self):
        return next(spec for spec in build_tool_specs() if spec.tool_id == "cloud_manager")

    def test_account_token_lists_projects_read_only(self):
        payload = {"projects": {"edges": [{"node": {"id": "p1", "name": "Axyron"}}]}}
        with patch.dict(os.environ, {"RAILWAY_API_TOKEN": "test-token"}, clear=True):
            with patch("core.catalog.railway_client._graphql", return_value=payload) as graphql:
                result = railway_read("list")
        self.assertEqual(result["projects"][0]["id"], "p1")
        graphql.assert_called_once()
        self.assertIn("query", graphql.call_args.args[0].lower())

    def test_project_token_status_is_limited_to_its_environment(self):
        responses = [
            {"projectToken": {"projectId": "p1", "environmentId": "e1"}},
            {"deployments": {"edges": [{"node": {"id": "d1", "status": "SUCCESS"}}]}},
        ]
        with patch.dict(os.environ, {"RAILWAY_PROJECT_TOKEN": "project-token"}, clear=True):
            with patch("core.catalog.railway_client._graphql", side_effect=responses) as graphql:
                result = railway_read("status", limit=5)
        self.assertEqual(result["project_id"], "p1")
        self.assertEqual(result["environment_id"], "e1")
        self.assertEqual(result["deployments"][0]["status"], "SUCCESS")
        self.assertEqual(graphql.call_args.args[1]["input"]["environmentId"], "e1")

    def test_project_token_cannot_escape_its_project_scope(self):
        with patch.dict(os.environ, {"RAILWAY_PROJECT_TOKEN": "project-token"}, clear=True):
            with patch("core.catalog.railway_client._graphql",
                       return_value={"projectToken": {"projectId": "p1", "environmentId": "e1"}}):
                with self.assertRaisesRegex(RailwayAPIError, "outside-token-scope"):
                    railway_read("describe", project_id="other-project")

    def test_project_token_cannot_query_another_environment(self):
        with patch.dict(os.environ, {"RAILWAY_PROJECT_TOKEN": "project-token"}, clear=True):
            with patch("core.catalog.railway_client._graphql",
                       return_value={"projectToken": {"projectId": "p1", "environmentId": "e1"}}):
                with self.assertRaisesRegex(RailwayAPIError, "environment-id-outside-token-scope"):
                    railway_read("status", environment_id="other-environment")

    def test_missing_token_is_reported_without_network(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RailwayAPIError, "token-not-configured"):
                railway_read("list")

    def test_mutating_actions_are_rejected(self):
        with patch.dict(os.environ, {"RAILWAY_API_TOKEN": "test-token"}, clear=True):
            with self.assertRaisesRegex(RailwayAPIError, "read-only-action-not-allowed"):
                railway_read("delete")

    def test_catalog_handler_is_railway_only_and_read_only(self):
        with patch.dict(os.environ, {}, clear=True):
            result = self._tool().handler({"provider": "railway", "action": "list"})
        self.assertEqual(result["status"], "unavailable")
        self.assertTrue(result["read_only"])
        with self.assertRaisesRegex(ValueError, "railway.*only"):
            self._tool().handler({"provider": "aws", "action": "list"})


if __name__ == "__main__":
    unittest.main()
