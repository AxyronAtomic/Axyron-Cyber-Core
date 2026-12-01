import unittest

from core.catalog.catalog_data import AGENT_CATALOG
from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED, SKILL_REQUIRED_TOOLS, validate_skill_tool_declarations
from core.catalog.registries import AgentRegistry


class SkillToolRequirementTests(unittest.TestCase):
    def test_all_catalog_skills_have_explicit_tool_declarations(self):
        skill_ids = {
            skill["id"]
            for agent in AGENT_CATALOG
            for skill in agent["skills"]
        }
        self.assertEqual(len(skill_ids), 400)
        validate_skill_tool_declarations(skill_ids)
        self.assertEqual(set(SKILL_REQUIRED_TOOLS) | set(FALLBACK_REVIEW_REQUIRED), skill_ids)
        self.assertEqual(len(SKILL_REQUIRED_TOOLS), 394)
        self.assertEqual(len(FALLBACK_REVIEW_REQUIRED), 6)

    def test_registry_uses_explicit_declarations(self):
        registry = AgentRegistry()
        for skill in registry.list_skills():
            self.assertEqual(tuple(skill.allowed_tools), tuple(SKILL_REQUIRED_TOOLS.get(skill.skill_id, ())))
            if skill.skill_id in FALLBACK_REVIEW_REQUIRED:
                self.assertEqual(skill.allowed_tools, ())

    def test_reviewed_mappings_are_not_marked_as_fallback(self):
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED

        reviewed = {
            "skill.backend_engineering.api_development": "code_writer",
            "skill.frontend_engineering.component_development": "code_writer",
            "skill.full_stack.end_to_end_feature_development": "code_writer",
            "skill.python_engineering.python_application_development": "code_writer",
            "skill.javascript_and_typescript.module_engineering": "code_writer",
            "skill.web_infrastructure.reverse_proxy_configuration": "code_analyzer",
            "skill.ui_ux.interaction_design": "reasoning_engine",
            "skill.web_accessibility.screen_reader_compatibility": "code_analyzer",
            "skill.devops.environment_configuration": "code_writer",
            "skill.linux_systems.linux_hardening": "shell_executor",
            "skill.windows_systems.windows_hardening": "shell_executor",
            "skill.network_infrastructure.load_balancer_configuration": "cloud_manager",
        }
        for skill_id, tool_id in reviewed.items():
            self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], [tool_id])
            self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)

    def test_second_review_batch_is_locked(self):
        expected = {
            "skill.backend_engineering.backend_error_handling": "code_writer",
            "skill.api_engineering.rest_api_design": "reasoning_engine",
            "skill.api_engineering.api_versioning": "code_writer",
            "skill.api_engineering.api_documentation": "code_writer",
            "skill.software_reliability.fault_tolerance_design": "reasoning_engine",
            "skill.software_reliability.circuit_breaker_design": "code_writer",
            "skill.documentation_engineering.technical_documentation": "code_writer",
            "skill.documentation_engineering.api_reference_generation": "code_writer",
            "skill.documentation_engineering.code_documentation": "code_writer",
            "skill.rag_engineering.document_ingestion": "document_parser",
            "skill.rag_engineering.chunking_optimization": "data_transformer",
            "skill.rag_engineering.retrieval_evaluation": "test_generator",
        }
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED
        for skill_id, tool_id in expected.items():
            self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], [tool_id])
            self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)

    def test_third_review_batch_is_locked(self):
        expected = {
            "skill.web_research.multi_source_research": "web_search",
            "skill.web_research.research_synthesis": "reasoning_engine",
            "skill.web_scraping.html_extraction": "html_parser",
            "skill.web_scraping.structured_data_extraction": "html_parser",
            "skill.web_scraping.pagination_handling": "web_browser",
            "skill.seo.keyword_research": "web_search",
            "skill.seo.metadata_optimization": "reasoning_engine",
            "skill.ui_ux.interface_usability_evaluation": "reasoning_engine",
            "skill.linux_systems.system_service_management": "shell_executor",
        }
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED
        for skill_id, tool_id in expected.items():
            self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], [tool_id])
            self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)

    def test_fourth_review_batch_is_locked(self):
        expected = {
            "skill.content_intelligence.content_classification": "reasoning_engine",
            "skill.content_intelligence.entity_extraction": "knowledge_graph",
            "skill.content_intelligence.semantic_content_search": "vector_search",
            "skill.content_intelligence.knowledge_organization": "knowledge_graph",
            "skill.ai_architect.model_selection": "model_registry",
            "skill.ai_architect.ai_resource_optimization": "cloud_manager",
            "skill.ai_architect.ai_system_evaluation": "model_evaluator",
            "skill.machine_learning.dataset_preparation": "data_transformer",
            "skill.ai_evaluation.tool_use_evaluation": "model_evaluator",
            "skill.ai_evaluation.model_quality_reporting": "model_evaluator",
            "skill.data_science.feature_engineering": "data_transformer",
        }
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED
        for skill_id, tool_id in expected.items():
            self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], [tool_id])
            self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)

    def test_fourth_review_batch_is_locked(self):
        expected = {
            "skill.content_intelligence.content_classification": "reasoning_engine",
            "skill.content_intelligence.entity_extraction": "knowledge_graph",
            "skill.content_intelligence.semantic_content_search": "vector_search",
            "skill.content_intelligence.knowledge_organization": "knowledge_graph",
            "skill.ai_architect.model_selection": "model_registry",
            "skill.ai_architect.ai_resource_optimization": "cloud_manager",
            "skill.ai_architect.ai_system_evaluation": "model_evaluator",
            "skill.machine_learning.dataset_preparation": "data_transformer",
            "skill.ai_evaluation.tool_use_evaluation": "model_evaluator",
            "skill.ai_evaluation.model_quality_reporting": "model_evaluator",
            "skill.data_science.feature_engineering": "data_transformer",
        }
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED
        for skill_id, tool_id in expected.items():
            self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], [tool_id])
            self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)

    def test_fifth_review_batch_is_locked(self):
        expected = {
            "skill.critical_thinking.assumption_detection": "reasoning_engine",
            "skill.critical_thinking.argument_evaluation": "reasoning_engine",
            "skill.critical_thinking.counterargument_generation": "reasoning_engine",
            "skill.critical_thinking.bias_detection": "reasoning_engine",
            "skill.decision_intelligence.decision_tree_construction": "planner_engine",
            "skill.decision_intelligence.uncertainty_evaluation": "reasoning_engine",
            "skill.research_intelligence.research_question_formulation": "reasoning_engine",
            "skill.research_intelligence.hypothesis_generation": "reasoning_engine",
            "skill.research_intelligence.research_gap_identification": "reasoning_engine",
            "skill.problem_solving.problem_decomposition": "planner_engine",
            "skill.problem_solving.solution_generation": "reasoning_engine",
            "skill.network_infrastructure.network_reliability": "monitoring_client",
        }
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED
        for skill_id, tool_id in expected.items():
            self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], [tool_id])
            self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)

    def test_sixth_review_batch_is_locked(self):
        expected = {
            "skill.python_engineering.type_safety": "static_analyzer",
            "skill.web_research.information_extraction": "html_parser",
        }
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED
        for skill_id, tool_id in expected.items():
            self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], [tool_id])
            self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)

    def test_seventh_review_batch_is_locked(self):
        expected = {
            "skill.threat_hunting.hypothesis_driven_hunting": "log_analyzer",
            "skill.threat_hunting.behavioral_anomaly_detection": "log_analyzer",
            "skill.threat_hunting.lateral_movement_detection": "log_analyzer",
            "skill.ai_security.ai_data_leakage_prevention": "code_analyzer",
            "skill.ai_security.model_abuse_detection": "model_evaluator",
        }
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED
        for skill_id, tool_id in expected.items():
            self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], [tool_id])
            self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)


    def test_ninth_review_batch_is_locked(self):
        expected = {
            "skill.predictive_intelligence.forecasting": "analytics_engine",
            "skill.predictive_intelligence.scenario_simulation": "analytics_engine",
            "skill.predictive_intelligence.probability_estimation": "analytics_engine",
            "skill.data_science.statistical_modeling": "analytics_engine",
        }
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED
        for skill_id, tool_id in expected.items():
            self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], [tool_id])
            self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)

    def test_analytics_engine_is_deterministic_and_bounded(self):
        from core.catalog.tools import h_analytics_engine

        summary = h_analytics_engine({"operation": "summary", "values": [1, 2, 3, 4]})
        self.assertEqual(summary["count"], 4)
        self.assertEqual(summary["mean"], 2.5)
        self.assertEqual(summary["median"], 2.5)

        regression = h_analytics_engine({"operation": "linear_regression", "values": [1, 3, 5]})
        self.assertAlmostEqual(regression["slope"], 2.0)
        self.assertAlmostEqual(regression["intercept"], 1.0)
        self.assertAlmostEqual(regression["r2"], 1.0)

        forecast = h_analytics_engine({"operation": "forecast", "values": [10, 12, 14], "horizon": 2})
        self.assertEqual(len(forecast["forecast"]), 2)

        scenarios = h_analytics_engine({
            "operation": "scenario_simulation",
            "values": [10, 20],
            "scenarios": [
                {"name": "baseline", "multiplier": 1.0, "additive": 0.0},
                {"name": "stress", "multiplier": 1.2, "additive": -1.0},
            ],
        })
        self.assertEqual(len(scenarios["scenarios"]), 2)
        self.assertEqual(scenarios["scenarios"][1]["mean"], 17.0)

        probability = h_analytics_engine({
            "operation": "probability_estimation",
            "values": [1, 2, 3, 4],
            "threshold": 3,
        })
        self.assertEqual(probability["probability"], 0.5)

        with self.assertRaises(ValueError):
            h_analytics_engine({"operation": "forecast", "values": [1, 2], "horizon": 1001})

    def test_eighth_review_batch_is_locked(self):
        expected = {
            "skill.model_fine_tuning.fine_tuning_dataset_engineering": "data_transformer",
            "skill.model_fine_tuning.checkpoint_evaluation": "model_evaluator",
        }
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED
        for skill_id, tool_id in expected.items():
            self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], [tool_id])
            self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)


    def test_training_configuration_uses_validation_only_tool(self):
        from core.catalog.skill_tool_requirements import FALLBACK_REVIEW_REQUIRED
        from core.catalog.tools import h_training_config_validator

        skill_id = "skill.model_fine_tuning.training_configuration"
        self.assertEqual(SKILL_REQUIRED_TOOLS[skill_id], ["training_config_validator"])
        self.assertNotIn(skill_id, FALLBACK_REVIEW_REQUIRED)

        result = h_training_config_validator({"config": {
            "framework": "PyTorch",
            "epochs": 4,
            "batch_size": 16,
            "learning_rate": 0.0003,
            "optimizer": "AdamW",
            "precision": "bf16",
            "checkpoint_every": 2,
            "dataset_ref": "dataset:approved-001",
        }})
        self.assertTrue(result["valid"])
        self.assertFalse(result["execution_started"])
        self.assertEqual(result["normalized"]["framework"], "pytorch")

        with self.assertRaises(ValueError):
            h_training_config_validator({"config": {
                "framework": "pytorch", "epochs": 0, "batch_size": 16,
                "learning_rate": 0.001, "optimizer": "adam",
                "dataset_ref": "dataset:approved-001",
            }})
        with self.assertRaises(ValueError):
            h_training_config_validator({"config": {
                "framework": "pytorch", "epochs": 4, "batch_size": 16,
                "learning_rate": 0.001, "optimizer": "adam",
                "dataset_ref": "dataset:approved-001", "shell_command": "rm -rf /",
            }})



if __name__ == "__main__":
    unittest.main()
