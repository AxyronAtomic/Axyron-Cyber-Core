import unittest

from core.catalog.catalog_data import AGENT_CATALOG
from core.catalog.skill_tool_requirements import SKILL_REQUIRED_TOOLS, validate_skill_tool_declarations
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
        self.assertEqual(set(SKILL_REQUIRED_TOOLS), skill_ids)

    def test_registry_uses_explicit_declarations(self):
        registry = AgentRegistry()
        for skill in registry.list_skills():
            self.assertEqual(tuple(skill.allowed_tools), tuple(SKILL_REQUIRED_TOOLS[skill.skill_id]))


if __name__ == "__main__":
    unittest.main()
