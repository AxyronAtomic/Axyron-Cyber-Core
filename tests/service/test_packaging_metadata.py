from pathlib import Path
import tomllib
import unittest


class PackagingMetadataTests(unittest.TestCase):
    def test_pyproject_declares_console_script_and_python_312(self):
        data = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(data["project"]["requires-python"], ">=3.12")
        self.assertEqual(data["project"]["scripts"]["axyron-core"], "core.cli:main")
        self.assertIn("core*", data["tool"]["setuptools"]["packages"]["find"]["include"])


if __name__ == "__main__":
    unittest.main()
