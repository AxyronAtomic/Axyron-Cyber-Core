import tempfile
import unittest
from pathlib import Path

from core.service.systemd import render_systemd_user_unit, write_systemd_user_unit


class SystemdUnitTests(unittest.TestCase):
    def test_renders_loopback_service_unit(self):
        unit = render_systemd_user_unit(exec_start="/usr/bin/axyron-core serve --port 8765")
        self.assertIn("Description=Axyron-Core local control service", unit)
        self.assertIn("ExecStart=/usr/bin/axyron-core serve --port 8765", unit)
        self.assertIn("NoNewPrivileges=true", unit)
        self.assertIn("WantedBy=default.target", unit)

    def test_write_unit(self):
        with tempfile.TemporaryDirectory() as d:
            p = write_systemd_user_unit(Path(d) / "axyron-core.service", exec_start="axyron-core serve")
            self.assertTrue(p.exists())
            self.assertIn("ExecStart=axyron-core serve", p.read_text(encoding="utf-8"))

    def test_write_unit_refuses_to_overwrite_existing_file(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "axyron-core.service"
            target.write_text("operator-owned unit\\n", encoding="utf-8")

            with self.assertRaises(FileExistsError):
                write_systemd_user_unit(target, exec_start="axyron-core serve")

            self.assertEqual(target.read_text(encoding="utf-8"), "operator-owned unit\\n")
            self.assertEqual(list(Path(d).glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
