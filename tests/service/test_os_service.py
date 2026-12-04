import unittest
import sys
from core.service.os_service import render_launchd_plist, render_windows_service_commands


class OSServiceTests(unittest.TestCase):
    def test_launchd_plist(self):
        p = render_launchd_plist(label="com.axyron.core", program_arguments=[sys.executable, "serve"], working_directory="/tmp", stdout_path="/tmp/o.log", stderr_path="/tmp/e.log")
        self.assertIn("<string>com.axyron.core</string>", p)
        self.assertIn("<key>RunAtLoad</key><true/>", p)

    def test_windows_commands(self):
        c = render_windows_service_commands(service_name="AxyronCore", bin_path="C:\\Axyron\\axyron-core.exe serve")
        self.assertIn("sc.exe create AxyronCore", c["install"])
        self.assertIn("start= auto", c["install"])


if __name__ == "__main__":
    unittest.main()
