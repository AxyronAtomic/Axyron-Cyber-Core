from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "native" / "linux" / "axyron_isolation_helper.c"


def frame(workload_id: bytes = b"health-check", *, magic: bytes = b"AXIS",
          version: int = 1, message_type: int = 1,
          declared_length: int | None = None, suffix: bytes = b"") -> bytes:
    body = struct.pack(">H", len(workload_id)) + workload_id
    length = len(body) if declared_length is None else declared_length
    return magic + bytes((version, message_type)) + struct.pack(">I", length) + (b"R" * 16) + body + suffix


class LinuxHelperProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if compiler is None:
            raise unittest.SkipTest("a C compiler is required for native helper protocol tests")
        cls._temp = tempfile.TemporaryDirectory(prefix="axyron-helper-test-")
        cls.binary = Path(cls._temp.name) / "axyron-isolation-helper"
        subprocess.run(
            [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
             "-D_FORTIFY_SOURCE=2", "-fstack-protector-strong", "-fPIE",
             "-Wl,-z,relro,-z,now,-z,noexecstack", "-pie",
             str(SOURCE), "-o", str(cls.binary)],
            check=True, capture_output=True, text=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "_temp"):
            cls._temp.cleanup()

    def invoke(self, payload: bytes) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([str(self.binary)], input=payload, capture_output=True, check=False)

    def test_valid_request_runs_namespace_self_test_without_launching_workload(self):
        result = self.invoke(frame())
        self.assertIn(result.returncode, (0, 78), result.stderr.decode(errors="replace"))
        if result.returncode == 0:
            self.assertEqual(result.stderr, b"")
        else:
            self.assertIn(b"namespace setup unavailable", result.stderr)

    def test_bad_magic_is_rejected(self):
        self.assertEqual(self.invoke(frame(magic=b"NOPE")).returncode, 64)

    def test_unknown_version_is_rejected(self):
        self.assertEqual(self.invoke(frame(version=2)).returncode, 64)

    def test_unknown_message_type_is_rejected(self):
        self.assertEqual(self.invoke(frame(message_type=2)).returncode, 64)

    def test_truncated_header_is_rejected(self):
        self.assertEqual(self.invoke(b"AXIS").returncode, 64)

    def test_truncated_body_is_rejected(self):
        self.assertEqual(self.invoke(frame()[:-1]).returncode, 64)

    def test_declared_oversize_body_is_rejected_before_read(self):
        self.assertEqual(self.invoke(frame(declared_length=0xFFFFFFFF)).returncode, 64)

    def test_trailing_bytes_are_rejected(self):
        self.assertEqual(self.invoke(frame(suffix=b"X")).returncode, 64)

    def test_invalid_workload_identifier_is_rejected(self):
        self.assertEqual(self.invoke(frame(b"../../etc/passwd")).returncode, 64)

    def test_empty_workload_identifier_is_rejected(self):
        self.assertEqual(self.invoke(frame(b"")).returncode, 64)

    def test_workload_identifier_over_limit_is_rejected(self):
        self.assertEqual(self.invoke(frame(b"a" * 65)).returncode, 64)


if __name__ == "__main__":
    unittest.main()
