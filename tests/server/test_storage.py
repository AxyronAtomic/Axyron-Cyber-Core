"""Private storage, safe archive extraction, and download capabilities."""
from __future__ import annotations

import io
import stat
import tarfile
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from core.server.db import Database
from core.server.storage import (
    ArchiveLimits,
    ArtifactStore,
    DownloadCapability,
    StorageError,
    safe_filename,
    valid_platform,
)

SECRET = b"d" * 48


class ArtifactStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = ArtifactStore(self.root / "artifacts")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_round_trip_and_digest(self) -> None:
        stored = self.store.save_bytes("tenant-1", b"hello world", max_bytes=1024)
        self.assertEqual(stored.size_bytes, 11)
        self.assertEqual(
            stored.sha256, "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
        self.assertEqual(self.store.read_bytes("tenant-1", stored.storage_key, max_bytes=1024),
                         b"hello world")

    def test_tenants_are_cryptographically_separated(self) -> None:
        stored = self.store.save_bytes("tenant-1", b"private", max_bytes=1024)
        with self.assertRaises(StorageError):
            self.store.read_bytes("tenant-2", stored.storage_key, max_bytes=1024)

    def test_oversized_artifact_is_rejected_and_not_left_behind(self) -> None:
        with self.assertRaises(StorageError):
            self.store.save_bytes("tenant-1", b"x" * 100, max_bytes=50)
        objects = self.store._tenant_dir("tenant-1") / "objects"
        self.assertEqual(list(objects.iterdir()), [])

    def test_invalid_storage_keys_are_rejected(self) -> None:
        for key in ("../escape", "a/b", "..", ".hidden", ""):
            with self.assertRaises(StorageError):
                self.store.read_bytes("tenant-1", key, max_bytes=10)

    def test_objects_are_private_on_posix(self) -> None:
        stored = self.store.save_bytes("tenant-1", b"data", max_bytes=1024)
        path = self.store._object_path("tenant-1", stored.storage_key)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_delete(self) -> None:
        stored = self.store.save_bytes("tenant-1", b"data", max_bytes=1024)
        self.store.delete("tenant-1", stored.storage_key)
        with self.assertRaises(StorageError):
            self.store.read_bytes("tenant-1", stored.storage_key, max_bytes=1024)

    def test_workspace_lifecycle(self) -> None:
        workspace = self.store.create_workspace("job-1")
        self.assertTrue(workspace.is_dir())
        self.assertEqual(stat.S_IMODE(workspace.stat().st_mode), 0o700)
        self.store.remove_workspace(workspace)
        self.assertFalse(workspace.exists())
        with self.assertRaises(StorageError):
            self.store.remove_workspace(self.root)
        with self.assertRaises(StorageError):
            self.store.create_workspace("../escape")


class DatabaseArtifactStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = Database(f"sqlite:///{self.root}/server.db")
        self.db.migrate()
        self.store = ArtifactStore(
            self.root / "workspaces", database=self.db, backend="database")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_backend_configuration_is_validated(self) -> None:
        with self.assertRaises(ValueError):
            ArtifactStore(self.root / "a", backend="database")
        with self.assertRaises(ValueError):
            ArtifactStore(self.root / "a", database=self.db, backend="s3")

    def test_round_trip_and_delete_stay_in_database(self) -> None:
        stored = self.store.save_bytes("tenant-1", b"hello world", max_bytes=1024)
        self.assertEqual(stored.size_bytes, 11)
        self.assertEqual(self.store.read_bytes("tenant-1", stored.storage_key, max_bytes=1024),
                         b"hello world")
        self.assertEqual(self.store.open_for_read("tenant-1", stored.storage_key).read(),
                         b"hello world")
        self.assertIsNone(self.store.check_ready())
        self.assertFalse((self.root / "workspaces" / "tenants").exists())
        self.store.delete("tenant-1", stored.storage_key)
        with self.assertRaises(StorageError):
            self.store.read_bytes("tenant-1", stored.storage_key, max_bytes=1024)

    def test_tenants_are_separated_in_database(self) -> None:
        stored = self.store.save_bytes("tenant-1", b"private", max_bytes=1024)
        with self.assertRaises(StorageError):
            self.store.read_bytes("tenant-2", stored.storage_key, max_bytes=1024)
        self.store.delete("tenant-2", stored.storage_key)
        self.assertEqual(self.store.read_bytes("tenant-1", stored.storage_key, max_bytes=1024),
                         b"private")

    def test_oversized_artifact_is_rejected_without_inserting(self) -> None:
        with self.assertRaises(StorageError):
            self.store.save_bytes("tenant-1", b"x" * 100, max_bytes=50)
        rows = self.db.query_all("SELECT storage_key FROM artifact_objects")
        self.assertEqual(rows, [])

    def test_zip_archive_extracts_from_database(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("project/app.py", "print('db')\n")
        stored = self.store.save_bytes("tenant-1", buffer.getvalue(), max_bytes=1024 * 1024)
        root = self.store.extract_archive(
            "tenant-1", stored.storage_key, self.root / "workspace",
            max_bytes=1024 * 1024)
        self.assertEqual((root / "app.py").read_text(), "print('db')\n")

    def test_invalid_storage_keys_are_rejected(self) -> None:
        for key in ("../escape", "a/b", "..", ".hidden", ""):
            with self.assertRaises(StorageError):
                self.store.read_bytes("tenant-1", key, max_bytes=10)


class ZipExtractionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = ArtifactStore(self.root / "artifacts")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _upload_zip(self, build) -> tuple[str, Path]:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            build(archive)
        stored = self.store.save_bytes("tenant-1", buffer.getvalue(), max_bytes=10 * 1024 * 1024)
        destination = self.root / "workspace"
        result = self.store.extract_archive(
            "tenant-1", stored.storage_key, destination, max_bytes=10 * 1024 * 1024)
        return stored.storage_key, result

    def test_normal_archive_extracts(self) -> None:
        def build(archive):
            archive.writestr("project/app.py", "print('hi')\n")
            archive.writestr("project/README.md", "# readme\n")

        _, root = self._upload_zip(build)
        self.assertEqual(root.name, "project")
        self.assertEqual((root / "app.py").read_text(), "print('hi')\n")

    def test_traversal_is_rejected(self) -> None:
        def build(archive):
            archive.writestr("../escape.txt", "bad")

        with self.assertRaises(StorageError):
            self._upload_zip(build)

    def test_absolute_path_is_rejected(self) -> None:
        def build(archive):
            archive.writestr("/etc/passwd", "bad")

        with self.assertRaises(StorageError):
            self._upload_zip(build)

    def test_hidden_control_path_is_rejected(self) -> None:
        def build(archive):
            archive.writestr(".git/config", "bad")

        with self.assertRaises(StorageError):
            self._upload_zip(build)

    def test_symlink_member_is_rejected(self) -> None:
        def build(archive):
            info = zipfile.ZipInfo("project/link")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "target")

        with self.assertRaises(StorageError):
            self._upload_zip(build)

    def test_per_file_limit_is_enforced(self) -> None:
        def build(archive):
            archive.writestr("project/big.txt", "x" * 2048)

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            build(archive)
        stored = self.store.save_bytes("tenant-1", buffer.getvalue(), max_bytes=1024 * 1024)
        with self.assertRaises(StorageError):
            self.store.extract_archive(
                "tenant-1", stored.storage_key, self.root / "ws", max_bytes=1024 * 1024,
                limits=ArchiveLimits(max_file_bytes=100),
            )


class TarExtractionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = ArtifactStore(self.root / "artifacts")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _upload_tar(self, build) -> Path:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            build(archive)
        stored = self.store.save_bytes("tenant-1", buffer.getvalue(), max_bytes=10 * 1024 * 1024)
        return self.store.extract_archive(
            "tenant-1", stored.storage_key, self.root / "workspace", max_bytes=10 * 1024 * 1024)

    def test_normal_tar_extracts(self) -> None:
        def build(archive):
            data = b"hello\n"
            info = tarfile.TarInfo("project/hello.txt")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))

        root = self._upload_tar(build)
        self.assertEqual((root / "hello.txt").read_bytes(), b"hello\n")

    def test_tar_symlink_is_rejected(self) -> None:
        def build(archive):
            info = tarfile.TarInfo("project/link")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            archive.addfile(info)

        with self.assertRaises(StorageError):
            self._upload_tar(build)

    def test_tar_traversal_is_rejected(self) -> None:
        def build(archive):
            data = b"bad"
            info = tarfile.TarInfo("../escape.txt")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))

        with self.assertRaises(StorageError):
            self._upload_tar(build)

    def test_tar_device_is_rejected(self) -> None:
        def build(archive):
            info = tarfile.TarInfo("project/dev")
            info.type = tarfile.CHRTYPE
            archive.addfile(info)

        with self.assertRaises(StorageError):
            self._upload_tar(build)


class DownloadCapabilityTests(unittest.TestCase):
    def test_issue_and_verify(self) -> None:
        cap = DownloadCapability(SECRET)
        token = cap.issue(tenant_id="tenant-1", artifact_id="artifact-1", ttl_seconds=300, now=1000)
        self.assertEqual(cap.verify(token, now=1100), ("tenant-1", "artifact-1"))

    def test_expired_token_is_rejected(self) -> None:
        cap = DownloadCapability(SECRET)
        token = cap.issue(tenant_id="t", artifact_id="a", ttl_seconds=60, now=1000)
        with self.assertRaises(StorageError):
            cap.verify(token, now=1060)

    def test_foreign_secret_is_rejected(self) -> None:
        token = DownloadCapability(SECRET).issue(
            tenant_id="t", artifact_id="a", ttl_seconds=60, now=1000)
        with self.assertRaises(StorageError):
            DownloadCapability(b"x" * 48).verify(token, now=1001)

    def test_short_secret_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            DownloadCapability(b"short")

    def test_ttl_policy_is_enforced(self) -> None:
        cap = DownloadCapability(SECRET)
        with self.assertRaises(ValueError):
            cap.issue(tenant_id="t", artifact_id="a", ttl_seconds=5)


class HelperTests(unittest.TestCase):
    def test_safe_filename(self) -> None:
        self.assertEqual(safe_filename("../../etc/passwd"), "etcpasswd")
        self.assertEqual(safe_filename(""), "artifact.bin")
        self.assertEqual(safe_filename(".."), "artifact.bin")
        self.assertEqual(safe_filename("report.json"), "report.json")

    def test_valid_platform(self) -> None:
        self.assertTrue(valid_platform("linux"))
        self.assertFalse(valid_platform("plan9"))


if __name__ == "__main__":
    unittest.main()
