import hashlib, tempfile, unittest
from pathlib import Path
from core.service.update import ReleaseManifest, ReleaseArtifact, write_manifest, read_manifest


class UpdateTests(unittest.TestCase):
    def test_manifest_roundtrip_and_sha(self):
        with tempfile.TemporaryDirectory() as d:
            art = Path(d)/"a.bin"
            art.write_bytes(b"abc")
            sha = hashlib.sha256(b"abc").hexdigest()
            m = ReleaseManifest(version="1.0.0", artifacts=(ReleaseArtifact(artifact=str(art), sha256=sha),))
            p = write_manifest(Path(d)/"m.json", m)
            m2 = read_manifest(p)
            self.assertEqual(m, m2)
            self.assertTrue(m2.verify_sha256(art))
            art.write_bytes(b"abcd")
            self.assertFalse(m2.verify_sha256(art))


if __name__ == "__main__":
    unittest.main()
