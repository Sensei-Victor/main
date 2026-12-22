"""Security tests for safe backup archive restoration."""
from __future__ import annotations
import hashlib, io, json, sys, tarfile, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from restore_archive import ArchiveValidationError, validate_and_extract

class TestSafeRestoreArchive(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.archive, self.destination = self.base / "backup.tar.gz", self.base / "out"
    def tearDown(self):
        self.temp.cleanup()
    def _write_archive(self, entries):
        payload = b"safe backup payload"
        manifest = {"backup_name":"backup","schema_version":1,
                    "items":{"config.py":hashlib.sha256(payload).hexdigest()},
                    "integrity":{"algorithm":"sha256-256","count":1}}
        with tarfile.open(self.archive, "w:gz") as archive:
            root = tarfile.TarInfo("backup"); root.type = tarfile.DIRTYPE; archive.addfile(root)
            for name, data, kind in entries:
                info = tarfile.TarInfo(name); info.size = len(data)
                if kind == "symlink":
                    info.type = tarfile.SYMTYPE; info.linkname = "../../outside"; info.size = 0
                    archive.addfile(info)
                elif kind == "directory":
                    info.type = tarfile.DIRTYPE; archive.addfile(info)
                else:
                    archive.addfile(info, io.BytesIO(data))
            info = tarfile.TarInfo("backup/manifest.json")
            encoded = json.dumps(manifest).encode(); info.size = len(encoded)
            archive.addfile(info, io.BytesIO(encoded))
    def test_valid_archive_is_extracted_after_verification(self):
        self._write_archive([("backup/config.py", b"safe backup payload", "file")])
        restored = validate_and_extract(self.archive, self.destination)
        self.assertEqual((restored / "config.py").read_bytes(), b"safe backup payload")
    def test_rejects_parent_traversal(self):
        self._write_archive([("backup/../escape", b"x", "file")])
        with self.assertRaises(ArchiveValidationError):
            validate_and_extract(self.archive, self.destination)
        self.assertFalse((self.base / "escape").exists())
    def test_rejects_dot_segments(self):
        self._write_archive([("backup/./config.py", b"safe backup payload", "file")])
        with self.assertRaises(ArchiveValidationError):
            validate_and_extract(self.archive, self.destination)
    def test_rejects_absolute_paths(self):
        self._write_archive([("/tmp/escape", b"x", "file")])
        with self.assertRaises(ArchiveValidationError):
            validate_and_extract(self.archive, self.destination)
    def test_rejects_symlinks(self):
        self._write_archive([("backup/link", b"", "symlink")])
        with self.assertRaises(ArchiveValidationError):
            validate_and_extract(self.archive, self.destination)
    def test_rejects_duplicate_manifest(self):
        self._write_archive([("backup/config.py", b"safe backup payload", "file"),
                             ("backup/manifest.json", b"{}", "file")])
        with self.assertRaises(ArchiveValidationError):
            validate_and_extract(self.archive, self.destination)
    def test_rejects_digest_mismatch(self):
        self._write_archive([("backup/config.py", b"tampered", "file")])
        with self.assertRaises(ArchiveValidationError):
            validate_and_extract(self.archive, self.destination)
    def test_rejects_ambiguous_basename(self):
        self._write_archive([("backup/config.py", b"safe backup payload", "file"),
                             ("backup/other/config.py", b"safe backup payload", "file")])
        with self.assertRaises(ArchiveValidationError):
            validate_and_extract(self.archive, self.destination)

if __name__ == "__main__":
    unittest.main()
