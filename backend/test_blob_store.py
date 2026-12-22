"""Focused tests for BlobStore path safety and protected-path aliasing.

All fixtures use temporary directories and synthetic bytes only.
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from evidence_storage import assert_safe_destination
import storage
from storage import BlobStore, StorageConfig, load_storage_config


def _create_symlink_or_skip(link_path: Path, target: Path, *, target_is_directory: bool = False) -> None:
    """Create a symlink or skip the test if the host environment disallows symlinks."""
    try:
        link_path.symlink_to(target, target_is_directory=target_is_directory)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable in this environment: {exc}")


def _make_store(
    root: Path,
    *,
    protected_paths: frozenset[Path] = frozenset(),
) -> BlobStore:
    root.mkdir(parents=True, exist_ok=True)
    return BlobStore(StorageConfig(storage_path=root, protected_paths=protected_paths))


class TestBlobStoreEmptyAndAbsoluteNames:
    """Reject empty, whitespace-only, and absolute blob names across all operations."""

    @pytest.mark.parametrize("bad_name", ["", "   ", "\t\n"])
    def test_empty_and_whitespace_names_rejected(self, tmp_path: Path, bad_name: str) -> None:
        store = _make_store(tmp_path / "blobs")

        with pytest.raises(ValueError, match="must not be empty"):
            store.write(bad_name, b"synthetic-bytes")
        with pytest.raises(ValueError, match="must not be empty"):
            store.read(bad_name)
        with pytest.raises(ValueError, match="must not be empty"):
            store.delete(bad_name)

    def test_native_absolute_name_rejected(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path / "blobs")
        abs_target = str((tmp_path / "outside.bin").resolve())

        with pytest.raises(ValueError, match="must be relative"):
            store.write(abs_target, b"synthetic-bytes")
        with pytest.raises(ValueError, match="must be relative"):
            store.read(abs_target)
        with pytest.raises(ValueError, match="must be relative"):
            store.delete(abs_target)
        assert not (tmp_path / "outside.bin").exists()

    def test_posix_absolute_name_rejected(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path / "blobs")

        with pytest.raises(ValueError):
            store.write("/tmp/escaped.bin", b"synthetic-bytes")
        with pytest.raises(ValueError):
            store.read("/tmp/escaped.bin")
        with pytest.raises(ValueError):
            store.delete("/tmp/escaped.bin")


class TestBlobStoreTraversalSafety:
    """Verify parent traversal escapes are rejected while in-root normalized paths work."""

    @pytest.mark.parametrize(
        "traversal_name",
        [
            "../outside.bin",
            "../../outside.bin",
            "nested/../../outside.bin",
            "a/b/../../../outside.bin",
        ],
    )
    def test_traversal_escaping_root_rejected(self, tmp_path: Path, traversal_name: str) -> None:
        store = _make_store(tmp_path / "blobs")
        outside = tmp_path / "outside.bin"
        outside.write_bytes(b"original-outside")

        with pytest.raises(ValueError, match="escapes the storage root"):
            store.write(traversal_name, b"overwrite-attempt")
        with pytest.raises(ValueError, match="escapes the storage root"):
            store.read(traversal_name)
        with pytest.raises(ValueError, match="escapes the storage root"):
            store.delete(traversal_name)

        assert outside.read_bytes() == b"original-outside"

    def test_normalized_relative_path_inside_root_succeeds(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path / "blobs")
        written = store.write("sub/../valid.bin", b"synthetic-payload")

        assert written == (tmp_path / "blobs" / "valid.bin").resolve()
        assert store.read("valid.bin") == b"synthetic-payload"
        assert store.delete("sub/../valid.bin") is True
        assert not written.exists()


class TestBlobStoreSymlinkedRoots:
    """Verify BlobStore and load_storage_config behavior with symlinked storage roots."""

    def test_valid_symlinked_root_allows_in_root_ops_and_blocks_escape(self, tmp_path: Path) -> None:
        real_root = tmp_path / "real_blobs"
        real_root.mkdir()
        link_root = tmp_path / "link_blobs"
        _create_symlink_or_skip(link_root, real_root, target_is_directory=True)

        store = BlobStore(StorageConfig(storage_path=link_root, protected_paths=frozenset()))
        written = store.write("entry.bin", b"synthetic-blob")

        assert written == (real_root / "entry.bin").resolve()
        assert store.read("entry.bin") == b"synthetic-blob"
        assert store.collect_unreferenced(set()) == [(real_root / "entry.bin").resolve()]

        with pytest.raises(ValueError, match="escapes the storage root"):
            store.write("../escape.bin", b"evil")

        assert store.delete("entry.bin") is True

    def test_load_storage_config_rejects_symlinked_root_pointing_to_protected_dir(
        self, tmp_path: Path
    ) -> None:
        source_root = Path(storage.__file__).resolve().parent
        link_root = tmp_path / "source_alias"
        _create_symlink_or_skip(link_root, source_root, target_is_directory=True)

        with patch.dict(os.environ, {"EVIDENCE_STORAGE_PATH": str(link_root)}, clear=False):
            with pytest.raises(RuntimeError, match="conflicts with protected path"):
                load_storage_config()


class TestBlobStoreProtectedPathAliasing:
    """Verify SQLite database and key-file aliasing is blocked at config and operation layers."""

    def test_load_storage_config_rejects_root_containing_sqlite_db(self, tmp_path: Path) -> None:
        storage_root = tmp_path / "state"
        storage_root.mkdir()
        db_file = storage_root / "nested" / "metadata.db"
        db_file.parent.mkdir()
        db_file.write_bytes(b"sqlite-placeholder")

        env = {
            "EVIDENCE_STORAGE_PATH": str(storage_root),
            "DATABASE_URL": f"sqlite:///{db_file}",
        }
        with patch.dict(os.environ, env, clear=False):
            with pytest.raises(RuntimeError, match="conflicts with protected path"):
                load_storage_config()

    def test_load_storage_config_rejects_root_containing_key_file(self, tmp_path: Path) -> None:
        storage_root = tmp_path / "state"
        storage_root.mkdir()
        key_file = storage_root / "keys" / "master.key"
        key_file.parent.mkdir()
        key_file.write_bytes(b"synthetic-key-bytes")

        env = {
            "EVIDENCE_STORAGE_PATH": str(storage_root),
            "EVIDENCE_STORAGE_KEY_FILE": str(key_file),
        }
        with patch.dict(os.environ, env, clear=False):
            with pytest.raises(RuntimeError, match="conflicts with protected path"):
                load_storage_config()

    def test_blob_operations_reject_sqlite_and_key_file_aliasing(self, tmp_path: Path) -> None:
        storage_root = tmp_path / "blobs"
        storage_root.mkdir()
        db_file = storage_root / "metadata.db"
        key_file = storage_root / "master.key"
        db_file.write_bytes(b"synthetic-db")
        key_file.write_bytes(b"synthetic-key")

        store = BlobStore(
            StorageConfig(
                storage_path=storage_root,
                protected_paths=frozenset({db_file.resolve(), key_file.resolve()}),
            )
        )

        for protected_name in ("metadata.db", "master.key"):
            with pytest.raises(ValueError, match="aliases protected path"):
                store.write(protected_name, b"tampered")
            with pytest.raises(ValueError, match="aliases protected path"):
                store.read(protected_name)
            with pytest.raises(ValueError, match="aliases protected path"):
                store.delete(protected_name)

        assert db_file.read_bytes() == b"synthetic-db"
        assert key_file.read_bytes() == b"synthetic-key"

    def test_assert_safe_destination_rejects_parent_of_sqlite_and_key_file(
        self, tmp_path: Path
    ) -> None:
        protected_dir = tmp_path / "protected"
        db_file = protected_dir / "app.db"
        key_file = protected_dir / "app.key"
        protected = frozenset({db_file.resolve(), key_file.resolve()})

        with pytest.raises(ValueError, match="parent of a protected path"):
            assert_safe_destination(protected_dir, protected)


class TestBlobStoreSubpathCollection:
    """Verify collect_unreferenced walks permitted sub-paths without following symlinks."""

    def test_collect_unreferenced_includes_subpath_blobs(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path / "blobs")
        root_keep = store.write("keep.bin", b"root-keep")
        root_orphan = store.write("orphan.bin", b"root-orphan")
        sub_keep = store.write("tenant-a/keep.bin", b"sub-keep")
        sub_orphan = store.write("tenant-a/orphan.bin", b"sub-orphan")
        nested_orphan = store.write("tenant-b/2026/orphan.bin", b"nested-orphan")

        unreferenced = store.collect_unreferenced({"keep.bin", "tenant-a/keep.bin"})

        assert unreferenced == sorted([root_orphan, sub_orphan, nested_orphan])
        assert root_keep not in unreferenced
        assert sub_keep not in unreferenced

    def test_collect_unreferenced_normalizes_backslash_references(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path / "blobs")
        store.write("sub/referenced.bin", b"keep")
        orphan = store.write("sub/unreferenced.bin", b"drop")

        unreferenced = store.collect_unreferenced({"sub\\referenced.bin"})

        assert unreferenced == [orphan]

    def test_collect_unreferenced_never_follows_symlinked_dir_outside_root(
        self, tmp_path: Path
    ) -> None:
        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()
        outside_file = outside_dir / "secret.bin"
        outside_file.write_bytes(b"synthetic-outside")

        root = tmp_path / "blobs"
        store = _make_store(root)
        in_root = store.write("sub/local.bin", b"synthetic-local")

        _create_symlink_or_skip(root / "escape_dir", outside_dir, target_is_directory=True)

        unreferenced = store.collect_unreferenced(set())

        assert unreferenced == [in_root]
        assert outside_file.resolve() not in unreferenced

    def test_collect_unreferenced_never_follows_symlinked_file_outside_root(
        self, tmp_path: Path
    ) -> None:
        outside_file = tmp_path / "outside_secret.bin"
        outside_file.write_bytes(b"synthetic-outside")

        root = tmp_path / "blobs"
        store = _make_store(root)
        in_root = store.write("sub/local.bin", b"synthetic-local")

        _create_symlink_or_skip(root / "escape.bin", outside_file)
        _create_symlink_or_skip(root / "sub" / "nested_escape.bin", outside_file)

        unreferenced = store.collect_unreferenced(set())

        assert unreferenced == [in_root]
        assert outside_file.resolve() not in unreferenced

    def test_collect_unreferenced_skips_symlink_flagged_entries(self, tmp_path: Path) -> None:
        """Exercise symlink guards even on hosts where OS symlink creation is restricted."""
        root = tmp_path / "blobs"
        store = _make_store(root)
        real_blob = store.write("sub/real.bin", b"real")
        flagged_file = store.write("sub/link.bin", b"flagged-file")
        store.write("linked_dir/inside.bin", b"inside-linked-dir")
        flagged_dir = (root / "linked_dir").resolve()

        original_is_symlink = Path.is_symlink

        def fake_is_symlink(path: Path) -> bool:
            resolved = path.resolve()
            if resolved in {flagged_file, flagged_dir}:
                return True
            return original_is_symlink(path)

        with patch.object(Path, "is_symlink", fake_is_symlink):
            unreferenced = store.collect_unreferenced(set())

        assert unreferenced == [real_blob]


