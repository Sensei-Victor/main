"""Focused automated coverage for upload session expiry, active worker safety,
and operator retention preview on the encrypted ResumableUploadSessionStore.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from errors import GONE
from streaming_upload import (
    SESSION_PREFIX,
    ResumableUploadSessionStore,
    SessionAuthError,
    SessionExpiredError,
    get_session_info,
    is_session_expired,
    preview_upload_session_retention,
    purge_expired_upload_sessions,
)

TTL = 3600.0


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


class TestUploadSessionRetention(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="harpocrates-test-retention-")
        self.store = ResumableUploadSessionStore(
            self.temp_dir, master_key=b"k" * 32, session_ttl_seconds=TTL
        )

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _create_fake_session(
        self,
        session_id: str,
        *,
        age_seconds: float = 0.0,
        now: float | None = None,
        chunks: list[bytes] | None = None,
        with_manifest: bool = True,
    ) -> Path:
        s_dir = Path(self.temp_dir) / f"{SESSION_PREFIX}{session_id}"
        s_dir.mkdir(parents=True, exist_ok=True)
        stamp = (now if now is not None else time.time()) - age_seconds
        if with_manifest:
            (s_dir / "manifest.json").write_text(
                json.dumps({"session_id": session_id, "created_at": _iso(stamp), "updated_at": _iso(stamp)}),
                encoding="utf-8",
            )
        for idx, content in enumerate(chunks or []):
            chunk_file = s_dir / f"chunk-{idx}.enc"
            chunk_file.write_bytes(content)
            os.utime(str(chunk_file), (stamp, stamp))
        os.utime(str(s_dir), (stamp, stamp))
        return s_dir

    def _age_store_session(self, session_id: str, age_seconds: float) -> Path:
        s_dir = Path(self.temp_dir) / f"{SESSION_PREFIX}{session_id}"
        manifest_path = s_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        stamp = _iso(time.time() - age_seconds)
        manifest["created_at"] = stamp
        manifest["updated_at"] = stamp
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        return s_dir

    def test_session_creation_records_timestamps(self):
        session, _token = self.store.create_session()
        s_dir = Path(self.temp_dir) / f"{SESSION_PREFIX}{session.session_id}"
        info = get_session_info(s_dir)
        self.assertEqual(info["session_id"], session.session_id)
        self.assertAlmostEqual(info["created_at"], time.time(), delta=5.0)
        self.assertAlmostEqual(info["updated_at"], time.time(), delta=5.0)

    def test_session_is_expired_respects_ttl_and_boundaries(self):
        now = 100000.0
        s1 = self._create_fake_session("s1", age_seconds=100.0, now=now)
        self.assertFalse(is_session_expired(s1, ttl_seconds=TTL, now=now))
        s2 = self._create_fake_session("s2", age_seconds=3600.0, now=now)
        self.assertTrue(is_session_expired(s2, ttl_seconds=TTL, now=now))
        s3 = self._create_fake_session("s3", age_seconds=3599.0, now=now)
        self.assertFalse(is_session_expired(s3, ttl_seconds=TTL, now=now))
        s4 = self._create_fake_session("s4", age_seconds=7200.0, now=now)
        self.assertTrue(is_session_expired(s4, ttl_seconds=TTL, now=now))
        self.assertFalse(is_session_expired(s4, ttl_seconds=0, now=now))  # 0 disables expiry

    def test_chunk_write_updates_activity(self):
        session, _ = self.store.create_session()
        s_dir = self._age_store_session(session.session_id, 500.0)
        old_info = get_session_info(s_dir)
        self.store.write_chunk(session.session_id, 0, io.BytesIO(b"data"))
        new_info = get_session_info(s_dir)
        self.assertGreater(new_info["updated_at"], old_info["updated_at"])
        self.assertEqual(new_info["created_at"], old_info["created_at"])

    def test_preview_lists_expired_sessions_and_bounded_reclaimable_storage(self):
        s1 = self._create_fake_session("sess-exp-1", age_seconds=5000.0, chunks=[b"x" * 100, b"x" * 100])
        s2 = self._create_fake_session("sess-exp-2", age_seconds=4000.0, chunks=[b"y" * 500])
        self._create_fake_session("sess-fresh", age_seconds=10.0, chunks=[b"z" * 1000])
        s1_bytes = get_session_info(s1)["reclaimable_bytes"]
        s2_bytes = get_session_info(s2)["reclaimable_bytes"]

        preview = preview_upload_session_retention(temp_dir=self.temp_dir, ttl_seconds=TTL)

        self.assertEqual(preview.expired_count, 2)
        self.assertEqual(preview.reclaimable_bytes, s1_bytes + s2_bytes)
        self.assertEqual(preview.active_skipped_count, 0)
        self.assertEqual(preview.total_scanned, 3)
        self.assertEqual({s["session_id"] for s in preview.expired_sessions}, {"sess-exp-1", "sess-exp-2"})
        s1_rec = next(s for s in preview.expired_sessions if s["session_id"] == "sess-exp-1")
        self.assertEqual(s1_rec["chunk_count"], 2)
        self.assertGreaterEqual(s1_rec["age_seconds"], 5000.0)
        # Preview is read-only.
        self.assertTrue(s1.exists() and s2.exists())

    def test_preview_never_exposes_session_secrets(self):
        session, token = self.store.create_session(owner="alice-secret-owner")
        self.store.write_chunk(session.session_id, 0, io.BytesIO(b"payload"), session_token=token)
        self._age_store_session(session.session_id, 5000.0)

        preview = preview_upload_session_retention(store=self.store)
        self.assertEqual(preview.expired_count, 1)
        dumped = json.dumps(preview.expired_sessions)
        for secret in (token, session.token_digest, session.wrapped_dek_b64, "alice-secret-owner"):
            self.assertNotIn(secret, dumped)

    def test_sweep_never_deletes_session_with_active_writer(self):
        session, _ = self.store.create_session()
        sid = session.session_id
        s_dir = self._age_store_session(sid, 5000.0)
        idle = self._create_fake_session("sess-idle", age_seconds=5000.0, chunks=[b"c" * 10])
        handle = self.store.cancellation_handle(sid)

        with handle.writer("ticket-1"):
            for kwargs in ({"store": self.store}, {"temp_dir": self.temp_dir}):
                # In-process (handle) and out-of-process (marker file) views agree.
                preview = preview_upload_session_retention(ttl_seconds=TTL, **kwargs)
                self.assertEqual([s["session_id"] for s in preview.expired_sessions], ["sess-idle"])
                self.assertEqual(preview.active_skipped_count, 1)

            purged, _bytes, skipped = purge_expired_upload_sessions(store=self.store)
            self.assertEqual((purged, skipped), (1, 1))
            self.assertFalse(idle.exists())
            self.assertTrue((s_dir / "manifest.json").exists())
            # Expiring directly is refused while the writer is active.
            self.assertFalse(self.store.expire_session(sid))
            self.assertTrue(s_dir.exists())

        purged, _bytes, skipped = purge_expired_upload_sessions(store=self.store)
        self.assertEqual((purged, skipped), (1, 0))
        self.assertFalse(s_dir.exists())
        # Expiry also evicts the in-memory cancellation handle.
        self.assertIsNone(self.store.active_handle(sid))

    def test_stale_writer_marker_from_crashed_process_does_not_block_purge(self):
        s_dir = self._create_fake_session("sess-crashed", age_seconds=9000.0)
        marker = s_dir / ".writer-999-dead"
        marker.touch()
        old = time.time() - 2 * TTL
        os.utime(str(marker), (old, old))
        purged, _bytes, skipped = purge_expired_upload_sessions(temp_dir=self.temp_dir, ttl_seconds=TTL)
        self.assertEqual((purged, skipped), (1, 0))
        self.assertFalse(s_dir.exists())

    def test_expired_session_is_gone_after_auth_and_cleaned_up(self):
        session, token = self.store.create_session(owner="alice")
        sid = session.session_id
        s_dir = self._age_store_session(sid, 5000.0)

        # Unauthenticated callers learn nothing about expiry.
        with self.assertRaises(SessionAuthError):
            self.store.get_progress(sid)
        self.assertTrue(s_dir.exists())

        with self.assertRaises(SessionExpiredError) as ctx:
            self.store.write_chunk(sid, 0, io.BytesIO(b"late"), session_token=token)
        self.assertEqual(ctx.exception.code, GONE)
        self.assertEqual(ctx.exception.status_code, 410)
        self.assertFalse(s_dir.exists())
        self.assertIsNone(self.store.active_handle(sid))

    def test_scan_limit_is_bounded(self):
        for i in range(10):
            self._create_fake_session(f"sess-{i:02d}", age_seconds=5000.0, chunks=[b"data"])
        preview = preview_upload_session_retention(temp_dir=self.temp_dir, ttl_seconds=TTL, limit=4)
        self.assertEqual(preview.total_scanned, 4)
        self.assertEqual(len(preview.expired_sessions), 4)
        self.assertEqual(preview.limit, 4)

    def test_session_without_manifest_uses_directory_mtime(self):
        s_legacy = self._create_fake_session(
            "sess-legacy", age_seconds=6000.0, chunks=[b"legacy_chunk"], with_manifest=False
        )
        info = get_session_info(s_legacy)
        self.assertEqual(info["session_id"], "sess-legacy")
        self.assertEqual(info["chunk_count"], 1)
        self.assertGreaterEqual(info["age_seconds"], 5000.0)
        preview = preview_upload_session_retention(temp_dir=self.temp_dir, ttl_seconds=TTL)
        self.assertEqual([s["session_id"] for s in preview.expired_sessions], ["sess-legacy"])

    def test_corrupted_manifest_handled_gracefully(self):
        s_corrupted = self._create_fake_session("sess-corrupt", age_seconds=6000.0)
        (s_corrupted / "manifest.json").write_text("NOT_VALID_JSON{{{", encoding="utf-8")
        info = get_session_info(s_corrupted)
        self.assertEqual(info["session_id"], "sess-corrupt")
        self.assertTrue(is_session_expired(s_corrupted, ttl_seconds=TTL))


class TestUploadSessionApiExpiry(unittest.TestCase):
    def setUp(self):
        env = {
            "UPLOAD_SESSION_TTL_SECONDS": "1",
            "RATELIMIT_ENABLED": "false",
            "DATABASE_URL": "",
            "NOIR_WORKER_ENABLED": "false",
        }
        with patch.dict(os.environ, env):
            from app import create_app

            self.app = create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def _assert_gone(self, res):
        self.assertEqual(res.status_code, 410)
        body = res.get_json()
        self.assertFalse(body["ok"])
        self.assertEqual(body["error"]["code"], GONE)
        self.assertIn("expired", body["error"]["message"])

    def test_upload_chunk_on_expired_session_returns_410_gone(self):
        res = self.client.post("/api/stego/upload-session")
        self.assertEqual(res.status_code, 200)
        session_id = res.get_json()["sessionId"]
        time.sleep(1.1)
        self._assert_gone(self.client.put(
            f"/api/stego/upload-session/{session_id}/chunk/0",
            data={"chunk": (io.BytesIO(b"sample-chunk-data"), "chunk.bin")},
            content_type="multipart/form-data",
        ))

    def test_commit_on_expired_session_returns_410_gone(self):
        res = self.client.post("/api/stego/upload-session")
        self.assertEqual(res.status_code, 200)
        session_id = res.get_json()["sessionId"]
        time.sleep(1.1)
        self._assert_gone(self.client.post(
            f"/api/stego/upload-session/{session_id}/commit",
            data={"metadata": "{}"},
            content_type="multipart/form-data",
        ))


if __name__ == "__main__":
    unittest.main()
