"""Focused coverage for upload cancellation and admission release."""

from __future__ import annotations

import io
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from admission import AdmissionController, AdmissionState
from streaming_upload import (
    ResumableUploadSessionStore,
    SessionAuthError,
    SessionNotFoundError,
    UploadCancelledError,
    UploadSessionRegistry,
    UploadState,
    hash_stream_to_path,
)


class _CancellingStream:
    def __init__(self, cancellation, payload: bytes):
        self.cancellation = cancellation
        self.payload = payload
        self.position = 0
        self.cancelled = False

    def read(self, size=-1):
        if self.cancelled:
            return b""
        end = min(self.position + size, len(self.payload))
        chunk = self.payload[self.position:end]
        self.position = end
        if self.cancellation.state is not UploadState.CANCELLED:
            self.cancellation.cancel()
            self.cancelled = True
        return chunk


class AdmissionCancellationTest(unittest.TestCase):
    def test_queued_cancellation_releases_capacity(self):
        controller = AdmissionController(
            max_concurrent=1,
            max_queue=1,
            max_per_identity=4,
            timeout_seconds=1.0,
        )
        self.assertTrue(controller.acquire("holder")[0])
        ticket = controller.create_ticket("queued")
        result = {}

        def queued_acquire():
            result["outcome"] = controller.acquire_ticket("queued", ticket=ticket)

        worker = threading.Thread(target=queued_acquire)
        worker.start()
        time.sleep(0.05)

        self.assertTrue(controller.cancel(ticket.id))
        worker.join(timeout=1.0)

        self.assertFalse(worker.is_alive())
        self.assertEqual(result["outcome"][:2], (False, "cancelled"))
        self.assertEqual(ticket.state, AdmissionState.CANCELLED)

        controller.release("holder")
        self.assertTrue(controller.acquire("after")[0])

    def test_active_cancellation_completes_on_release(self):
        controller = AdmissionController(
            max_concurrent=1,
            max_queue=0,
            max_per_identity=2,
            timeout_seconds=0.1,
        )
        ticket = controller.create_ticket("active")
        outcome = controller.acquire_ticket("active", ticket=ticket)
        self.assertEqual(outcome[:2], (True, "ok"))

        self.assertTrue(controller.cancel(ticket.id))
        self.assertEqual(ticket.state, AdmissionState.CANCELLING)

        controller.release("active")
        self.assertEqual(ticket.state, AdmissionState.CANCELLED)
        self.assertTrue(controller.acquire("after")[0])

    def test_cancel_unknown_ticket_is_false(self):
        controller = AdmissionController(1, 0, 1, 0.1)
        self.assertFalse(controller.cancel("missing"))


class UploadCancellationTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        self.registry = UploadSessionRegistry()

    def test_temp_files_remain_until_active_writer_stops(self):
        session_dir = self.root / "session"
        session_dir.mkdir()
        blob = session_dir / "chunk-0"
        blob.write_bytes(b"partial")
        session = self.registry.create("session-1", session_dir)

        with session.writer():
            self.assertTrue(session.cancel())
            self.assertEqual(session.state, UploadState.CANCELLED)
            self.assertTrue(blob.exists())

        self.assertFalse(blob.exists())
        self.assertFalse(session_dir.exists())
        self.assertTrue(session.cleanup_done)

    def test_cancel_without_writer_cleans_immediately(self):
        session_dir = self.root / "session"
        session_dir.mkdir()
        (session_dir / "chunk-0").write_bytes(b"partial")
        session = self.registry.create("session-2", session_dir)

        self.registry.cancel("session-2")

        self.assertFalse(session_dir.exists())
        self.assertEqual(session.state, UploadState.CANCELLED)

    def test_cancel_terminal_session_is_refused(self):
        session = self.registry.create("session-3", self.root / "session")
        self.assertTrue(session.cancel())
        self.assertFalse(self.registry.cancel("session-3"))
        self.assertIsNone(self.registry.cancel("missing"))

    def test_streaming_checks_cancellation_before_next_chunk(self):
        session_dir = self.root / "session"
        session_dir.mkdir()
        session = self.registry.create("session-4", session_dir)
        source = _CancellingStream(session, b"x" * 128)
        destination = session_dir / "chunk-0"

        with self.assertRaises(UploadCancelledError):
            with session.writer():
                hash_stream_to_path(
                    source,
                    destination,
                    chunk_size=64,
                    max_size=1024,
                    temp_dir=session_dir,
                    cancellation=session,
                )

        self.assertFalse(destination.exists())
        self.assertEqual(session.state, UploadState.CANCELLED)


class StoreCancellationTest(unittest.TestCase):
    """Cancellation on HEAD's authenticated, encrypted upload_session_store."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = ResumableUploadSessionStore(self._tmp.name, master_key=b"k" * 32)
        self.session, self.token = self.store.create_session(owner="alice")

    def _session_dir(self):
        return Path(self._tmp.name) / f"harpocrates-session-{self.session.session_id}"

    def test_cancel_requires_session_token_and_owner(self):
        sid = self.session.session_id
        with self.assertRaises(SessionAuthError):
            self.store.cancel_session(sid)
        with self.assertRaises(SessionAuthError):
            self.store.cancel_session(sid, session_token=self.token, owner="mallory")
        self.assertTrue(self._session_dir().exists())

    def test_cancel_releases_active_chunk_ticket_exactly_once(self):
        sid = self.session.session_id
        controller = AdmissionController(1, 0, 2, 0.1)
        ok, _reason, ticket = controller.acquire_ticket("client")
        self.assertTrue(ok)
        store, token = self.store, self.token

        class _CancelMidStream:
            calls = 0

            def read(self, size=-1):
                _CancelMidStream.calls += 1
                if _CancelMidStream.calls == 1:
                    store.cancel_session(sid, session_token=token, admission_controller=controller)
                    return b"x" * 8
                return b""

        with self.assertRaises(UploadCancelledError):
            self.store.write_chunk(
                sid, 0, _CancelMidStream(), session_token=self.token, admission_ticket_id=ticket.id
            )
        self.assertEqual(ticket.state, AdmissionState.CANCELLING)
        # The request that owns the ticket releases it; a second release is a no-op.
        self.assertTrue(controller.release_ticket(ticket.id))
        self.assertFalse(controller.release_ticket(ticket.id))
        self.assertEqual(ticket.state, AdmissionState.CANCELLED)
        self.assertTrue(controller.acquire("after")[0])
        self.assertFalse(controller.acquire("other")[0])  # only one slot existed

        self.assertFalse(self._session_dir().exists())
        with self.assertRaises(SessionNotFoundError):
            self.store.write_chunk(sid, 0, io.BytesIO(b"late"), session_token=self.token)

    def test_completed_session_cannot_be_cancelled(self):
        sid = self.session.session_id
        handle = self.store.cancellation_handle(sid)
        handle.complete()
        with self.assertRaises(Exception) as ctx:
            self.store.cancel_session(sid, session_token=self.token)
        self.assertEqual(getattr(ctx.exception, "code", None), "UPLOAD_NOT_CANCELLABLE")


class CancelEndpointTest(unittest.TestCase):
    def setUp(self):
        env = {"RATELIMIT_ENABLED": "false", "DATABASE_URL": "", "NOIR_WORKER_ENABLED": "false"}
        with patch.dict(os.environ, env):
            from app import create_app

            self.client = create_app().test_client()

    def test_cancel_endpoint_enforces_session_auth(self):
        created = self.client.post("/api/stego/upload-session", json={"owner": "alice"}).get_json()
        url = f"/api/stego/upload-session/{created['sessionId']}/cancel"

        denied = self.client.post(url)
        self.assertEqual(denied.status_code, 401)
        self.assertEqual(denied.get_json()["error"]["code"], "SESSION_UNAUTHORIZED")

        headers = {"Authorization": f"Bearer {created['sessionToken']}", "X-Upload-Owner": "alice"}
        ok = self.client.post(url, headers=headers)
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()["state"], "cancelled")

        self.assertEqual(self.client.post(url, headers=headers).status_code, 404)
        missing = self.client.post("/api/stego/upload-session/does-not-exist/cancel")
        self.assertEqual(missing.status_code, 404)


if __name__ == "__main__":
    unittest.main()
