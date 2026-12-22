"""Focused coverage for aggregate proof endpoint protections (#1717).

Covers the configurable per-client rate limit, admission control and
idempotency scope applied to ``POST /api/noir/silent-witness/aggregate``,
mirroring the Silent Witness route, plus the failure/boundary cases.
"""

from __future__ import annotations

import contextlib
import importlib
import json
import os
import unittest
from unittest.mock import patch

import idempotency as idem_mod
from admission import AdmissionController


@contextlib.contextmanager
def _client(extra: dict[str, str] | None = None):
    """Reload the app module under *extra* env vars and yield a test client."""
    values = {
        "RATELIMIT_ENABLED": "false",
        "RATELIMIT_STORAGE_URI": "memory://",
        "DATABASE_URL": "",
        "NOIR_WORKER_ENABLED": "true",
        "TRUSTED_PROXIES": "",
        **(extra or {}),
    }
    saved = {key: os.environ.get(key) for key in values}
    os.environ.update(values)
    try:
        import app as app_module

        importlib.reload(app_module)
        app_module.app.config["TESTING"] = True
        yield app_module, app_module.app.test_client()
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _payload():
    return {
        "videoHashes": ["aa" * 32, "bb" * 32],
        "credentialSecret": "12345678901234567890",
        "nullifierSecret": "98765432109876543210",
    }


def _post(client, payload=None):
    return client.post(
        "/api/noir/silent-witness/aggregate",
        data=json.dumps(payload or _payload()),
        content_type="application/json",
    )


class AggregateRateLimitTest(unittest.TestCase):
    def test_burst_is_throttled_after_configured_limit(self):
        with _client(
            {"RATELIMIT_ENABLED": "true", "RATELIMIT_AGGREGATE_PROOF": "2 per minute"}
        ) as (_, client):
            for _ in range(2):
                resp = _post(client)
                self.assertNotEqual(resp.status_code, 429)
            throttled = _post(client)
        self.assertEqual(throttled.status_code, 429)
        self.assertEqual(throttled.get_json()["error"]["code"], "RATE_LIMITED")
        self.assertIn("Retry-After", throttled.headers)

    def test_default_limit_setting_is_loaded(self):
        with _client() as (app_module, _):
            self.assertEqual(
                app_module.load_config().ratelimit_aggregate_proof,
                "10 per minute",
            )


class AggregateAdmissionTest(unittest.TestCase):
    def test_identity_quota_rejection_returns_429(self):
        with _client() as (_, client):
            with patch.object(
                AdmissionController,
                "acquire_ticket",
                return_value=(False, "identity_limit", None),
            ):
                resp = _post(client)
        self.assertEqual(resp.status_code, 429)
        self.assertEqual(
            resp.get_json()["error"]["code"], "ADMISSION_IDENTITY_QUOTA"
        )

    def test_queue_saturation_rejection_returns_503(self):
        with _client() as (_, client):
            with patch.object(
                AdmissionController,
                "acquire_ticket",
                return_value=(False, "queue_full", None),
            ):
                resp = _post(client)
        self.assertEqual(resp.status_code, 503)
        self.assertEqual(
            resp.get_json()["error"]["code"], "ADMISSION_QUEUE_SATURATION"
        )


class AggregateIdempotencyTest(unittest.TestCase):
    def _run_with_store(self, store, calls, proof=None, error=None):
        """Exercise the route with a fake idempotency store."""

        def fake_generate(video_hashes, credential_secret, nullifier_secret):
            calls.append((video_hashes, credential_secret, nullifier_secret))
            if error is not None:
                raise error
            return proof if proof is not None else {"proof": "aggregate-ok"}

        def fake_get(digest, request_type):
            return store.get((digest, request_type))

        next_id = [1]

        def fake_create(digest, request_type, expires_at=None):
            key = (digest, request_type)
            existing = store.get(key)
            if existing is not None:
                return existing["id"], existing["status"]
            record_id = next_id[0]
            next_id[0] += 1
            store[key] = {"id": record_id, "status": "PENDING"}
            return record_id, "PENDING"

        def fake_store_response(record_id, payload):
            for record in store.values():
                if record["id"] == record_id:
                    record["status"] = "COMPLETED"
                    record["response_payload"] = payload
                    return
            raise AssertionError("record not found")

        def fake_clear(record_id):
            for key, record in list(store.items()):
                if record["id"] == record_id:
                    del store[key]

        with patch.object(idem_mod, "_db_available", return_value=True), patch.object(
            idem_mod, "get_idempotency_record", side_effect=fake_get
        ), patch.object(
            idem_mod, "create_idempotency_record", side_effect=fake_create
        ), patch.object(
            idem_mod, "store_response", side_effect=fake_store_response
        ), patch.object(
            idem_mod, "clear_idempotency_record", side_effect=fake_clear
        ):
            with _client() as (app_module, client):
                with patch.object(
                    app_module, "generate_aggregated_proof", side_effect=fake_generate
                ):
                    first = _post(client)
                    second = _post(client)
                    return first, second

    def test_replay_returns_cached_response_without_rerunning_prover(self):
        store: dict = {}
        calls: list = []
        first, second = self._run_with_store(store, calls)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(first.get_json()["proof"], second.get_json()["proof"])
        self.assertEqual(first.get_json()["ok"], True)
        self.assertEqual(len(calls), 1)

        # One scoped record; digest is a hash and raw secrets are not stored.
        [(digest, request_type)] = list(store.keys())
        self.assertEqual(request_type, "silent-witness-aggregate")
        self.assertEqual(len(digest), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in digest))
        payload = _payload()
        for secret in (payload["credentialSecret"], payload["nullifierSecret"]):
            self.assertNotIn(secret, digest)
            self.assertNotIn(secret, json.dumps(store[(digest, request_type)]))

    def test_server_failure_is_not_cached_and_retry_succeeds(self):
        store: dict = {}
        calls: list = []
        first, second = self._run_with_store(
            store, calls, error=RuntimeError("prover unavailable")
        )
        self.assertEqual(first.status_code, 500)
        # Retryable operational failure cleared the PENDING record, so the
        # retry invoked the prover again instead of replaying the failure.
        self.assertEqual(second.status_code, 500)
        self.assertEqual(len(calls), 2)
        self.assertEqual(store, {})


class AggregateErrorEnvelopeTest(unittest.TestCase):
    def test_runtime_error_returns_standard_envelope_without_prover_text(self):
        secret_detail = "barretenberg stderr: secret_key=0xdeadbeef /tmp/prover-123"
        with _client() as (app_module, client):
            with patch.object(
                app_module,
                "generate_aggregated_proof",
                side_effect=RuntimeError(secret_detail),
            ):
                resp = _post(client)
        self.assertEqual(resp.status_code, 500)
        body = resp.get_json()
        self.assertFalse(body["ok"])
        self.assertEqual(body["error"]["code"], "INTERNAL_ERROR")
        self.assertEqual(body["error"]["message"], "Noir aggregate proof generation failed")
        self.assertIn("request_id", body["error"])
        self.assertNotIn(secret_detail, json.dumps(body))
        self.assertNotIn("secret_key", json.dumps(body))
        self.assertNotIn("barretenberg", json.dumps(body))

    def test_value_error_returns_standard_envelope_without_prover_text(self):
        secret_detail = "invalid witness value: 12345678901234567890"
        with _client() as (app_module, client):
            with patch.object(
                app_module,
                "generate_aggregated_proof",
                side_effect=ValueError(secret_detail),
            ):
                resp = _post(client)
        self.assertEqual(resp.status_code, 500)
        body = resp.get_json()
        self.assertFalse(body["ok"])
        self.assertEqual(body["error"]["code"], "INTERNAL_ERROR")
        self.assertEqual(body["error"]["message"], "Noir aggregate proof generation failed")
        self.assertIn("request_id", body["error"])
        self.assertNotIn(secret_detail, json.dumps(body))

    def test_input_validation_errors_remain_specific(self):
        with _client() as (_, client):
            resp = _post(client, {"videoHashes": [], "credentialSecret": "1", "nullifierSecret": "2"})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()["error"], "videoHashes must be a non-empty array")


if __name__ == "__main__":
    unittest.main()
