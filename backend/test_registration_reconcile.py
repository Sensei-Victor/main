"""Focused tests for on-chain registration confirmation reconciliation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import registration_reconcile as rr
from unittest import mock

import pytest

from registration_reconcile import (
    clamp_reconcile_limit,
    process_verify_tx_job,
    reconcile_pending_registrations,
    reconcile_registration,
    build_reconciliation_timeline,
)
from tx_verification import TxVerificationResult, normalize_tx_hash, verify_transaction


VALID_TX = "a" * 64


def test_normalize_tx_hash_accepts_hex_and_0x_prefix():
    assert normalize_tx_hash(VALID_TX) == VALID_TX
    assert normalize_tx_hash("0x" + "B" * 64) == "b" * 64


def test_normalize_tx_hash_rejects_malformed():
    with pytest.raises(ValueError):
        normalize_tx_hash("not-a-hash")
    with pytest.raises(ValueError):
        normalize_tx_hash(123)


def test_clamp_reconcile_limit_bounds():
    assert clamp_reconcile_limit(1) == 1
    assert clamp_reconcile_limit(999) == 50
    with pytest.raises(ValueError):
        clamp_reconcile_limit(0)
    with pytest.raises(ValueError):
        clamp_reconcile_limit("nope")


@mock.patch("tx_verification._latest_ledger", return_value=200)
@mock.patch("tx_verification._fetch_json")
def test_verify_transaction_confirmed_with_depth(mock_fetch, _mock_latest):
    mock_fetch.return_value = (200, {"successful": True, "ledger": 198})
    result = verify_transaction(VALID_TX, min_confirmations=2)
    assert result.status == "confirmed"
    assert result.confirmations == 3


@mock.patch("tx_verification._latest_ledger", return_value=198)
@mock.patch("tx_verification._fetch_json")
def test_verify_transaction_awaits_confirmations(mock_fetch, _mock_latest):
    mock_fetch.return_value = (200, {"successful": True, "ledger": 198})
    result = verify_transaction(VALID_TX, min_confirmations=5)
    assert result.status == "pending"
    assert result.reason == "awaiting_confirmations"
    assert result.confirmations == 1


@mock.patch("tx_verification._fetch_json")
def test_verify_transaction_failed_unsuccessful(mock_fetch):
    mock_fetch.return_value = (200, {"successful": False, "ledger": 10})
    result = verify_transaction(VALID_TX)
    assert result.status == "failed"
    assert result.reason == "tx_unsuccessful"


@mock.patch("tx_verification.horizon_urls", return_value=["https://horizon.test"])
@mock.patch("tx_verification._fetch_json", return_value=(404, None))
def test_verify_transaction_missing(mock_fetch, _urls):
    result = verify_transaction(VALID_TX)
    assert result.status == "missing"


@mock.patch("tx_verification.horizon_urls", return_value=["https://horizon.test"])
@mock.patch("tx_verification._fetch_json", side_effect=RuntimeError("boom"))
def test_verify_transaction_dependency_error(mock_fetch, _urls):
    result = verify_transaction(VALID_TX)
    assert result.status == "error"
    assert result.reason == "horizon_dependency_failure"


@mock.patch("registration_reconcile.update_tx_status")
@mock.patch(
    "registration_reconcile.verify_transaction",
    return_value=TxVerificationResult(status="error", reason="horizon_dependency_failure"),
)
def test_reconcile_outage_preserves_pending_intent(mock_verify, mock_update):
    # An unavailable RPC must not invalidate evidence: the pending intent is
    # kept, no terminal state is written, and a retryable code is returned.
    result = reconcile_registration(VALID_TX, previous_status="pending", min_confirmations=1)
    assert result["status"] == "pending"
    assert result["updated"] is False
    assert result["reason"] == "horizon_dependency_failure"
    assert result["retryable"] is True
    assert result["error"] != "missing"
    mock_update.assert_not_called()


@mock.patch("registration_reconcile.update_tx_status", return_value=True)
@mock.patch(
    "registration_reconcile.verify_transaction",
    return_value=TxVerificationResult(
        status="confirmed",
        confirmations=3,
        ledger=10,
        reason="confirmed",
    ),
)
def test_reconcile_registration_updates_terminal(mock_verify, mock_update):
    result = reconcile_registration(VALID_TX, previous_status="pending", min_confirmations=1)
    assert result["status"] == "confirmed"
    assert result["updated"] is True
    mock_update.assert_called_once_with(VALID_TX, "confirmed", force=False)


@mock.patch("registration_reconcile.update_tx_status")
@mock.patch(
    "registration_reconcile.verify_transaction",
    return_value=TxVerificationResult(status="confirmed", reason="confirmed"),
)
def test_reconcile_skips_already_terminal(mock_verify, mock_update):
    result = reconcile_registration(VALID_TX, previous_status="confirmed")
    assert result["status"] == "confirmed"
    assert result["updated"] is False
    assert result["reason"] == "already_terminal"
    mock_verify.assert_not_called()
    mock_update.assert_not_called()


def test_duplicate_submission_resolves_to_single_authoritative_result():
    # Two concurrent workers observe the same tx hash (duplicate submission).
    # Both reconcile against the same fake chain state; only one terminal
    # update must be recorded and the result must be identical.
    verdict = TxVerificationResult(status="confirmed", confirmations=3, ledger=10, reason="confirmed")
    with mock.patch("registration_reconcile.verify_transaction", return_value=verdict), \
            mock.patch("registration_reconcile.update_tx_status", side_effect=[True, False]) as upd:
        first = reconcile_registration(VALID_TX, previous_status="pending", min_confirmations=1)
        second = reconcile_registration(VALID_TX, previous_status="pending", min_confirmations=1)
    assert first["status"] == second["status"] == "confirmed"
    assert first["updated"] is True
    assert second["updated"] is False
    assert upd.call_count == 2


def test_delayed_indexing_stays_pending_then_confirms():
    # Horizon has not indexed the tx yet (404), then indexes it later.
    with mock.patch("tx_verification.horizon_urls", return_value=["https://horizon.test"]), \
            mock.patch("tx_verification._fetch_json", side_effect=[(404, None), (200, {"successful": True, "ledger": 50})]), \
            mock.patch("tx_verification._latest_ledger", return_value=60):
        first = verify_transaction(VALID_TX, min_confirmations=1)
        second = verify_transaction(VALID_TX, min_confirmations=1)
    assert first.status == "missing"
    assert second.status == "confirmed"


def test_replaced_worker_does_not_regress_terminal_state():
    # A replacement worker sees a previously confirmed row and must not
    # re-verify or overwrite the authoritative result.
    with mock.patch("registration_reconcile.verify_transaction") as verify, \
            mock.patch("registration_reconcile.update_tx_status") as upd:
        result = reconcile_registration(VALID_TX, previous_status="confirmed")
    assert result["status"] == "confirmed"
    assert result["updated"] is False
    verify.assert_not_called()
    upd.assert_not_called()


def test_reconcile_malformed_hash_is_stable():
    result = reconcile_registration("bad")
    assert result["status"] == "failed"
    assert result["error"] == "malformed_tx_hash"
    assert result["updated"] is False


def test_timeline_distinguishes_submitted_confirmed_rejected_unknown():
    observations = [
        {"at": 1, "status": "pending", "reason": "submitted"},
        {"at": 2, "status": "confirmed", "reason": "confirmed"},
        {"at": 3, "status": "failed", "reason": "tx_unsuccessful"},
        {"at": 4, "status": "error", "reason": "horizon_dependency_failure"},
    ]
    timeline = build_reconciliation_timeline(observations, limit=10)
    kinds = [t["outcome"] for t in timeline["observations"]]
    assert kinds == ["submitted", "confirmed", "rejected", "unknown"]
    assert len(timeline["observations"]) == 4


def test_timeline_is_bounded():
    observations = [{"at": i, "status": "pending", "reason": "submitted"} for i in range(100)]
    timeline = build_reconciliation_timeline(observations, limit=5)
    assert len(timeline["observations"]) == 5
    assert timeline["truncated"] is True


@mock.patch(
    "registration_reconcile.list_pending_registration_txs",
    return_value=[
        {"id": 1, "proof_id": "p" * 64, "tx_hash": VALID_TX, "tx_status": "pending"},
        {"id": 2, "proof_id": "q" * 64, "tx_hash": "b" * 64, "tx_status": "pending"},
    ],
)
@mock.patch(
    "registration_reconcile.reconcile_registration",
    side_effect=[
        {"status": "confirmed", "updated": True},
        {"status": "missing", "updated": True},
    ],
)
def test_reconcile_pending_batch_summary(mock_one, mock_list):
    report = reconcile_pending_registrations(limit=10, min_confirmations=1)
    assert report["ok"] is True
    assert report["summary"]["scanned"] == 2
    assert report["summary"]["confirmed"] == 1
    assert report["summary"]["missing"] == 1
    assert report["summary"]["updated"] == 2


@mock.patch(
    "registration_reconcile.reconcile_registration",
    return_value={"status": "pending", "reason": "awaiting_confirmations", "updated": False},
)
def test_process_verify_tx_job_success(mock_reconcile):
    out = process_verify_tx_job({"tx_hash": VALID_TX, "proof_id": "p" * 64})
    assert out["status"] == "pending"
    assert out["reason"] == "awaiting_confirmations"
    assert out["updated"] is False
    mock_reconcile.assert_called_once()


@mock.patch(
    "registration_reconcile.reconcile_registration",
    return_value={"status": "error", "reason": "horizon_dependency_failure"},
)
def test_process_verify_tx_job_raises_on_dependency_failure(mock_reconcile):
    with pytest.raises(RuntimeError):
        process_verify_tx_job({"txHash": VALID_TX})


@mock.patch(
    "registration_reconcile.list_pending_registration_txs",
    return_value=[
        {"id": 1, "proof_id": "p" * 64, "tx_hash": VALID_TX, "tx_status": "pending"},
    ],
)
@mock.patch(
    "registration_reconcile.reconcile_registration",
    return_value={"status": "pending", "reason": "horizon_dependency_failure", "retryable": True, "updated": False},
)
def test_reconcile_pending_batch_counts_outage_as_retryable(mock_one, mock_list):
    report = reconcile_pending_registrations(limit=10, min_confirmations=1)
    assert report["summary"]["missing"] == 0
    assert report["summary"]["updated"] == 0
    assert report["summary"]["retryable"] == 1


# --- Network-bound registration reconciliation checkpoints (#1600) ---

RELEASE_ID = "harpocrates-1.0.0"
NETWORK = "testnet"
PASSPHRASE = "Test SDF Network ; September 2015"
OTHER_PASSPHRASE = "Public Global Stellar Network ; September 2015"


class CheckpointPersistenceTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name)
        self.deployment = rr.DeploymentIdentity(
            release_id=RELEASE_ID,
            network=NETWORK,
            network_passphrase=PASSPHRASE,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _store(self, deployment: rr.DeploymentIdentity | None = None) -> rr.CheckpointStore:
        return rr.CheckpointStore(self.state_dir, deployment or self.deployment)

    def _raw(self) -> dict:
        return json.loads(self._store().path.read_text(encoding="utf-8"))

    def test_records_last_trusted_ledger_and_network_identity(self) -> None:
        store = self._store()
        self.assertIsNone(store.load())

        checkpoint = store.record(1_250, updated_at="2026-01-01T00:00:00Z")
        reloaded = self._store().load()

        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded.last_trusted_ledger, 1_250)
        self.assertEqual(reloaded.network, NETWORK)
        self.assertEqual(reloaded.network_passphrase, PASSPHRASE)
        self.assertEqual(reloaded.network_identity, checkpoint.network_identity)
        self.assertEqual(reloaded.deployment_fingerprint, self.deployment.fingerprint)
        self.assertEqual(reloaded.updated_at, "2026-01-01T00:00:00Z")
        self.assertEqual(self._raw()["lastTrustedLedger"], 1_250)

    def test_refuses_checkpoint_from_different_release(self) -> None:
        self._store().record(500)
        other = rr.DeploymentIdentity("other-release", NETWORK, PASSPHRASE)

        with self.assertRaises(rr.DeploymentMismatchError):
            self._store(other).load()
        with self.assertRaises(rr.DeploymentMismatchError):
            self._store(other).record(900)

        self.assertEqual(self._store().load().last_trusted_ledger, 500)

    def test_refuses_checkpoint_from_different_network_identity(self) -> None:
        self._store().record(500)
        other = rr.DeploymentIdentity(RELEASE_ID, "mainnet", OTHER_PASSPHRASE)

        with self.assertRaises(rr.NetworkMismatchError):
            self._store(other).load()
        with self.assertRaises(rr.NetworkMismatchError):
            self._store(other).record(900)

        self.assertEqual(self._store().load().last_trusted_ledger, 500)

    def test_rejects_ledger_rollback_but_allows_forward_progress(self) -> None:
        store = self._store()
        first = store.record(200)
        repeated = store.record(200)
        self.assertEqual(first, repeated)

        with self.assertRaises(rr.LedgerRollbackError):
            store.record(199)
        self.assertEqual(store.load().last_trusted_ledger, 200)

        advanced = store.record(201)
        self.assertEqual(advanced.last_trusted_ledger, 201)

    def test_rejects_invalid_ledger_boundary(self) -> None:
        with self.assertRaises(rr.CheckpointError):
            self._store().record(0)
        with self.assertRaises(rr.CheckpointError):
            self._store().record(True)
        self.assertIsNone(self._store().load())

    def test_rejects_tampered_checkpoint(self) -> None:
        store = self._store()
        store.record(300)
        payload = self._raw()
        payload["networkPassphrase"] = OTHER_PASSPHRASE
        store.path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaises(rr.CheckpointError):
            store.load()


class ReconcileTransportTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name)
        self.deployment = rr.DeploymentIdentity(
            release_id=RELEASE_ID,
            network=NETWORK,
            network_passphrase=PASSPHRASE,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _observation(self, **overrides):
        observation = {
            "ledger": 900,
            "network": NETWORK,
            "networkPassphrase": PASSPHRASE,
            "releaseId": RELEASE_ID,
        }
        observation.update(overrides)
        return observation

    def test_reconciles_observation_from_fake_transport(self) -> None:
        store = rr.CheckpointStore(self.state_dir, self.deployment)
        result = rr.reconcile_registration(store, lambda deployment: self._observation())

        self.assertEqual(result.last_trusted_ledger, 900)
        self.assertEqual(store.load().last_trusted_ledger, 900)

    def test_rejects_transport_from_different_network(self) -> None:
        store = rr.CheckpointStore(self.state_dir, self.deployment)
        observation = self._observation(networkPassphrase=OTHER_PASSPHRASE)

        with self.assertRaises(rr.NetworkMismatchError):
            rr.reconcile_registration(store, lambda deployment: observation)
        self.assertIsNone(store.load())


class RepairPreviewTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name)
        self.deployment = rr.DeploymentIdentity(
            release_id=RELEASE_ID,
            network=NETWORK,
            network_passphrase=PASSPHRASE,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_preview_proposes_update_from_chain_evidence_without_writing(self) -> None:
        rows = [{"id": 1, "tx_hash": "a" * 64, "tx_status": "pending", "revision": 3}]
        lookups: list[str] = []

        def lookup(tx_hash: str) -> rr.ChainEvidence:
            lookups.append(tx_hash)
            return rr.ChainEvidence(tx_hash=tx_hash, status="confirmed", ledger=150)

        preview = rr.preview_registration_repairs(rows, lookup).to_dict()

        self.assertEqual(lookups, ["a" * 64])
        self.assertEqual(preview["writesPlanned"], 1)
        item = preview["items"][0]
        self.assertEqual(item["proposedStatus"], "confirmed")
        self.assertEqual(item["expectedRevision"], 3)
        self.assertEqual(item["txHashPrefix"], "a" * 12)
        self.assertEqual(rows[0]["tx_status"], "pending")

    def test_preview_flags_contradictory_terminal_record_and_plans_no_write(self) -> None:
        rows = [{"id": 2, "tx_hash": "b" * 64, "tx_status": "failed", "revision": 1}]

        preview = rr.preview_registration_repairs(
            rows, lambda tx_hash: rr.ChainEvidence(tx_hash=tx_hash, status="confirmed")
        )

        self.assertEqual(preview.writes_planned, 0)
        self.assertEqual(preview.contradictions, 1)
        self.assertIsNone(preview.items[0].proposed_status)

    def test_preview_leaves_unindexed_transaction_without_proposal(self) -> None:
        rows = [{"id": 3, "tx_hash": "c" * 64, "tx_status": "pending", "revision": 0}]

        preview = rr.preview_registration_repairs(rows, lambda tx_hash: None)

        self.assertEqual(preview.writes_planned, 0)
        self.assertIsNone(preview.items[0].chain_evidence)


class DeploymentIdentityTest(unittest.TestCase):
    def test_from_config_uses_existing_release_network(self) -> None:
        config = SimpleNamespace(release_id=RELEASE_ID, release_network=NETWORK)
        identity = rr.DeploymentIdentity.from_config(config)
        self.assertEqual(identity.network, NETWORK)
        self.assertEqual(identity.network_passphrase, PASSPHRASE)

    def test_from_config_honours_explicit_passphrase(self) -> None:
        config = SimpleNamespace(release_id=RELEASE_ID, release_network=NETWORK)
        with patch.dict(
            "os.environ", {"STELLAR_NETWORK_PASSPHRASE": OTHER_PASSPHRASE}, clear=False
        ):
            identity = rr.DeploymentIdentity.from_config(config)
        self.assertEqual(identity.network_passphrase, OTHER_PASSPHRASE)


if __name__ == "__main__":
    unittest.main()


# --- Proof registration intent binding tests ---

SAMPLE_STATEMENT = {
    "video_hash": "1" * 64,
    "metadata_hash": "2" * 64,
    "proof_id": "3" * 64,
    "tier": "seal",
    "source_address": "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
    "contract_id": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
}


def test_canonical_intent_digest_deterministic_and_normalized():
    from idempotency import canonical_evidence_statement, compute_intent_digest

    camel = {
        "videoHash": "0x" + "1" * 64,
        "metadataHash": "2" * 64,
        "proofId": "3" * 64,
        "tier": "  SEAL ",
        "sourceAddress": SAMPLE_STATEMENT["source_address"],
        "contractId": SAMPLE_STATEMENT["contract_id"],
    }
    d1 = compute_intent_digest(SAMPLE_STATEMENT)
    d2 = compute_intent_digest(camel)
    assert d1 == d2
    assert len(d1) == 64

    # Altering any canonical field changes the digest
    altered = dict(SAMPLE_STATEMENT, tier="source")
    assert compute_intent_digest(altered) != d1
    canonical = canonical_evidence_statement(**SAMPLE_STATEMENT)
    assert canonical["tier"] == "seal"


def test_reconcile_persists_intent_before_verify_and_confirms_matching_statement():
    from idempotency import compute_intent_digest

    expected_digest = compute_intent_digest(SAMPLE_STATEMENT)
    call_order: list[str] = []

    def fake_persist(tx_hash, digest):
        call_order.append("persist")
        assert tx_hash == VALID_TX
        assert digest == expected_digest
        return digest

    def fake_verify(tx_hash, min_confirmations=1):
        call_order.append("verify")
        return TxVerificationResult(
            status="confirmed",
            confirmations=2,
            ledger=42,
            reason="confirmed",
            registered_statement=dict(SAMPLE_STATEMENT),
        )

    with mock.patch("registration_reconcile.persist_registration_intent", side_effect=fake_persist), \
         mock.patch("registration_reconcile.verify_transaction", side_effect=fake_verify), \
         mock.patch("registration_reconcile.update_tx_status", return_value=True) as mock_update:
        result = reconcile_registration(
            VALID_TX,
            previous_status="pending",
            expected_statement=SAMPLE_STATEMENT,
        )

    assert call_order == ["persist", "verify"]
    assert result["status"] == "confirmed"
    assert result["intentDigest"] == expected_digest
    assert result["intentVerified"] is True
    assert result["updated"] is True
    mock_update.assert_called_once_with(VALID_TX, "confirmed", force=False)


def test_reconcile_rejects_mismatched_registered_statement():
    from idempotency import compute_intent_digest

    expected_digest = compute_intent_digest(SAMPLE_STATEMENT)
    tampered_statement = dict(SAMPLE_STATEMENT, video_hash="f" * 64)

    with mock.patch("registration_reconcile.persist_registration_intent", return_value=expected_digest) as mock_persist, \
         mock.patch(
             "registration_reconcile.verify_transaction",
             return_value=TxVerificationResult(
                 status="confirmed",
                 confirmations=3,
                 ledger=50,
                 reason="confirmed",
                 registered_statement=tampered_statement,
             ),
         ), \
         mock.patch("registration_reconcile.update_tx_status", return_value=True) as mock_update:
        result = reconcile_registration(
            VALID_TX,
            previous_status="pending",
            expected_statement=SAMPLE_STATEMENT,
        )

    mock_persist.assert_called_once_with(VALID_TX, expected_digest)
    assert result["status"] == "failed"
    assert result["reason"] == "registered_statement_mismatch"
    assert result["intentVerified"] is False
    assert result["updated"] is True
    mock_update.assert_called_once_with(VALID_TX, "failed", force=False)


def test_reconcile_fails_closed_when_bound_intent_has_no_registered_statement():
    from idempotency import compute_intent_digest

    expected_digest = compute_intent_digest(SAMPLE_STATEMENT)

    with mock.patch("registration_reconcile.persist_registration_intent", return_value=expected_digest), \
         mock.patch(
             "registration_reconcile.verify_transaction",
             return_value=TxVerificationResult(
                 status="confirmed",
                 confirmations=3,
                 ledger=50,
                 reason="confirmed",
             ),
         ), \
         mock.patch("registration_reconcile.update_tx_status", return_value=True) as mock_update:
        result = reconcile_registration(
            VALID_TX,
            previous_status="pending",
            intent_digest=expected_digest,
        )

    assert result["status"] == "failed"
    assert result["reason"] == "registered_statement_missing"
    assert result["intentVerified"] is False
    mock_update.assert_called_once_with(VALID_TX, "failed", force=False)


def test_reconcile_rejects_on_persisted_intent_conflict_before_verify():
    from idempotency import IntentConflictError, compute_intent_digest

    expected_digest = compute_intent_digest(SAMPLE_STATEMENT)

    with mock.patch(
        "registration_reconcile.persist_registration_intent",
        side_effect=IntentConflictError("conflict"),
    ), mock.patch("registration_reconcile.verify_transaction") as mock_verify:
        result = reconcile_registration(
            VALID_TX,
            previous_status="pending",
            expected_statement=SAMPLE_STATEMENT,
        )

    assert result["status"] == "failed"
    assert result["reason"] == "intent_digest_conflict"
    assert result["intentDigest"] == expected_digest
    assert result["intentVerified"] is False
    mock_verify.assert_not_called()


def test_verify_transaction_extracts_horizon_hash_memo():
    import base64
    from idempotency import compute_intent_digest

    digest = compute_intent_digest(SAMPLE_STATEMENT)
    memo_b64 = base64.b64encode(bytes.fromhex(digest)).decode("ascii")

    with mock.patch("tx_verification._latest_ledger", return_value=200), \
         mock.patch(
             "tx_verification._fetch_json",
             return_value=(
                 200,
                 {
                     "successful": True,
                     "ledger": 198,
                     "memo_type": "hash",
                     "memo": memo_b64,
                 },
             ),
         ):
        result = verify_transaction(VALID_TX, min_confirmations=1)

    assert result.status == "confirmed"
    assert result.registered_intent_digest == digest


def test_process_verify_tx_job_forwards_intent_digest():
    from idempotency import compute_intent_digest

    digest = compute_intent_digest(SAMPLE_STATEMENT)
    with mock.patch(
        "registration_reconcile.reconcile_registration",
        return_value={"status": "confirmed", "intentDigest": digest, "intentVerified": True, "updated": True},
    ) as mock_reconcile:
        out = process_verify_tx_job({"tx_hash": VALID_TX, "proof_id": "3" * 64, "intent_digest": digest})

    assert out["status"] == "confirmed"
    mock_reconcile.assert_called_once_with(
        VALID_TX,
        previous_status="pending",
        proof_id="3" * 64,
        min_confirmations=None,
        intent_digest=digest,
    )
