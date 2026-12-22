"""Adversarial tests for issuer key transparency and rotation history."""

from __future__ import annotations

import unittest

from capture_attestation import (
    AppIdentity,
    CameraPipeline,
    CaptureAttestation,
    SecureTime,
)
from issuer_key_transparency import (
    DEFAULT_FRESHNESS_SECONDS,
    HIGH_ASSURANCE_FRESHNESS_SECONDS,
    MAX_EXPLANATION_EVENTS,
    MAX_SIMULATION_ITEMS,
    CapturedEvidenceSample,
    CheckpointLineage,
    SNAPSHOT_PROTOCOL,
    CheckpointReference,
    ConsistencyProofBundle,
    DirectoryCache,
    DirectoryCheckpoint,
    DirectoryEvent,
    DirectoryImportPreview,
    EventType,
    FreshnessError,
    HistoricalKeyValidityExplanation,
    HistoricalValidityReason,
    IssuerDirectory,
    IssuerKey,
    IssuerManifest,
    KeyLifecycleChange,
    IssuerTrustSnapshot,
    IssuerTrustAssessment,
    IssuerTrustChange,
    KeyStatus,
    LifecycleEventRef,
    PolicyVersion,
    TransparencyError,
    canonicalize_validity_explanation,
    canonicalize_manifest,
    TrustPolicy,
    canonicalize_simulation_report,
    apply_directory_import,
    checkpoint_hash,
    canonicalize_trust_snapshot,
    TrustChangeReason,
    TrustState,
    assess_issuer_trust,
    compare_issuer_trust,
    advance_tree_head,
    build_consistency_proof_bundle,
    canonicalize_consistency_proof_bundle,
    compute_tree_head,
    consistency_proof_bundle_hash,
    create_activation_event,
    create_rotation_event,
    detect_rollback,
    evaluate_captured_evidence,
    event_hash,
    explain_historical_key_validity,
    export_offline_trust_snapshot,
    import_offline_trust_snapshot,
    key_valid_for_historical_signature,
    key_was_compromised_at,
    manifest_hash,
    preview_directory_import,
    rebuild_directory,
    require_fresh_checkpoint,
    simulate_trust_policy,
    simulation_report_hash,
    trust_policy_hash,
    trust_snapshot_hash,
    require_valid_consistency_proof_bundle,
    verify_checkpoint_consistency,
    verify_offline_trust_snapshot,
    verify_consistency_proof_bundle,
)

ORG = "a" * 64
POLICY = "b" * 64
KEY_A = "c" * 64
KEY_B = "d" * 64
KEY_C = "e" * 64
SIG = "f" * 64


def _manifest(
    keys: list[IssuerKey],
    *,
    predecessor: str | None = None,
    valid_from: int = 1_000,
    address: str = "GTESTISSUERADDRESSXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
) -> IssuerManifest:
    return IssuerManifest(
        organization_identity_hash=ORG,
        issuer_address=address,
        active_keys=keys,
        policy_hash=POLICY,
        valid_from=valid_from,
        predecessor_manifest_hash=predecessor,
        signature_hash=SIG,
    )


class CanonicalEncodingTests(unittest.TestCase):
    def test_manifest_hash_deterministic(self) -> None:
        key = IssuerKey("k1", KEY_A, "ed25519", 1000)
        m1 = _manifest([key])
        m2 = _manifest([key])
        self.assertEqual(manifest_hash(m1), manifest_hash(m2))
        self.assertEqual(len(manifest_hash(m1)), 64)

    def test_conflicting_manifests_differ(self) -> None:
        a = _manifest([IssuerKey("k1", KEY_A, "ed25519", 1000)])
        b = _manifest([IssuerKey("k1", KEY_B, "ed25519", 1000)])
        self.assertNotEqual(manifest_hash(a), manifest_hash(b))


class DirectoryRebuildTests(unittest.TestCase):
    def test_rebuild_from_events_is_deterministic(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(e0))
        d1 = rebuild_directory(ORG, [e0, e1])
        d2 = rebuild_directory(ORG, [e0, e1])
        self.assertEqual(d1.tree_head(), d2.tree_head())
        self.assertEqual(d1.keys["k1"].status, KeyStatus.ROTATED)
        self.assertEqual(d1.keys["k2"].status, KeyStatus.ACTIVE)
        self.assertEqual(compute_tree_head([e0, e1]), d1.tree_head())

    def test_broken_rotation_link_rejected(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        bad = create_rotation_event(ORG, "k2", KEY_B, "missing", 1, 2000, event_hash(e0))
        with self.assertRaises(TransparencyError) as ctx:
            rebuild_directory(ORG, [e0, bad])
        self.assertIn("broken rotation", str(ctx.exception).lower())

    def test_broken_event_chain_rejected(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, "0" * 64)
        with self.assertRaises(TransparencyError) as ctx:
            rebuild_directory(ORG, [e0, e1])
        self.assertIn("previousEventHash", str(ctx.exception))

    def test_broken_manifest_predecessor_link(self) -> None:
        d = IssuerDirectory(ORG)
        d.append_event(create_activation_event(ORG, "k1", KEY_A, 0, 1000))
        m1 = _manifest([IssuerKey("k1", KEY_A, "ed25519", 1000)])
        d.publish_manifest(m1)
        m2 = _manifest(
            [IssuerKey("k2", KEY_B, "ed25519", 2000)],
            predecessor="0" * 64,
            valid_from=2000,
        )
        with self.assertRaises(TransparencyError) as ctx:
            d.publish_manifest(m2)
        self.assertIn("predecessor", str(ctx.exception).lower())


class SplitViewAndRollbackTests(unittest.TestCase):
    def _dir_with_checkpoint(self) -> tuple[IssuerDirectory, DirectoryCheckpoint]:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        d = rebuild_directory(ORG, [e0])
        m = _manifest([IssuerKey("k1", KEY_A, "ed25519", 1000)])
        d.publish_manifest(m)
        cp = d.make_checkpoint(timestamp=1500, signature_hash=SIG)
        return d, cp

    def test_detects_split_view_tree_head(self) -> None:
        d, cp = self._dir_with_checkpoint()
        forged = DirectoryCheckpoint(
            tree_head_hash="1" * 64,
            event_count=cp.event_count,
            timestamp=cp.timestamp,
            organization_identity_hash=ORG,
            manifest_hash=cp.manifest_hash,
            signature_hash=SIG,
        )
        errors = verify_checkpoint_consistency(d, forged)
        self.assertTrue(any("split view" in e.lower() or "mismatch" in e.lower() for e in errors))

    def test_detects_rollback(self) -> None:
        d, cp1 = self._dir_with_checkpoint()
        e1 = create_rotation_event(
            ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(d.events[0])
        )
        d.append_event(e1)
        m2 = _manifest(
            [IssuerKey("k2", KEY_B, "ed25519", 2000)],
            predecessor=manifest_hash(d.current_manifest),  # type: ignore[arg-type]
            valid_from=2000,
        )
        d.publish_manifest(m2)
        cp2 = d.make_checkpoint(timestamp=2500, signature_hash=SIG)
        # Attacker presents older checkpoint as current after we saw cp2
        errors = detect_rollback(cp2, cp1)
        self.assertTrue(any("rollback" in e.lower() for e in errors))

    def test_detects_equivocation_same_count(self) -> None:
        _, cp = self._dir_with_checkpoint()
        other = DirectoryCheckpoint(
            tree_head_hash="2" * 64,
            event_count=cp.event_count,
            timestamp=cp.timestamp,
            organization_identity_hash=ORG,
            manifest_hash="3" * 64,
            signature_hash=SIG,
        )
        errors = detect_rollback(cp, other)
        self.assertTrue(any("equivocat" in e.lower() or "conflict" in e.lower() for e in errors))

    def test_detects_conflicting_manifests(self) -> None:
        d, cp = self._dir_with_checkpoint()
        other = DirectoryCheckpoint(
            tree_head_hash=cp.tree_head_hash,
            event_count=cp.event_count,
            timestamp=cp.timestamp,
            organization_identity_hash=ORG,
            manifest_hash="9" * 64,
            signature_hash=SIG,
        )
        errors = verify_checkpoint_consistency(d, other)
        self.assertTrue(any("conflict" in e.lower() for e in errors))


class StaleCheckpointTests(unittest.TestCase):
    def test_stale_checkpoint_fail_closed_high_assurance(self) -> None:
        cp = DirectoryCheckpoint(
            tree_head_hash="0" * 64,
            event_count=0,
            timestamp=1,
            organization_identity_hash=ORG,
            manifest_hash="0" * 64,
        )
        cache = DirectoryCache(checkpoint=cp, fetched_at=1_000, max_age_seconds=DEFAULT_FRESHNESS_SECONDS)
        # Within default window but past high-assurance window
        now = 1_000 + HIGH_ASSURANCE_FRESHNESS_SECONDS + 1
        with self.assertRaises(FreshnessError) as ctx:
            require_fresh_checkpoint(cache, high_assurance=True, now=now)
        self.assertIn("stale", str(ctx.exception).lower())

    def test_fresh_checkpoint_accepted(self) -> None:
        cp = DirectoryCheckpoint(
            tree_head_hash="0" * 64,
            event_count=0,
            timestamp=1,
            organization_identity_hash=ORG,
            manifest_hash="0" * 64,
        )
        cache = DirectoryCache(checkpoint=cp, fetched_at=5_000)
        out = require_fresh_checkpoint(cache, high_assurance=True, now=5_000 + 10)
        self.assertIs(out, cp)


class HistoricalSignatureTests(unittest.TestCase):
    def test_rotation_does_not_invalidate_historical_signatures(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(e0))
        d = rebuild_directory(ORG, [e0, e1])
        # Signature made at t=1500 while k1 was active must still verify
        self.assertTrue(key_valid_for_historical_signature(d, "k1", 1500))
        # After rotation boundary, k1 no longer covers new signatures
        self.assertFalse(key_valid_for_historical_signature(d, "k1", 2000))
        self.assertTrue(key_valid_for_historical_signature(d, "k2", 2000))

    def test_compromised_key_detected(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        d = rebuild_directory(ORG, [e0])
        compromise = DirectoryEvent(
            event_type=EventType.COMPROMISE,
            sequence=1,
            timestamp=1800,
            organization_identity_hash=ORG,
            key_id="k1",
            public_key_hash=KEY_A,
            previous_event_hash=event_hash(e0),
            reason_hash="1" * 64,
        )
        d.append_event(compromise)
        self.assertEqual(d.keys["k1"].status, KeyStatus.COMPROMISED)
        self.assertTrue(key_valid_for_historical_signature(d, "k1", 1500))
        self.assertTrue(key_was_compromised_at(d, "k1", 1800))
        self.assertFalse(key_was_compromised_at(d, "k1", 1700))


class HistoricalValidityExplanationTests(unittest.TestCase):
    def test_valid_before_and_invalid_after_rotation(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(e0))
        d = rebuild_directory(ORG, [e0, e1])

        before = explain_historical_key_validity(d, "k1", 1500)
        self.assertTrue(before.valid)
        self.assertEqual(before.reason_code, HistoricalValidityReason.VALID_BEFORE_ROTATION)
        self.assertEqual(before.key_status, KeyStatus.ROTATED)
        self.assertEqual(before.valid_from, 1000)
        self.assertEqual(before.valid_until, 2000)
        self.assertFalse(before.compromised_at_signature_time)
        self.assertFalse(before.compromised_later)
        self.assertFalse(before.events_truncated)
        self.assertEqual(len(before.lifecycle_events), 2)
        self.assertEqual(before.lifecycle_events[0].event_hash, event_hash(e0))
        self.assertEqual(before.lifecycle_events[1].event_hash, event_hash(e1))
        self.assertEqual(before.lifecycle_events[1].related_key_id, "k1")

        at_boundary = explain_historical_key_validity(d, "k1", 2000)
        self.assertFalse(at_boundary.valid)
        self.assertEqual(
            at_boundary.reason_code, HistoricalValidityReason.ROTATED_BEFORE_SIGNATURE_TIME
        )

        active_new = explain_historical_key_validity(d, "k2", 2000)
        self.assertTrue(active_new.valid)
        self.assertEqual(active_new.reason_code, HistoricalValidityReason.VALID_ACTIVE_KEY)
        self.assertEqual(len(active_new.lifecycle_events), 1)
        self.assertEqual(active_new.lifecycle_events[0].event_hash, event_hash(e1))

    def test_compromised_key_explanation_pre_and_post_boundary(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        compromise = DirectoryEvent(
            event_type=EventType.COMPROMISE,
            sequence=1,
            timestamp=1800,
            organization_identity_hash=ORG,
            key_id="k1",
            public_key_hash=KEY_A,
            previous_event_hash=event_hash(e0),
            reason_hash="1" * 64,
        )
        d = rebuild_directory(ORG, [e0, compromise])

        pre = explain_historical_key_validity(d, "k1", 1500)
        self.assertTrue(pre.valid)
        self.assertEqual(pre.reason_code, HistoricalValidityReason.VALID_BEFORE_COMPROMISE)
        self.assertFalse(pre.compromised_at_signature_time)
        self.assertTrue(pre.compromised_later)

        post = explain_historical_key_validity(d, "k1", 1800)
        self.assertFalse(post.valid)
        self.assertEqual(
            post.reason_code, HistoricalValidityReason.COMPROMISED_AT_SIGNATURE_TIME
        )
        self.assertTrue(post.compromised_at_signature_time)
        self.assertFalse(post.compromised_later)

    def test_retired_unknown_and_before_activation_reasons(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        retire = DirectoryEvent(
            event_type=EventType.RETIREMENT,
            sequence=1,
            timestamp=2500,
            organization_identity_hash=ORG,
            key_id="k1",
            public_key_hash=KEY_A,
            previous_event_hash=event_hash(e0),
        )
        d = rebuild_directory(ORG, [e0, retire])

        unknown = explain_historical_key_validity(d, "missing-key", 1500)
        self.assertFalse(unknown.valid)
        self.assertEqual(unknown.reason_code, HistoricalValidityReason.UNKNOWN_KEY)
        self.assertIsNone(unknown.key_status)
        self.assertEqual(unknown.lifecycle_events, ())

        early = explain_historical_key_validity(d, "k1", 999)
        self.assertFalse(early.valid)
        self.assertEqual(early.reason_code, HistoricalValidityReason.BEFORE_ACTIVATION)

        valid_pre_retire = explain_historical_key_validity(d, "k1", 2000)
        self.assertTrue(valid_pre_retire.valid)
        self.assertEqual(
            valid_pre_retire.reason_code, HistoricalValidityReason.VALID_BEFORE_RETIREMENT
        )

        post_retire = explain_historical_key_validity(d, "k1", 2500)
        self.assertFalse(post_retire.valid)
        self.assertEqual(
            post_retire.reason_code, HistoricalValidityReason.RETIRED_BEFORE_SIGNATURE_TIME
        )

    def test_bounded_lifecycle_events_and_invalid_bound_rejected(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(e0))
        d = rebuild_directory(ORG, [e0, e1])

        bounded = explain_historical_key_validity(d, "k1", 1500, max_events=1)
        self.assertTrue(bounded.events_truncated)
        self.assertEqual(len(bounded.lifecycle_events), 1)
        self.assertEqual(bounded.lifecycle_events[0].sequence, 0)

        with self.assertRaises(TransparencyError):
            explain_historical_key_validity(d, "k1", 1500, max_events=0)
        with self.assertRaises(TransparencyError):
            explain_historical_key_validity(
                d, "k1", 1500, max_events=MAX_EXPLANATION_EVENTS + 1
            )

    def test_canonical_round_trip_and_privacy_boundary(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        d = rebuild_directory(ORG, [e0])
        exp = explain_historical_key_validity(d, "k1", 1500)
        raw = canonicalize_validity_explanation(exp)
        parsed = HistoricalKeyValidityExplanation.from_dict(exp.to_dict())
        self.assertEqual(parsed, exp)
        self.assertEqual(raw, canonicalize_validity_explanation(parsed))

        blob = raw.lower()
        for forbidden in ("evidence", "media", "email", "legalname", "phone", "device", "nonce"):
            self.assertNotIn(forbidden, blob)


class PrivacyTests(unittest.TestCase):
    def test_public_artifacts_exclude_private_org_fields(self) -> None:
        m = _manifest([IssuerKey("k1", KEY_A, "ed25519", 1000)])
        encoded = m.to_dict()
        blob = str(encoded).lower()
        for forbidden in ("email", "legalname", "phone", "street", "employee"):
            self.assertNotIn(forbidden, blob)
        self.assertIn("organizationIdentityHash", encoded)


class ManifestKeyConflictTests(unittest.TestCase):
    def test_rejects_repeated_key_id_with_conflicting_attributes(self) -> None:
        m = _manifest(
            [
                IssuerKey("k1", KEY_A, "ed25519", 1000),
                IssuerKey("k1", KEY_B, "ed25519", 1000),
            ]
        )
        with self.assertRaises(TransparencyError) as ctx:
            canonicalize_manifest(m)
        self.assertIn("conflicting attributes", str(ctx.exception).lower())

    def test_rejects_duplicate_key_id_with_identical_attributes(self) -> None:
        m = _manifest(
            [
                IssuerKey("k1", KEY_A, "ed25519", 1000),
                IssuerKey("k1", KEY_A, "ed25519", 1000),
            ]
        )
        with self.assertRaises(TransparencyError) as ctx:
            canonicalize_manifest(m)
        self.assertIn("duplicate keyid", str(ctx.exception).lower())

    def test_retains_previous_trusted_directory_on_conflict(self) -> None:
        d = IssuerDirectory(ORG)
        m1 = _manifest([IssuerKey("k1", KEY_A, "ed25519", 1000)])
        h1 = d.publish_manifest(m1)

        conflicting = _manifest(
            [
                IssuerKey("k1", KEY_A, "ed25519", 1000),
                IssuerKey("k1", KEY_B, "ed25519", 2000),
            ],
            predecessor=h1,
            valid_from=2000,
        )
        with self.assertRaises(TransparencyError):
            d.publish_manifest(conflicting)

        self.assertEqual(d.current_manifest, m1)
        self.assertEqual(list(d.manifests_by_hash.keys()), [h1])


def _synthetic_attestation(
    *,
    trust_level: int = 2,
    privacy_scope: str = "per_session",
    nonce_char: str = "1",
    signing_digest: str | None = "2" * 64,
    secure_time: SecureTime | None = None,
    claimed_integrity: str | None = "raw_sensor",
) -> CaptureAttestation:
    return CaptureAttestation(
        version=1,
        trust_level=trust_level,
        capture_nonce=nonce_char * 64,
        app_identity=AppIdentity(
            package_name="org.harpocrates.capture",
            version_code="104",
            signing_digest=signing_digest,
        ),
        device_commitment="3" * 64,
        privacy_scope=privacy_scope,
        evidence_digest_binding="4" * 64,
        secure_time=secure_time,
        camera_pipeline=CameraPipeline(claimed_integrity=claimed_integrity),
    )


class TrustPolicySimulationTests(unittest.TestCase):
    def test_simulation_reports_changed_outcomes_without_mutating_active_policy(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(e0))
        d = rebuild_directory(ORG, [e0, e1])
        m = _manifest([IssuerKey("k2", KEY_B, "ed25519", 2000)], valid_from=2000)
        d.publish_manifest(m)
        cp = d.make_checkpoint(timestamp=2500, signature_hash=SIG)
        cache = DirectoryCache(checkpoint=cp, fetched_at=2500)

        active_policy = TrustPolicy(
            policy_version="policy-v1",
            allowed_trust_levels=frozenset({1, 2}),
            allowed_privacy_scopes=frozenset({"per_session", "per_relying_party"}),
            require_secure_time=False,
            allowed_integrity_claims=frozenset({"raw_sensor", "processed"}),
            allow_rotated_key=True,
        )
        candidate_policy = TrustPolicy(
            policy_version="policy-v2",
            allowed_trust_levels=frozenset({2}),
            allowed_privacy_scopes=frozenset({"per_session", "per_relying_party", "per_device_group"}),
            require_secure_time=True,
            max_time_drift_ms=500,
            allowed_integrity_claims=frozenset({"raw_sensor"}),
            allow_rotated_key=True,
        )

        before_policy_hash = trust_policy_hash(active_policy)
        before_tree_head = d.tree_head()

        samples = [
            # Unchanged: accepted under both v1 and v2
            CapturedEvidenceSample(
                evidence_id="ev-hw-ok",
                attestation=_synthetic_attestation(
                    trust_level=2,
                    nonce_char="a",
                    secure_time=SecureTime(unix_ms=2600_000, source="hardware_clock", drift_ms=50),
                    claimed_integrity="raw_sensor",
                ),
                key_id="k2",
                signature_timestamp=2400,
            ),
            # Newly rejected: software-attested + no secure time (accepted in v1, rejected in v2)
            CapturedEvidenceSample(
                evidence_id="ev-sw-downgrade",
                attestation=_synthetic_attestation(
                    trust_level=1,
                    nonce_char="b",
                    secure_time=None,
                    claimed_integrity="processed",
                ),
                key_id="k1",
                signature_timestamp=1500,
            ),
            # Newly accepted: per_device_group scope allowed in v2 but not v1
            CapturedEvidenceSample(
                evidence_id="ev-scope-expanded",
                attestation=_synthetic_attestation(
                    trust_level=2,
                    privacy_scope="per_device_group",
                    nonce_char="c",
                    secure_time=SecureTime(unix_ms=2600_000, source="ntp_synchronized", drift_ms=100),
                    claimed_integrity="raw_sensor",
                ),
                key_id="k2",
                signature_timestamp=2400,
            ),
            # Reasons changed: rooted device rejected under both, plus missing secure time in v2
            CapturedEvidenceSample(
                evidence_id="ev-rooted-extra-reason",
                attestation=_synthetic_attestation(
                    trust_level=3,
                    nonce_char="d",
                    secure_time=None,
                    claimed_integrity="raw_sensor",
                ),
            ),
        ]

        report = simulate_trust_policy(
            samples,
            active_policy,
            candidate_policy,
            directory=d,
            cache=cache,
            now=2600,
        )

        # Active policy and directory must remain completely unmodified
        self.assertFalse(report.active_policy_mutated)
        self.assertEqual(trust_policy_hash(active_policy), before_policy_hash)
        self.assertEqual(d.tree_head(), before_tree_head)

        self.assertEqual(report.total_evaluated, 4)
        self.assertEqual(report.unchanged_count, 1)
        self.assertEqual(report.changed_count, 3)
        self.assertEqual(report.newly_rejected_count, 1)
        self.assertEqual(report.newly_accepted_count, 1)
        self.assertEqual(report.reason_changed_count, 1)

        by_id = {c.evidence_id: c for c in report.changes}
        self.assertNotIn("ev-hw-ok", by_id)

        self.assertEqual(by_id["ev-sw-downgrade"].change_type, "newly_rejected")
        self.assertTrue(by_id["ev-sw-downgrade"].baseline_accepted)
        self.assertFalse(by_id["ev-sw-downgrade"].candidate_accepted)
        self.assertIn("trust_level_not_allowed", by_id["ev-sw-downgrade"].candidate_reasons)
        self.assertIn("missing_secure_time", by_id["ev-sw-downgrade"].candidate_reasons)
        self.assertIn("camera_integrity_not_allowed", by_id["ev-sw-downgrade"].candidate_reasons)

        self.assertEqual(by_id["ev-scope-expanded"].change_type, "newly_accepted")
        self.assertFalse(by_id["ev-scope-expanded"].baseline_accepted)
        self.assertTrue(by_id["ev-scope-expanded"].candidate_accepted)
        self.assertEqual(by_id["ev-scope-expanded"].baseline_reasons, ("privacy_scope_not_allowed",))

        self.assertEqual(by_id["ev-rooted-extra-reason"].change_type, "reasons_changed")
        self.assertEqual(
            by_id["ev-rooted-extra-reason"].baseline_reasons, ("trust_level_not_allowed",)
        )
        self.assertEqual(
            by_id["ev-rooted-extra-reason"].candidate_reasons,
            ("missing_secure_time", "trust_level_not_allowed"),
        )

        # Deterministic canonical encoding & privacy (no nonce or deviceCommitment leaked)
        canonical = canonicalize_simulation_report(report)
        self.assertEqual(simulation_report_hash(report), simulation_report_hash(report))
        self.assertNotIn("captureNonce", canonical)
        self.assertNotIn("deviceCommitment", canonical)

    def test_compromised_key_and_stale_checkpoint_fail_closed(self) -> None:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        d = rebuild_directory(ORG, [e0])
        d.append_event(
            DirectoryEvent(
                event_type=EventType.COMPROMISE,
                sequence=1,
                timestamp=1800,
                organization_identity_hash=ORG,
                key_id="k1",
                public_key_hash=KEY_A,
                previous_event_hash=event_hash(e0),
                reason_hash="1" * 64,
            )
        )
        m = _manifest([IssuerKey("k1", KEY_A, "ed25519", 1000)], valid_from=1000)
        d.publish_manifest(m)
        cp = d.make_checkpoint(timestamp=2000, signature_hash=SIG)
        cache = DirectoryCache(checkpoint=cp, fetched_at=2000)

        permissive = TrustPolicy(
            policy_version="v1",
            allow_compromised_pre_compromise_key=True,
            high_assurance_max_checkpoint_age_seconds=3600,
        )
        strict = TrustPolicy(
            policy_version="v2",
            allow_compromised_pre_compromise_key=False,
            high_assurance_max_checkpoint_age_seconds=600,
        )

        sample = CapturedEvidenceSample(
            evidence_id="ev-pre-compromise",
            attestation=_synthetic_attestation(trust_level=2),
            key_id="k1",
            signature_timestamp=1500,
            high_assurance=True,
        )
        report = simulate_trust_policy(
            [sample], permissive, strict, directory=d, cache=cache, now=3000
        )
        self.assertEqual(report.newly_rejected_count, 1)
        diff = report.changes[0]
        self.assertIn("key_compromised_disallowed", diff.candidate_reasons)
        self.assertIn("stale_directory_checkpoint", diff.candidate_reasons)

    def test_missing_directory_for_keyed_sample_fails_closed(self) -> None:
        policy = TrustPolicy(policy_version="v1")
        sample = CapturedEvidenceSample(
            evidence_id="ev-no-dir",
            attestation=_synthetic_attestation(trust_level=2),
            key_id="k1",
            signature_timestamp=1500,
        )
        outcome = evaluate_captured_evidence(sample, policy, directory=None)
        self.assertFalse(outcome.accepted)
        self.assertEqual(outcome.reasons, ("missing_issuer_directory",))

    def test_boundary_and_invalid_policy_cases(self) -> None:
        with self.assertRaises(TransparencyError):
            TrustPolicy(policy_version=" ")
        with self.assertRaises(TransparencyError):
            TrustPolicy(policy_version="v1", allowed_trust_levels=frozenset({99}))
        with self.assertRaises(TransparencyError):
            TrustPolicy(policy_version="v1", max_time_drift_ms=-1)
        with self.assertRaises(TransparencyError):
            TrustPolicy(policy_version="v1", max_checkpoint_age_seconds=-5)
        with self.assertRaises(TransparencyError):
            CapturedEvidenceSample(evidence_id="", attestation=_synthetic_attestation())

        p1 = TrustPolicy(policy_version="v1")
        # Empty batch returns zeroed report
        empty_report = simulate_trust_policy([], p1, p1)
        self.assertEqual(empty_report.total_evaluated, 0)
        self.assertEqual(empty_report.changed_count, 0)

        # Duplicate evidence_id rejected
        s1 = CapturedEvidenceSample(evidence_id="dup", attestation=_synthetic_attestation())
        with self.assertRaises(TransparencyError):
            simulate_trust_policy([s1, s1], p1, p1)

        # Exceeding MAX_SIMULATION_ITEMS rejected
        too_many = [
            CapturedEvidenceSample(evidence_id=f"ev-{i}", attestation=_synthetic_attestation())
            for i in range(MAX_SIMULATION_ITEMS + 1)
        ]
        with self.assertRaises(TransparencyError):
            simulate_trust_policy(too_many, p1, p1)


class DirectoryImportPreviewTests(unittest.TestCase):
    def _base_directory(self) -> tuple[IssuerDirectory, IssuerManifest, DirectoryCheckpoint]:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        d = rebuild_directory(ORG, [e0])
        m1 = _manifest([IssuerKey("k1", KEY_A, "ed25519", 1000)])
        d.publish_manifest(m1)
        cp1 = d.make_checkpoint(timestamp=1500, signature_hash=SIG)
        return d, m1, cp1

    def test_preview_reports_key_lifecycle_and_lineage_without_mutating_state(self) -> None:
        d, m1, cp1 = self._base_directory()
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(d.events[0]))
        e2 = DirectoryEvent(
            event_type=EventType.COMPROMISE,
            sequence=2,
            timestamp=2500,
            organization_identity_hash=ORG,
            key_id="k1",
            public_key_hash=KEY_A,
            previous_event_hash=event_hash(e1),
            reason_hash="1" * 64,
        )
        m2 = _manifest(
            [IssuerKey("k2", KEY_B, "ed25519", 2000)],
            predecessor=manifest_hash(m1),
            valid_from=2000,
        )
        expected_dir = rebuild_directory(ORG, [d.events[0], e1, e2], [m1, m2])
        cp2 = expected_dir.make_checkpoint(timestamp=2600, signature_hash=SIG)

        before_head = d.tree_head()
        before_events = list(d.events)
        before_keys = dict(d.keys)
        before_manifest = d.current_manifest

        preview = preview_directory_import(
            d,
            [e1, e2],
            incoming_manifests=[m2],
            incoming_checkpoint=cp2,
            previously_seen_checkpoint=cp1,
        )

        # Trust state must NOT be mutated by preview.
        self.assertEqual(d.tree_head(), before_head)
        self.assertEqual(d.events, before_events)
        self.assertEqual(d.keys, before_keys)
        self.assertIs(d.current_manifest, before_manifest)

        self.assertIsInstance(preview, DirectoryImportPreview)
        self.assertTrue(preview.acceptable)
        self.assertEqual(preview.errors, ())

        # Verify proposed key lifecycle changes.
        changes_by_id = {c.key_id: c for c in preview.key_changes}
        self.assertEqual(set(changes_by_id.keys()), {"k1", "k2"})
        self.assertEqual(changes_by_id["k1"].previous_status, KeyStatus.ACTIVE)
        self.assertEqual(changes_by_id["k1"].proposed_status, KeyStatus.COMPROMISED)
        self.assertEqual(
            changes_by_id["k1"].event_types, (EventType.ROTATION, EventType.COMPROMISE)
        )
        self.assertEqual(changes_by_id["k2"].previous_status, None)
        self.assertEqual(changes_by_id["k2"].proposed_status, KeyStatus.ACTIVE)
        self.assertEqual(changes_by_id["k2"].related_key_id, "k1")

        # Verify checkpoint lineage.
        lineage = preview.checkpoint_lineage
        self.assertIsInstance(lineage, CheckpointLineage)
        self.assertTrue(lineage.extends_current_head)
        self.assertEqual(lineage.current_event_count, 1)
        self.assertEqual(lineage.proposed_event_count, 3)
        self.assertEqual(lineage.added_event_count, 2)
        self.assertEqual(lineage.current_tree_head_hash, before_head)
        self.assertEqual(lineage.proposed_tree_head_hash, expected_dir.tree_head())
        self.assertEqual(lineage.current_manifest_hash, manifest_hash(m1))
        self.assertEqual(lineage.proposed_manifest_hash, manifest_hash(m2))
        self.assertEqual(lineage.manifest_chain_hashes, (manifest_hash(m2),))
        self.assertEqual(lineage.previously_seen_checkpoint_hash, checkpoint_hash(cp1))
        self.assertEqual(lineage.incoming_checkpoint_hash, checkpoint_hash(cp2))

        # Apply accepted preview and verify mutation now occurs.
        apply_directory_import(d, preview)
        self.assertEqual(len(d.events), 3)
        self.assertEqual(d.tree_head(), expected_dir.tree_head())
        self.assertEqual(d.keys["k1"].status, KeyStatus.COMPROMISED)
        self.assertEqual(d.keys["k2"].status, KeyStatus.ACTIVE)
        self.assertEqual(manifest_hash(d.current_manifest), manifest_hash(m2))  # type: ignore[arg-type]

    def test_preview_accepts_full_log_with_matching_prefix(self) -> None:
        d, m1, cp1 = self._base_directory()
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(d.events[0]))
        preview = preview_directory_import(
            d,
            [d.events[0], e1],
            incoming_manifests=[m1],
            previously_seen_checkpoint=cp1,
        )
        self.assertTrue(preview.acceptable)
        self.assertEqual(preview.checkpoint_lineage.added_event_count, 1)
        self.assertEqual(len(preview.proposed_events), 1)
        self.assertEqual(len(preview.proposed_manifests), 0)

    def test_preview_noop_import_reports_no_changes(self) -> None:
        d, m1, cp1 = self._base_directory()
        preview = preview_directory_import(
            d,
            [],
            incoming_manifests=[m1],
            incoming_checkpoint=cp1,
            previously_seen_checkpoint=cp1,
        )
        self.assertTrue(preview.acceptable)
        self.assertEqual(preview.key_changes, ())
        self.assertEqual(preview.checkpoint_lineage.added_event_count, 0)
        self.assertTrue(preview.checkpoint_lineage.extends_current_head)

    def test_preview_rejects_rollback_and_split_view_without_mutating(self) -> None:
        d, m1, cp1 = self._base_directory()
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(d.events[0]))
        d.append_event(e1)
        m2 = _manifest(
            [IssuerKey("k2", KEY_B, "ed25519", 2000)],
            predecessor=manifest_hash(m1),
            valid_from=2000,
        )
        d.publish_manifest(m2)
        cp2 = d.make_checkpoint(timestamp=2500, signature_hash=SIG)

        # Rollback: incoming full log is shorter than current directory
        rb_preview = preview_directory_import(
            d,
            [d.events[0]],
            incoming_checkpoint=cp1,
            previously_seen_checkpoint=cp2,
        )
        self.assertFalse(rb_preview.acceptable)
        self.assertFalse(rb_preview.checkpoint_lineage.extends_current_head)
        self.assertTrue(any("rollback" in e.lower() for e in rb_preview.errors))
        with self.assertRaises(TransparencyError):
            apply_directory_import(d, rb_preview)

        # Split view: forged checkpoint tree head
        forged_cp = DirectoryCheckpoint(
            tree_head_hash="9" * 64,
            event_count=cp2.event_count,
            timestamp=cp2.timestamp,
            organization_identity_hash=ORG,
            manifest_hash=cp2.manifest_hash,
            signature_hash=SIG,
        )
        sv_preview = preview_directory_import(
            d,
            [],
            incoming_checkpoint=forged_cp,
            previously_seen_checkpoint=cp2,
        )
        self.assertFalse(sv_preview.acceptable)
        self.assertTrue(
            any("split view" in e.lower() or "equivocat" in e.lower() for e in sv_preview.errors)
        )
        self.assertEqual(len(d.events), 2)

    def test_apply_rejects_stale_preview_after_directory_mutation(self) -> None:
        d, m1, _ = self._base_directory()
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(d.events[0]))
        preview = preview_directory_import(d, [e1])
        self.assertTrue(preview.acceptable)

        # Mutate directory before applying preview (TOCTOU guard)
        d.append_event(e1)
        with self.assertRaises(TransparencyError) as ctx:
            apply_directory_import(d, preview)
        self.assertIn("changed since preview", str(ctx.exception).lower())

    def test_preview_to_dict_preserves_privacy(self) -> None:
        d, _, cp1 = self._base_directory()
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(d.events[0]))
        preview = preview_directory_import(d, [e1], previously_seen_checkpoint=cp1)
        payload = preview.to_dict()
        blob = str(payload).lower()
        for forbidden in ("email", "legalname", "phone", "street", "employee"):
            self.assertNotIn(forbidden, blob)
        self.assertIn("checkpointLineage", payload)
        self.assertIn("keyChanges", payload)


class OfflineTrustSnapshotTests(unittest.TestCase):
    def _build_directory_and_checkpoints(
        self,
    ) -> tuple[IssuerDirectory, list[DirectoryCheckpoint]]:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        d = rebuild_directory(ORG, [e0])
        m1 = _manifest([IssuerKey("k1", KEY_A, "ed25519", 1000)], valid_from=1000)
        h1 = d.publish_manifest(m1)
        cp1 = d.make_checkpoint(timestamp=1500, signature_hash=SIG)

        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(e0))
        d.append_event(e1)
        m2 = _manifest(
            [IssuerKey("k2", KEY_B, "ed25519", 2000)],
            predecessor=h1,
            valid_from=2000,
        )
        d.publish_manifest(m2)
        cp2 = d.make_checkpoint(timestamp=2500, signature_hash=SIG)
        return d, [cp1, cp2]

    def test_export_roundtrip_and_deterministic_hash(self) -> None:
        d, checkpoints = self._build_directory_and_checkpoints()
        policies = [
            PolicyVersion(policy_version="2026.1", policy_hash=POLICY, effective_from=1000),
            PolicyVersion(policy_version="2026.2", policy_hash="1" * 64, effective_from=2000),
        ]

        snap_a = export_offline_trust_snapshot(
            [d], checkpoints, policies, exported_at=3000
        )
        # Reversed input order must yield identical canonical encoding and hash
        snap_b = export_offline_trust_snapshot(
            [d], list(reversed(checkpoints)), list(reversed(policies)), exported_at=3000
        )

        self.assertEqual(snap_a.protocol, SNAPSHOT_PROTOCOL)
        self.assertEqual(len(snap_a.manifests), 2)
        self.assertEqual(len(snap_a.checkpoint_references), 2)
        self.assertEqual(len(snap_a.policy_versions), 2)
        self.assertEqual(canonicalize_trust_snapshot(snap_a), canonicalize_trust_snapshot(snap_b))
        self.assertEqual(trust_snapshot_hash(snap_a), trust_snapshot_hash(snap_b))
        self.assertEqual(snap_a.checkpoint_references[0].checkpoint_hash, checkpoint_hash(checkpoints[0]))

        # Round-trip import and verify
        raw = canonicalize_trust_snapshot(snap_a)
        reloaded = import_offline_trust_snapshot(raw)
        self.assertEqual(trust_snapshot_hash(reloaded), trust_snapshot_hash(snap_a))
        self.assertEqual(verify_offline_trust_snapshot(reloaded), [])

    def test_snapshot_excludes_evidence_private_identifiers(self) -> None:
        d, checkpoints = self._build_directory_and_checkpoints()
        policies = [PolicyVersion(policy_version="2026.1", policy_hash=POLICY)]
        snap = export_offline_trust_snapshot([d], checkpoints, policies, exported_at=3000)

        raw = canonicalize_trust_snapshot(snap).lower()
        for forbidden in (
            "evidencedigestbinding",
            "capturenonce",
            "devicecommitment",
            "evidenceid",
            "sealid",
            "proofid",
            "nullifier",
            "email",
            "legalname",
        ):
            self.assertNotIn(forbidden, raw)

        # Injecting evidence-specific private identifiers must fail closed on import
        tampered_top = snap.to_dict()
        tampered_top["evidenceDigestBinding"] = "a" * 64
        with self.assertRaises(TransparencyError) as ctx:
            import_offline_trust_snapshot(tampered_top)
        self.assertIn("forbidden private field", str(ctx.exception).lower())

        tampered_cp = snap.to_dict()
        tampered_cp["checkpointReferences"][0]["captureNonce"] = "b" * 64
        with self.assertRaises(TransparencyError) as ctx:
            import_offline_trust_snapshot(tampered_cp)
        self.assertIn("forbidden private field", str(ctx.exception).lower())

        tampered_manifest = snap.to_dict()
        tampered_manifest["manifests"][0]["deviceCommitment"] = "c" * 64
        with self.assertRaises(TransparencyError) as ctx:
            import_offline_trust_snapshot(tampered_manifest)
        self.assertIn("forbidden private field", str(ctx.exception).lower())

        tampered_policy = snap.to_dict()
        tampered_policy["policyVersions"][0]["evidenceId"] = "ev-123"
        with self.assertRaises(TransparencyError) as ctx:
            import_offline_trust_snapshot(tampered_policy)
        self.assertIn("forbidden private field", str(ctx.exception).lower())

    def test_export_rejects_inconsistent_checkpoint(self) -> None:
        d, checkpoints = self._build_directory_and_checkpoints()
        forged_cp = DirectoryCheckpoint(
            tree_head_hash="9" * 64,
            event_count=checkpoints[-1].event_count,
            timestamp=2500,
            organization_identity_hash=ORG,
            manifest_hash=checkpoints[-1].manifest_hash,
            signature_hash=SIG,
        )
        with self.assertRaises(TransparencyError) as ctx:
            export_offline_trust_snapshot(
                [d],
                [forged_cp],
                [PolicyVersion(policy_version="2026.1", policy_hash=POLICY)],
                exported_at=3000,
            )
        self.assertIn("inconsistent checkpoint", str(ctx.exception).lower())

    def test_export_rejects_conflicting_policy_versions(self) -> None:
        d, checkpoints = self._build_directory_and_checkpoints()
        with self.assertRaises(TransparencyError) as ctx:
            export_offline_trust_snapshot(
                [d],
                checkpoints,
                [
                    PolicyVersion(policy_version="2026.1", policy_hash=POLICY),
                    PolicyVersion(policy_version="2026.1", policy_hash="2" * 64),
                ],
                exported_at=3000,
            )
        self.assertIn("conflicting policyhash", str(ctx.exception).lower())

    def test_export_rejects_directory_without_manifest(self) -> None:
        empty_dir = IssuerDirectory(ORG)
        with self.assertRaises(TransparencyError) as ctx:
            export_offline_trust_snapshot([empty_dir], [], [], exported_at=3000)
        self.assertIn("without a published manifest", str(ctx.exception).lower())

    def test_verify_flags_checkpoint_referencing_missing_manifest(self) -> None:
        d, checkpoints = self._build_directory_and_checkpoints()
        snap = IssuerTrustSnapshot(
            exported_at=3000,
            manifests=[d.current_manifest],  # type: ignore[list-item]
            checkpoint_references=[CheckpointReference.from_checkpoint(checkpoints[0])],
            policy_versions=[PolicyVersion(policy_version="2026.1", policy_hash=POLICY)],
        )
        errors = verify_offline_trust_snapshot(snap)
        self.assertTrue(any("missing manifest" in e.lower() for e in errors))

    def test_import_rejects_unsupported_protocol_and_unknown_fields(self) -> None:
        d, checkpoints = self._build_directory_and_checkpoints()
        snap = export_offline_trust_snapshot(
            [d], checkpoints, [PolicyVersion("2026.1", POLICY)], exported_at=3000
        )
        bad_proto = snap.to_dict()
        bad_proto["protocol"] = "unknown-protocol"
        with self.assertRaises(TransparencyError):
            import_offline_trust_snapshot(bad_proto)

        extra_field = snap.to_dict()
        extra_field["unexpectedKey"] = "value"
        with self.assertRaises(TransparencyError) as ctx:
            import_offline_trust_snapshot(extra_field)
        self.assertIn("unsupported field", str(ctx.exception).lower())


class IssuerTrustChangeTests(unittest.TestCase):
    def _active_directory(
        self,
        *,
        key_valid_until: int | None = None,
        manifest_valid_until: int | None = None,
    ) -> tuple[IssuerDirectory, DirectoryCheckpoint]:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        d = rebuild_directory(ORG, [e0])
        m = IssuerManifest(
            organization_identity_hash=ORG,
            issuer_address="GTESTISSUERADDRESSXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
            active_keys=[IssuerKey("k1", KEY_A, "ed25519", 1000, valid_until=key_valid_until)],
            policy_hash=POLICY,
            valid_from=1000,
            valid_until=manifest_valid_until,
            signature_hash=SIG,
        )
        d.publish_manifest(m)
        cp = d.make_checkpoint(timestamp=1100, signature_hash=SIG)
        return d, cp

    def test_unchanged_trust_across_runs(self) -> None:
        d, cp = self._active_directory()
        cache = DirectoryCache(checkpoint=cp, fetched_at=1200)
        run1 = assess_issuer_trust(d, "k1", signature_timestamp=1200, cache=cache, now=1200)
        run2 = assess_issuer_trust(d, "k1", signature_timestamp=1200, cache=cache, now=1300)
        change = compare_issuer_trust(run1, run2)
        self.assertFalse(change.changed)
        self.assertEqual(change.previous_state, TrustState.TRUSTED)
        self.assertEqual(change.current_state, TrustState.TRUSTED)
        self.assertEqual(change.reason, TrustChangeReason.UNCHANGED)

    def test_rotation_distinguished_for_historical_and_new_signatures(self) -> None:
        d, _ = self._active_directory()
        run1 = assess_issuer_trust(d, "k1", signature_timestamp=1500, now=1500)
        self.assertEqual(run1.state, TrustState.TRUSTED)

        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(d.events[0]))
        d.append_event(e1)

        # Historical signature made before rotation stays historically valid with rotation reason
        run2_hist = assess_issuer_trust(d, "k1", signature_timestamp=1500, now=2100)
        change_hist = compare_issuer_trust(run1, run2_hist)
        self.assertTrue(change_hist.changed)
        self.assertEqual(change_hist.previous_state, TrustState.TRUSTED)
        self.assertEqual(change_hist.current_state, TrustState.HISTORICALLY_VALID)
        self.assertEqual(change_hist.reason, TrustChangeReason.KEY_ROTATED)
        self.assertEqual(change_hist.successor_key_id, "k2")

        # New signature at/after rotation boundary is untrusted due to rotation
        run2_new = assess_issuer_trust(d, "k1", signature_timestamp=2000, now=2100)
        change_new = compare_issuer_trust(run1, run2_new)
        self.assertTrue(change_new.changed)
        self.assertEqual(change_new.current_state, TrustState.UNTRUSTED)
        self.assertEqual(change_new.reason, TrustChangeReason.KEY_ROTATED)
        self.assertEqual(change_new.successor_key_id, "k2")

    def test_expiry_distinguished_from_rotation_and_compromise(self) -> None:
        d, _ = self._active_directory(key_valid_until=2000)
        run1 = assess_issuer_trust(d, "k1", signature_timestamp=1999, now=1999)
        self.assertEqual(run1.state, TrustState.TRUSTED)

        run2 = assess_issuer_trust(d, "k1", signature_timestamp=2000, now=2000)
        change = compare_issuer_trust(run1, run2)
        self.assertTrue(change.changed)
        self.assertEqual(change.previous_state, TrustState.TRUSTED)
        self.assertEqual(change.current_state, TrustState.UNTRUSTED)
        self.assertEqual(change.reason, TrustChangeReason.KEY_EXPIRED)
        self.assertIsNone(change.successor_key_id)

    def test_compromise_distinguished_and_surfaces_reason_hash(self) -> None:
        d, _ = self._active_directory()
        run1 = assess_issuer_trust(d, "k1", signature_timestamp=1500, now=1500)
        self.assertEqual(run1.state, TrustState.TRUSTED)

        reason_digest = "7" * 64
        d.append_event(
            DirectoryEvent(
                event_type=EventType.COMPROMISE,
                sequence=1,
                timestamp=1800,
                organization_identity_hash=ORG,
                key_id="k1",
                public_key_hash=KEY_A,
                previous_event_hash=event_hash(d.events[0]),
                reason_hash=reason_digest,
            )
        )

        # Pre-compromise historical signature surfaces compromise status
        run2_pre = assess_issuer_trust(d, "k1", signature_timestamp=1500, now=1900)
        change_pre = compare_issuer_trust(run1, run2_pre)
        self.assertTrue(change_pre.changed)
        self.assertEqual(change_pre.current_state, TrustState.HISTORICALLY_VALID)
        self.assertEqual(change_pre.reason, TrustChangeReason.KEY_COMPROMISED)
        self.assertEqual(change_pre.reason_hash, reason_digest)

        # Post-compromise signature is untrusted due to compromise
        run2_post = assess_issuer_trust(d, "k1", signature_timestamp=1800, now=1900)
        change_post = compare_issuer_trust(run1, run2_post)
        self.assertTrue(change_post.changed)
        self.assertEqual(change_post.current_state, TrustState.UNTRUSTED)
        self.assertEqual(change_post.reason, TrustChangeReason.KEY_COMPROMISED)
        self.assertEqual(change_post.reason_hash, reason_digest)

    def test_stale_directory_state_fail_closed_across_runs(self) -> None:
        d, cp = self._active_directory()
        cache = DirectoryCache(checkpoint=cp, fetched_at=1500)
        run1 = assess_issuer_trust(
            d, "k1", signature_timestamp=1500, cache=cache, high_assurance=True, now=1500
        )
        self.assertEqual(run1.state, TrustState.TRUSTED)

        stale_now = 1500 + HIGH_ASSURANCE_FRESHNESS_SECONDS + 1
        run2 = assess_issuer_trust(
            d, "k1", signature_timestamp=1500, cache=cache, high_assurance=True, now=stale_now
        )
        change = compare_issuer_trust(run1, run2)
        self.assertTrue(change.changed)
        self.assertEqual(change.previous_state, TrustState.TRUSTED)
        self.assertEqual(change.current_state, TrustState.STALE)
        self.assertEqual(change.reason, TrustChangeReason.STALE_DIRECTORY)
        self.assertEqual(run2.checkpoint_age_seconds, HIGH_ASSURANCE_FRESHNESS_SECONDS + 1)

    def test_checkpoint_rollback_across_runs_flagged_inconsistent(self) -> None:
        d, cp1 = self._active_directory()
        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(d.events[0]))
        d.append_event(e1)
        m2 = _manifest(
            [IssuerKey("k2", KEY_B, "ed25519", 2000)],
            predecessor=manifest_hash(d.current_manifest),  # type: ignore[arg-type]
            valid_from=2000,
        )
        d.publish_manifest(m2)
        cp2 = d.make_checkpoint(timestamp=2100, signature_hash=SIG)

        run1 = assess_issuer_trust(d, "k2", signature_timestamp=2100, now=2100)
        run2 = assess_issuer_trust(d, "k2", signature_timestamp=2100, now=2200)
        change = compare_issuer_trust(
            run1, run2, previous_checkpoint=cp2, current_checkpoint=cp1
        )
        self.assertTrue(change.changed)
        self.assertEqual(change.current_state, TrustState.UNTRUSTED)
        self.assertEqual(change.reason, TrustChangeReason.DIRECTORY_INCONSISTENT)
        self.assertTrue(any("rollback" in e.lower() for e in change.rollback_errors))

    def test_boundary_unknown_key_not_yet_valid_and_mismatch_errors(self) -> None:
        d, _ = self._active_directory()
        unknown = assess_issuer_trust(d, "missing", signature_timestamp=1500, now=1500)
        self.assertEqual(unknown.state, TrustState.UNTRUSTED)
        self.assertEqual(unknown.reason, TrustChangeReason.UNKNOWN_KEY)

        early = assess_issuer_trust(d, "k1", signature_timestamp=999, now=1500)
        self.assertEqual(early.state, TrustState.UNTRUSTED)
        self.assertEqual(early.reason, TrustChangeReason.NOT_YET_VALID)

        with self.assertRaises(TransparencyError):
            compare_issuer_trust(unknown, early)

    def test_trust_change_serialization_excludes_private_fields(self) -> None:
        d, _ = self._active_directory(key_valid_until=2000)
        run1 = assess_issuer_trust(d, "k1", signature_timestamp=1500, now=1500)
        run2 = assess_issuer_trust(d, "k1", signature_timestamp=2000, now=2000)
        change = compare_issuer_trust(run1, run2)
        self.assertIsInstance(run2, IssuerTrustAssessment)
        self.assertIsInstance(change, IssuerTrustChange)
        blob = str({"assessment": run2.to_dict(), "change": change.to_dict()}).lower()
        for forbidden in ("email", "legalname", "phone", "street", "employee"):
            self.assertNotIn(forbidden, blob)
        self.assertEqual(change.to_dict()["reason"], "key_expired")


class ConsistencyProofBundleTests(unittest.TestCase):
    def _build_two_checkpoint_history(
        self,
    ) -> tuple[IssuerDirectory, DirectoryCheckpoint, DirectoryCheckpoint]:
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        d = rebuild_directory(ORG, [e0])
        m1 = _manifest([IssuerKey("k1", KEY_A, "ed25519", 1000)], valid_from=1000)
        d.publish_manifest(m1)
        cp1 = d.make_checkpoint(timestamp=1500, signature_hash=SIG)

        e1 = create_rotation_event(ORG, "k2", KEY_B, "k1", 1, 2000, event_hash(e0))
        d.append_event(e1)
        e2 = DirectoryEvent(
            event_type=EventType.RETIREMENT,
            sequence=2,
            timestamp=2500,
            organization_identity_hash=ORG,
            key_id="k1",
            public_key_hash=KEY_A,
            previous_event_hash=event_hash(e1),
            reason_hash="1" * 64,
        )
        d.append_event(e2)
        m2 = _manifest(
            [IssuerKey("k2", KEY_B, "ed25519", 2000)],
            predecessor=manifest_hash(m1),
            valid_from=2000,
        )
        d.publish_manifest(m2)
        cp2 = d.make_checkpoint(timestamp=3000, signature_hash=SIG)
        return d, cp1, cp2

    def test_portable_bundle_roundtrip_and_offline_verification(self) -> None:
        d, cp1, cp2 = self._build_two_checkpoint_history()
        bundle = d.make_consistency_proof_bundle(cp1, cp2)
        self.assertEqual(len(bundle.intervening_events), 2)
        self.assertEqual(
            advance_tree_head(cp1.tree_head_hash, bundle.intervening_events),
            cp2.tree_head_hash,
        )

        # Serialize to canonical JSON and verify completely offline (no directory).
        raw_json = bundle.to_json()
        restored = ConsistencyProofBundle.from_json(raw_json)
        self.assertEqual(
            consistency_proof_bundle_hash(bundle),
            consistency_proof_bundle_hash(restored),
        )
        self.assertEqual(canonicalize_consistency_proof_bundle(restored), raw_json)
        self.assertEqual(
            verify_consistency_proof_bundle(
                restored,
                expected_organization_identity_hash=ORG,
                expected_earlier_checkpoint=cp1,
            ),
            [],
        )
        self.assertIs(
            require_valid_consistency_proof_bundle(
                restored,
                expected_organization_identity_hash=ORG,
                expected_earlier_checkpoint=cp1,
            ),
            restored,
        )

    def test_zero_event_identity_bundle_and_genesis_bundle(self) -> None:
        d, cp1, _ = self._build_two_checkpoint_history()
        # Same checkpoint -> 0 intervening events
        identity_bundle = build_consistency_proof_bundle(d, cp1, cp1)
        self.assertEqual(identity_bundle.intervening_events, ())
        self.assertEqual(verify_consistency_proof_bundle(identity_bundle), [])

        # Genesis (0 events) -> cp1 (1 event)
        d_gen = IssuerDirectory(ORG)
        m0 = _manifest([], valid_from=500)
        d_gen.publish_manifest(m0)
        cp0 = d_gen.make_checkpoint(timestamp=500, signature_hash=SIG)
        e0 = create_activation_event(ORG, "k1", KEY_A, 0, 1000)
        d_gen.append_event(e0)
        m1 = _manifest(
            [IssuerKey("k1", KEY_A, "ed25519", 1000)],
            predecessor=manifest_hash(m0),
            valid_from=1000,
        )
        d_gen.publish_manifest(m1)
        cp_after = d_gen.make_checkpoint(timestamp=1200, signature_hash=SIG)
        genesis_bundle = d_gen.make_consistency_proof_bundle(cp0, cp_after)
        self.assertEqual(len(genesis_bundle.intervening_events), 1)
        self.assertEqual(verify_consistency_proof_bundle(genesis_bundle), [])

    def test_rejects_tampered_intervening_event(self) -> None:
        d, cp1, cp2 = self._build_two_checkpoint_history()
        bundle = d.make_consistency_proof_bundle(cp1, cp2)
        ev0 = bundle.intervening_events[0]
        tampered_ev0 = DirectoryEvent(
            event_type=ev0.event_type,
            sequence=ev0.sequence,
            timestamp=ev0.timestamp + 1,
            organization_identity_hash=ev0.organization_identity_hash,
            key_id=ev0.key_id,
            public_key_hash=ev0.public_key_hash,
            previous_event_hash=ev0.previous_event_hash,
            related_key_id=ev0.related_key_id,
        )
        tampered = ConsistencyProofBundle(
            earlier_checkpoint=cp1,
            later_checkpoint=cp2,
            intervening_events=(tampered_ev0, bundle.intervening_events[1]),
        )
        errors = verify_consistency_proof_bundle(tampered)
        self.assertTrue(any("broken continuity" in e.lower() for e in errors))
        with self.assertRaises(TransparencyError):
            require_valid_consistency_proof_bundle(tampered)

    def test_rejects_missing_intervening_event(self) -> None:
        d, cp1, cp2 = self._build_two_checkpoint_history()
        bundle = d.make_consistency_proof_bundle(cp1, cp2)
        truncated = ConsistencyProofBundle(
            earlier_checkpoint=cp1,
            later_checkpoint=cp2,
            intervening_events=(bundle.intervening_events[0],),
        )
        errors = verify_consistency_proof_bundle(truncated)
        self.assertTrue(any("count mismatch" in e.lower() for e in errors))

    def test_rejects_rollback_and_equivocation(self) -> None:
        d, cp1, cp2 = self._build_two_checkpoint_history()
        # Rollback: later < earlier
        with self.assertRaises(TransparencyError) as ctx:
            d.make_consistency_proof_bundle(cp2, cp1)
        self.assertIn("rollback", str(ctx.exception).lower())

        rollback_bundle = ConsistencyProofBundle(
            earlier_checkpoint=cp2,
            later_checkpoint=cp1,
            intervening_events=(),
        )
        errors = verify_consistency_proof_bundle(rollback_bundle)
        self.assertTrue(any("rollback" in e.lower() for e in errors))

        # Equivocation: same eventCount, diverging tree head
        forged_same_count = DirectoryCheckpoint(
            tree_head_hash="9" * 64,
            event_count=cp1.event_count,
            timestamp=cp1.timestamp + 10,
            organization_identity_hash=ORG,
            manifest_hash=cp1.manifest_hash,
            signature_hash=SIG,
        )
        equiv_bundle = ConsistencyProofBundle(
            earlier_checkpoint=cp1,
            later_checkpoint=forged_same_count,
            intervening_events=(),
        )
        errors = verify_consistency_proof_bundle(equiv_bundle)
        self.assertTrue(any("equivocat" in e.lower() for e in errors))

    def test_rejects_anchor_and_org_mismatch(self) -> None:
        d, cp1, cp2 = self._build_two_checkpoint_history()
        bundle = d.make_consistency_proof_bundle(cp1, cp2)
        errors = verify_consistency_proof_bundle(
            bundle,
            expected_organization_identity_hash="9" * 64,
            expected_earlier_checkpoint=cp2,
        )
        self.assertTrue(any("organizationidentityhash mismatch" in e.lower() for e in errors))
        self.assertTrue(any("expected anchor" in e.lower() for e in errors))

    def test_rejects_malformed_or_unsupported_bundle_json(self) -> None:
        with self.assertRaises(TransparencyError):
            ConsistencyProofBundle.from_json("{not-json")
        with self.assertRaises(TransparencyError):
            ConsistencyProofBundle.from_dict({"protocol": "wrong", "version": 1})
        with self.assertRaises(TransparencyError):
            ConsistencyProofBundle.from_dict(
                {"protocol": "harpocrates-issuer-key-transparency", "version": 99}
            )

    def test_bundle_preserves_privacy(self) -> None:
        d, cp1, cp2 = self._build_two_checkpoint_history()
        raw = d.make_consistency_proof_bundle(cp1, cp2).to_json().lower()
        for forbidden in ("email", "legalname", "phone", "street", "employee"):
            self.assertNotIn(forbidden, raw)


if __name__ == "__main__":
    unittest.main()
