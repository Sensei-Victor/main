//! Strict admin/issuer role separation and storage migration regression tests.
//!
//! These fixtures intentionally use synthetic hashes and addresses only. No
//! media, credentials, witness values, proof bytes, or private keys are present.

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Events as _, Ledger as _},
    vec, Address, BytesN, Env,
};

fn b32(env: &Env, value: u8) -> BytesN<32> {
    BytesN::from_array(env, &[value; 32])
}

fn setup() -> (Env, Address, Address) {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(HarpocratesRegistry, ());
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);
    (env, contract_id, admin)
}

const MAX_CPU_ROLE_CONFLICT: u64 = 2_000_000;
const MAX_MEM_ROLE_CONFLICT: u64 = 2_000_000;

#[test]
fn fresh_registry_starts_at_role_separated_schema_v2() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);

    assert_eq!(client.get_schema_version(), SchemaVersion::V2 as u32);
    assert!(client.is_admin(&admin));
    assert!(!client.is_issuer(&admin));
}

#[test]
fn separate_issuer_can_register_a_tier_three_seal() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer = Address::generate(&env);

    client.add_issuer(&admin, &issuer, &b32(&env, 0xA1));

    assert!(!client.is_admin(&issuer));
    assert!(client.is_issuer(&issuer));
    let record = client.register_seal(
        &issuer,
        &b32(&env, 0x11),
        &b32(&env, 0x12),
        &b32(&env, 0x13),
    );
    assert_eq!(record.tier, TIER_PUBLIC_SEAL);
    assert_eq!(record.issuer, Some(issuer));
}

#[test]
#[should_panic(expected = "Error(Contract, #93)")]
fn admin_cannot_be_granted_issuer_role() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);

    client.add_issuer(&admin, &admin, &b32(&env, 0xA1));
}

#[test]
fn rejected_role_assignment_has_a_bounded_budget() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    env.cost_estimate().budget().reset_unlimited();

    let result = client.try_add_issuer(&admin, &admin, &b32(&env, 0xA1));
    assert!(
        result.is_err(),
        "expected RoleConflict for admin/issuer overlap"
    );

    let budget = env.cost_estimate().budget();
    assert!(budget.cpu_instruction_cost() <= MAX_CPU_ROLE_CONFLICT);
    assert!(budget.memory_bytes_cost() <= MAX_MEM_ROLE_CONFLICT);
    assert!(!client.is_issuer(&admin));
    assert_eq!(env.events().all().events().len(), 0);
}

#[test]
#[should_panic(expected = "Error(Contract, #93)")]
fn active_issuer_cannot_be_proposed_as_admin() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer = Address::generate(&env);
    client.add_issuer(&admin, &issuer, &b32(&env, 0xA1));

    client.propose_admin(&admin, &issuer);
}

#[test]
#[should_panic(expected = "Error(Contract, #3)")]
fn issuer_cannot_manage_issuer_roles() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer = Address::generate(&env);
    let other_issuer = Address::generate(&env);
    client.add_issuer(&admin, &issuer, &b32(&env, 0xA1));

    client.add_issuer(&issuer, &other_issuer, &b32(&env, 0xA2));
}

#[test]
fn revoked_issuer_record_does_not_block_admin_transfer() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let next_admin = Address::generate(&env);
    client.add_issuer(&admin, &next_admin, &b32(&env, 0xA1));
    client.revoke_issuer(&admin, &next_admin);
    assert!(!client.is_issuer(&next_admin));

    client.propose_admin(&admin, &next_admin);
    client.accept_admin(&next_admin);

    assert!(client.is_admin(&next_admin));
    let historical_record = client.get_issuer(&next_admin).expect("record must remain");
    assert!(!historical_record.active);
}

#[test]
fn admin_transfer_preserves_disjoint_roles_and_allows_old_admin_becoming_issuer() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let next_admin = Address::generate(&env);

    client.propose_admin(&admin, &next_admin);
    client.accept_admin(&next_admin);

    assert!(!client.is_admin(&admin));
    assert!(client.is_admin(&next_admin));
    assert!(!client.is_issuer(&next_admin));

    client.add_issuer(&next_admin, &admin, &b32(&env, 0xA1));
    assert!(client.is_issuer(&admin));
    assert!(!client.is_admin(&admin));
}

fn install_legacy_conflict(
    env: &Env,
    contract_id: &Address,
    admin: &Address,
) -> (ProofRecord, BytesN<32>) {
    let video_hash = b32(env, 0x31);
    let metadata_hash = b32(env, 0x32);
    let proof_id = b32(env, 0x33);
    let legacy_proof = ProofRecord {
        video_hash: video_hash.clone(),
        metadata_hash,
        tier: TIER_PUBLIC_SEAL,
        status: STATUS_REGISTERED,
        created_at: 1_700_000_000,
        expires_at: 0,
        source: None,
        issuer: Some(admin.clone()),
        nullifier: None,
        batch_size: 0,
    };

    env.as_contract(contract_id, || {
        env.storage()
            .persistent()
            .set(&DataKey::SchemaVersion, &(SchemaVersion::V1 as u32));
        env.storage().persistent().set(
            &DataKey::Issuer(admin.clone()),
            &IssuerRecord {
                metadata_hash: b32(env, 0xA1),
                active: true,
            },
        );
        env.storage()
            .persistent()
            .set(&DataKey::Proof(proof_id.clone()), &legacy_proof);
        env.storage()
            .persistent()
            .set(&DataKey::Video(video_hash), &proof_id);
    });

    (legacy_proof, proof_id)
}

#[test]
fn v2_migration_revokes_only_conflicting_authority_and_preserves_stored_evidence() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let (legacy_proof, proof_id) = install_legacy_conflict(&env, &contract_id, &admin);
    let _ = env.events().all();

    assert_eq!(client.get_schema_version(), SchemaVersion::V1 as u32);
    client.upgrade_storage(&admin);
    let events = env.events().all();

    assert_eq!(client.get_schema_version(), SchemaVersion::V2 as u32);
    let issuer = client
        .get_issuer(&admin)
        .expect("issuer metadata must remain");
    assert!(!issuer.active);
    assert_eq!(issuer.metadata_hash, b32(&env, 0xA1));
    assert_eq!(client.get_proof(&proof_id), Some(legacy_proof));
    assert!(!client.is_issuer(&admin));
    assert!(client.is_admin(&admin));

    // IssuerRevoked and SchemaUpgraded are emitted, with no media or proof data.
    let raw_events = events.events();
    assert_eq!(raw_events.len(), 2);
    let revoke_topics = event_test_utils::symbol_topics(&raw_events[0]);
    assert_eq!(revoke_topics[0].as_str(), "issuer");
    assert_eq!(revoke_topics[1].as_str(), "revoke");
    let upgrade_topics = event_test_utils::symbol_topics(&raw_events[1]);
    assert_eq!(upgrade_topics[0].as_str(), "schema");
    assert_eq!(upgrade_topics[1].as_str(), "upgrade");
    assert_eq!(
        event_test_utils::event_u32_field(&raw_events[1], "previous"),
        Some(SchemaVersion::V1 as u32)
    );
    assert_eq!(
        event_test_utils::event_u32_field(&raw_events[1], "current"),
        Some(SchemaVersion::V2 as u32)
    );

    // Migration is idempotent: no repeated revocation or schema event.
    client.upgrade_storage(&admin);
    assert_eq!(env.events().all().events().len(), 0);
}

#[test]
fn v2_migration_preserves_non_conflicting_issuer_authority() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer = Address::generate(&env);
    client.add_issuer(&admin, &issuer, &b32(&env, 0xA1));
    env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .set(&DataKey::SchemaVersion, &(SchemaVersion::V1 as u32));
    });
    let _ = env.events().all();

    client.upgrade_storage(&admin);
    let events = env.events().all();

    assert_eq!(client.get_schema_version(), SchemaVersion::V2 as u32);
    assert!(client.is_issuer(&issuer));
    assert_eq!(
        client.get_issuer(&issuer).unwrap().metadata_hash,
        b32(&env, 0xA1)
    );
    // Only SchemaUpgraded is emitted when no authority conflicts.
    let raw_events = events.events();
    assert_eq!(raw_events.len(), 1);
    let upgrade_topics = event_test_utils::symbol_topics(&raw_events[0]);
    assert_eq!(upgrade_topics[0].as_str(), "schema");
    assert_eq!(upgrade_topics[1].as_str(), "upgrade");
}

#[test]
#[should_panic(expected = "Error(Contract, #93)")]
fn legacy_admin_issuer_record_cannot_seal_before_migration_runs() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    install_legacy_conflict(&env, &contract_id, &admin);

    client.register_seal(&admin, &b32(&env, 0x41), &b32(&env, 0x42), &b32(&env, 0x43));
}

// ---------------------------------------------------------------------------
// Issuer metadata update tests
// ---------------------------------------------------------------------------

#[test]
fn update_issuer_metadata_succeeds_and_emits_event_once() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer = Address::generate(&env);
    let initial_hash = b32(&env, 0x11);
    let updated_hash = b32(&env, 0x22);

    client.add_issuer(&admin, &issuer, &initial_hash);
    let before = client.get_issuer(&issuer).unwrap();
    assert_eq!(before.metadata_hash, initial_hash);
    assert!(before.active);

    client.update_issuer_metadata(&admin, &issuer, &updated_hash);
    assert_eq!(
        event_test_utils::count_events(&env, &["issuer", "metadata"]),
        1
    );

    let after = client.get_issuer(&issuer).unwrap();
    assert_eq!(after.metadata_hash, updated_hash);
    assert!(after.active); // only metadata hash changes
}

#[test]
#[should_panic(expected = "Error(Contract, #8)")] // UnknownIssuer
fn update_issuer_metadata_fails_for_unknown_issuer() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let unknown = Address::generate(&env);

    client.update_issuer_metadata(&admin, &unknown, &b32(&env, 0x33));
}

#[test]
#[should_panic(expected = "Error(Contract, #8)")] // UnknownIssuer
fn update_issuer_metadata_fails_for_revoked_issuer() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer = Address::generate(&env);

    client.add_issuer(&admin, &issuer, &b32(&env, 0x11));
    client.revoke_issuer(&admin, &issuer);

    client.update_issuer_metadata(&admin, &issuer, &b32(&env, 0x33));
}

#[test]
#[should_panic(expected = "Error(Contract, #3)")] // Unauthorized
fn update_issuer_metadata_fails_for_non_admin_caller() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer = Address::generate(&env);
    let stranger = Address::generate(&env);

    client.add_issuer(&admin, &issuer, &b32(&env, 0x11));

    client.update_issuer_metadata(&stranger, &issuer, &b32(&env, 0x33));
}

// ---------------------------------------------------------------------------
// Role-change intent digest (#1184)
// ---------------------------------------------------------------------------
//
// The digest binds the approved (action, target, payload) tuple. These tests
// prove that a substitute target/action/payload at execute time reverts with
// IntentDigestMismatch (113), a missing digest reverts with
// MissingIntentDigest (114), and the emergency timelock path is not a bypass.

#[test]
fn council_intent_digest_happy_path_sets_verifier() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let m1 = Address::generate(&env);
    let m2 = Address::generate(&env);
    let mut members = SorobanVec::new(&env);
    members.push_back(m1.clone());
    members.push_back(m2.clone());
    client.set_admin_council(&admin, &members, &2u32);
    env.ledger()
        .set_timestamp(DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1_000); // council activates after the timelock
    let target = Address::generate(&env);
    let payload = b32(&env, 0x01);
    let id = client.propose_council_action(&m1, &1u32, &target, &payload);
    client.approve_council_proposal(&m1, &id);
    client.approve_council_proposal(&m2, &id);
    client.execute_council_proposal(&m2, &id);
    assert_eq!(client.get_verifier(), Some(target));
}

#[test]
#[should_panic(expected = "Error(Contract, #113)")]
fn council_execute_rejects_substituted_target() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let m1 = Address::generate(&env);
    let m2 = Address::generate(&env);
    let mut members = SorobanVec::new(&env);
    members.push_back(m1.clone());
    members.push_back(m2.clone());
    client.set_admin_council(&admin, &members, &2u32);
    env.ledger()
        .set_timestamp(DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1_000); // council activates after the timelock
    let target = Address::generate(&env);
    let payload = b32(&env, 0x01);
    let id = client.propose_council_action(&m1, &1u32, &target, &payload);
    client.approve_council_proposal(&m1, &id);
    client.approve_council_proposal(&m2, &id);
    // Attacker substitutes the target on the stored proposal.
    env.as_contract(&contract_id, || {
        let mut p: CouncilProposal = env
            .storage()
            .persistent()
            .get(&DataKey::CouncilProposal(id))
            .unwrap();
        p.target = Address::generate(&env);
        env.storage()
            .persistent()
            .set(&DataKey::CouncilProposal(id), &p);
    });
    client.execute_council_proposal(&m2, &id);
}

#[test]
#[should_panic(expected = "Error(Contract, #113)")]
fn council_execute_rejects_substituted_payload() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let m1 = Address::generate(&env);
    let m2 = Address::generate(&env);
    let mut members = SorobanVec::new(&env);
    members.push_back(m1.clone());
    members.push_back(m2.clone());
    client.set_admin_council(&admin, &members, &2u32);
    env.ledger()
        .set_timestamp(DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1_000); // council activates after the timelock
    let target = Address::generate(&env);
    let payload = b32(&env, 0x01);
    let id = client.propose_council_action(&m1, &1u32, &target, &payload);
    client.approve_council_proposal(&m1, &id);
    client.approve_council_proposal(&m2, &id);
    env.as_contract(&contract_id, || {
        let mut p: CouncilProposal = env
            .storage()
            .persistent()
            .get(&DataKey::CouncilProposal(id))
            .unwrap();
        p.payload = b32(&env, 0xFF);
        env.storage()
            .persistent()
            .set(&DataKey::CouncilProposal(id), &p);
    });
    client.execute_council_proposal(&m2, &id);
}

#[test]
#[should_panic(expected = "Error(Contract, #113)")]
fn council_execute_rejects_substituted_action() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let m1 = Address::generate(&env);
    let m2 = Address::generate(&env);
    let mut members = SorobanVec::new(&env);
    members.push_back(m1.clone());
    members.push_back(m2.clone());
    client.set_admin_council(&admin, &members, &2u32);
    env.ledger()
        .set_timestamp(DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1_000); // council activates after the timelock
    let target = Address::generate(&env);
    let payload = b32(&env, 0x01);
    let id = client.propose_council_action(&m1, &1u32, &target, &payload);
    client.approve_council_proposal(&m1, &id);
    client.approve_council_proposal(&m2, &id);
    env.as_contract(&contract_id, || {
        let mut p: CouncilProposal = env
            .storage()
            .persistent()
            .get(&DataKey::CouncilProposal(id))
            .unwrap();
        p.action = 2u32;
        env.storage()
            .persistent()
            .set(&DataKey::CouncilProposal(id), &p);
    });
    client.execute_council_proposal(&m2, &id);
}

#[test]
#[should_panic(expected = "Error(Contract, #114)")]
fn council_execute_rejects_missing_intent() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let m1 = Address::generate(&env);
    let m2 = Address::generate(&env);
    let mut members = SorobanVec::new(&env);
    members.push_back(m1.clone());
    members.push_back(m2.clone());
    client.set_admin_council(&admin, &members, &2u32);
    env.ledger()
        .set_timestamp(DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1_000); // council activates after the timelock
    let target = Address::generate(&env);
    let payload = b32(&env, 0x01);
    let id = client.propose_council_action(&m1, &1u32, &target, &payload);
    client.approve_council_proposal(&m1, &id);
    client.approve_council_proposal(&m2, &id);
    env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .remove(&DataKey::CouncilIntent(id));
    });
    client.execute_council_proposal(&m2, &id);
}

#[test]
fn timelock_intent_digest_happy_path() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    env.ledger().set_timestamp(1_000);
    let target = Address::generate(&env);
    let payload = b32(&env, 0x01);
    let id = client.propose_timelocked_action(&admin, &1u32, &target, &payload);
    let delay = client.get_timelock_min_delay_secs();
    env.ledger().set_timestamp(1_000 + delay + 1);
    client.execute_timelocked_proposal(&admin, &id);
    assert_eq!(client.get_verifier(), Some(target));
}

#[test]
#[should_panic(expected = "Error(Contract, #113)")]
fn timelock_execute_rejects_substituted_target() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    env.ledger().set_timestamp(1_000);
    let target = Address::generate(&env);
    let payload = b32(&env, 0x01);
    let id = client.propose_timelocked_action(&admin, &1u32, &target, &payload);
    let delay = client.get_timelock_min_delay_secs();
    env.ledger().set_timestamp(1_000 + delay + 1);
    env.as_contract(&contract_id, || {
        let mut p: TimelockProposal = env
            .storage()
            .persistent()
            .get(&DataKey::Proposal(id))
            .unwrap();
        p.target = Address::generate(&env);
        env.storage().persistent().set(&DataKey::Proposal(id), &p);
    });
    client.execute_timelocked_proposal(&admin, &id);
}

#[test]
#[should_panic(expected = "Error(Contract, #114)")]
fn timelock_execute_rejects_missing_intent() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    env.ledger().set_timestamp(1_000);
    let target = Address::generate(&env);
    let payload = b32(&env, 0x01);
    let id = client.propose_timelocked_action(&admin, &1u32, &target, &payload);
    let delay = client.get_timelock_min_delay_secs();
    env.ledger().set_timestamp(1_000 + delay + 1);
    env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .remove(&DataKey::TimelockIntent(id));
    });
    client.execute_timelocked_proposal(&admin, &id);
}

#[test]
#[should_panic(expected = "Error(Contract, #113)")]
fn emergency_timelock_execute_rejects_substituted_target() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    env.ledger().set_timestamp(1_000);
    let target = Address::generate(&env);
    let payload = b32(&env, 0x01);
    let id = client.propose_timelocked_action(&admin, &1u32, &target, &payload);
    env.as_contract(&contract_id, || {
        let mut p: TimelockProposal = env
            .storage()
            .persistent()
            .get(&DataKey::Proposal(id))
            .unwrap();
        p.target = Address::generate(&env);
        env.storage().persistent().set(&DataKey::Proposal(id), &p);
    });
    client.emergency_execute_timelock(&admin, &id);
}

// ---------------------------------------------------------------------------
// Role invitation expiry read-only inspection tests
// ---------------------------------------------------------------------------

#[test]
fn role_invitation_reports_nonexistent_active_and_expired_without_mutating_state() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate = Address::generate(&env);

    // 1. Nonexistent before any proposal.
    assert_eq!(
        client.get_role_invitation(),
        RoleInvitationView {
            status: RoleInvitationStatus::Nonexistent,
            pending_admin: None,
            expires_at: 0,
        }
    );
    assert_eq!(client.get_pending_admin(), None);

    // 2. Active with explicit expiry window.
    env.ledger().set_timestamp(1_700_000_000);
    client.propose_admin_with_expiry(&admin, &candidate, &600);
    let expected_expiry = 1_700_000_600;

    assert_eq!(
        client.get_role_invitation(),
        RoleInvitationView {
            status: RoleInvitationStatus::Active,
            pending_admin: Some(candidate.clone()),
            expires_at: expected_expiry,
        }
    );
    assert_eq!(client.get_pending_admin(), Some(candidate.clone()));

    // Still active 1 second before expiry.
    env.ledger().set_timestamp(expected_expiry - 1);
    assert_eq!(
        client.get_role_invitation().status,
        RoleInvitationStatus::Active
    );
    assert_eq!(client.get_pending_admin(), Some(candidate.clone()));

    // 3. Expired at the exact expiry boundary (`now == expires_at`).
    env.ledger().set_timestamp(expected_expiry);
    let _ = env.events().all();

    let first_view = client.get_role_invitation();
    assert_eq!(
        first_view,
        RoleInvitationView {
            status: RoleInvitationStatus::Expired,
            pending_admin: Some(candidate.clone()),
            expires_at: expected_expiry,
        }
    );
    assert_eq!(client.get_pending_admin(), None);

    // Repeated reads remain consistent and emit no events or hidden cleanup writes.
    assert_eq!(client.get_role_invitation(), first_view);
    assert_eq!(client.get_pending_admin(), None);
    assert_eq!(env.events().all().events().len(), 0);
    env.as_contract(&contract_id, || {
        assert_eq!(
            env.storage()
                .persistent()
                .get::<_, Address>(&DataKey::PendingAdmin),
            Some(candidate.clone())
        );
        assert_eq!(
            env.storage()
                .persistent()
                .get::<_, u64>(&DataKey::PendingAdminExpiry),
            Some(expected_expiry)
        );
    });

    // Accepting an expired invitation fails closed without mutating storage.
    let accept_result = client.try_accept_admin(&candidate);
    assert!(accept_result.is_err());
    assert_eq!(client.get_role_invitation(), first_view);

    // Explicit cancellation clears both keys and returns to Nonexistent.
    client.cancel_admin_transfer(&admin);
    assert_eq!(
        client.get_role_invitation(),
        RoleInvitationView {
            status: RoleInvitationStatus::Nonexistent,
            pending_admin: None,
            expires_at: 0,
        }
    );
    env.as_contract(&contract_id, || {
        assert!(!env.storage().persistent().has(&DataKey::PendingAdmin));
        assert!(!env.storage().persistent().has(&DataKey::PendingAdminExpiry));
    });
}

#[test]
fn legacy_propose_admin_without_expiry_remains_active_and_compatible() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate = Address::generate(&env);

    env.ledger().set_timestamp(1_700_000_000);
    client.propose_admin(&admin, &candidate);

    // Advances far in the future; legacy proposal has no expiry (`expires_at == 0`).
    env.ledger().set_timestamp(1_900_000_000);
    assert_eq!(
        client.get_role_invitation(),
        RoleInvitationView {
            status: RoleInvitationStatus::Active,
            pending_admin: Some(candidate.clone()),
            expires_at: 0,
        }
    );
    assert_eq!(client.get_pending_admin(), Some(candidate.clone()));

    client.accept_admin(&candidate);
    assert!(client.is_admin(&candidate));
    assert_eq!(
        client.get_role_invitation().status,
        RoleInvitationStatus::Nonexistent
    );
}

#[test]
fn active_expiring_invitation_can_be_accepted_before_expiry() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate = Address::generate(&env);

    env.ledger().set_timestamp(1_700_000_000);
    client.propose_admin_with_expiry(&admin, &candidate, &300);
    env.ledger().set_timestamp(1_700_000_299);

    client.accept_admin(&candidate);
    assert!(client.is_admin(&candidate));
    assert_eq!(
        client.get_role_invitation(),
        RoleInvitationView {
            status: RoleInvitationStatus::Nonexistent,
            pending_admin: None,
            expires_at: 0,
        }
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #115)")] // InvalidRoleInvitationExpiry
fn propose_admin_with_expiry_rejects_zero_duration() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate = Address::generate(&env);

    client.propose_admin_with_expiry(&admin, &candidate, &0);
}

#[test]
#[should_panic(expected = "Error(Contract, #115)")] // InvalidRoleInvitationExpiry
fn propose_admin_with_expiry_rejects_duration_above_cap() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate = Address::generate(&env);

    client.propose_admin_with_expiry(&admin, &candidate, &(MAX_ROLE_INVITATION_TTL_SECS + 1));
}

// ---------------------------------------------------------------------------
// Institutional role revocation readiness report tests (#1193)
// ---------------------------------------------------------------------------

#[test]
fn test_readiness_report_for_unregistered_account_is_cleanly_not_ready() {
    let (env, contract_id, _admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let unknown = Address::generate(&env);

    let report = client.get_role_revocation_readiness(&unknown);
    assert_eq!(report.role, unknown);
    assert_eq!(report.role_address(), &unknown);
    assert!(!report.is_issuer);
    assert!(!report.is_active_issuer);
    assert!(!report.is_council_member);
    assert!(!report.is_admin);
    assert_eq!(report.delegations_affected, 0);
    assert_eq!(report.outstanding_approvals, 0);
    assert_eq!(report.pending_revocation_proposals, 0);
    assert_eq!(report.revocation_proposal_approvals, 0);
    assert!(!report.has_active_rotation_grace);
    assert!(!report.council_governance_active);
    assert!(!report.revocation_ready);
    assert!(!report.is_ready());
}

#[test]
fn test_readiness_report_for_active_issuer_single_admin_policy() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer = Address::generate(&env);

    client.add_issuer(&admin, &issuer, &b32(&env, 0xA1));

    let report = client.get_role_revocation_readiness(&issuer);
    assert_eq!(report.role, issuer);
    assert!(report.is_issuer);
    assert!(report.is_active_issuer);
    assert!(!report.is_council_member);
    assert!(!report.is_admin);
    assert_eq!(report.delegations_affected, 0);
    assert_eq!(report.outstanding_approvals, 0);
    assert_eq!(report.pending_revocation_proposals, 0);
    assert_eq!(report.revocation_proposal_approvals, 0);
    assert!(!report.has_active_rotation_grace);
    assert!(!report.council_governance_active);
    assert!(report.revocation_ready);
    assert!(report.is_ready());
}

#[test]
fn test_readiness_report_identifies_affected_delegations_and_post_revocation_state() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer = Address::generate(&env);
    let delegate1 = Address::generate(&env);
    let delegate2 = Address::generate(&env);

    client.add_issuer(&admin, &issuer, &b32(&env, 0xA1));
    client.grant_delegation(&issuer, &delegate1, &DELEGATION_SCOPE_REGISTER_SEAL, &3600);
    client.grant_delegation(&issuer, &delegate2, &DELEGATION_SCOPE_REGISTER_SEAL, &7200);

    let report = client.get_role_revocation_readiness(&issuer);
    assert!(report.is_active_issuer);
    assert_eq!(report.delegations_affected, 2);
    assert!(report.revocation_ready);

    // Revoke issuer
    client.revoke_issuer(&admin, &issuer);

    let post_report = client.get_role_revocation_readiness(&issuer);
    assert!(post_report.is_issuer);
    assert!(!post_report.is_active_issuer);
    assert_eq!(post_report.delegations_affected, 2);
    assert!(!post_report.revocation_ready);
}

#[test]
fn test_readiness_report_identifies_active_rotation_grace() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let previous_issuer = Address::generate(&env);
    let replacement_issuer = Address::generate(&env);

    client.add_issuer(&admin, &previous_issuer, &b32(&env, 0xA1));
    client.add_issuer(&admin, &replacement_issuer, &b32(&env, 0xA2));
    client.rotate_issuer(&admin, &previous_issuer, &replacement_issuer, &86_400);

    let report = client.get_role_revocation_readiness(&previous_issuer);
    assert!(report.is_issuer);
    assert!(!report.is_active_issuer);
    assert!(report.has_active_rotation_grace);
    assert!(!report.revocation_ready);

    let repl_report = client.get_role_revocation_readiness(&replacement_issuer);
    assert!(repl_report.is_issuer);
    assert!(repl_report.is_active_issuer);
    assert!(!repl_report.has_active_rotation_grace);
    assert!(repl_report.revocation_ready);
}

#[test]
fn test_readiness_report_preserves_council_revocation_policy_and_approvals() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer = Address::generate(&env);
    let m1 = Address::generate(&env);
    let m2 = Address::generate(&env);
    let m3 = Address::generate(&env);

    client.add_issuer(&admin, &issuer, &b32(&env, 0xA1));

    // Configure 2-of-3 council and advance time past delay
    let members = vec![&env, m1.clone(), m2.clone(), m3.clone()];
    client.set_admin_council(&admin, &members, &2);
    env.ledger()
        .set_timestamp(env.ledger().timestamp() + DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1);

    // With active council, single-admin direct revocation is blocked
    let report_before = client.get_role_revocation_readiness(&issuer);
    assert!(report_before.council_governance_active);
    assert_eq!(report_before.pending_revocation_proposals, 0);
    assert_eq!(report_before.revocation_proposal_approvals, 0);
    assert!(
        !report_before.revocation_ready,
        "cannot revoke directly under active council"
    );

    // Council member m1 proposes revocation
    let proposal_id = client.propose_council_action(
        &m1,
        &(CouncilAction::RevokeIssuer as u32),
        &issuer,
        &b32(&env, 0x00),
    );
    client.approve_council_proposal(&m1, &proposal_id);

    // Proposal created: 1 approval, threshold 2 not met
    let report_proposed = client.get_role_revocation_readiness(&issuer);
    assert_eq!(report_proposed.pending_revocation_proposals, 1);
    assert_eq!(report_proposed.revocation_proposal_approvals, 1);
    assert!(!report_proposed.revocation_ready, "threshold 2 not yet met");

    // Council member m2 approves proposal: threshold 2 met!
    client.approve_council_proposal(&m2, &proposal_id);
    let report_approved = client.get_role_revocation_readiness(&issuer);
    assert_eq!(report_approved.pending_revocation_proposals, 1);
    assert_eq!(report_approved.revocation_proposal_approvals, 2);
    assert!(
        report_approved.revocation_ready,
        "threshold met, ready for execution"
    );

    // Execute proposal
    client.execute_council_proposal(&m1, &proposal_id);
    let report_after = client.get_role_revocation_readiness(&issuer);
    assert!(!report_after.is_active_issuer);
    assert_eq!(report_after.pending_revocation_proposals, 0);
    assert!(!report_after.revocation_ready);
}

#[test]
fn test_readiness_report_identifies_council_member_outstanding_approvals() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let m1 = Address::generate(&env);
    let m2 = Address::generate(&env);
    let verifier = Address::generate(&env);

    let members = vec![&env, m1.clone(), m2.clone()];
    client.set_admin_council(&admin, &members, &2);
    env.ledger()
        .set_timestamp(env.ledger().timestamp() + DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1);

    let report_initial = client.get_role_revocation_readiness(&m1);
    assert!(report_initial.is_council_member);
    assert_eq!(report_initial.outstanding_approvals, 0);

    // m1 proposes an action
    let proposal_id = client.propose_council_action(
        &m1,
        &(CouncilAction::SetVerifier as u32),
        &verifier,
        &b32(&env, 0x00),
    );
    client.approve_council_proposal(&m1, &proposal_id);

    let report_active = client.get_role_revocation_readiness(&m1);
    assert_eq!(report_active.outstanding_approvals, 1);

    // Cancel proposal -> outstanding approvals drops to 0
    client.cancel_council_proposal(&m1, &proposal_id);
    let report_cancelled = client.get_role_revocation_readiness(&m1);
    assert_eq!(report_cancelled.outstanding_approvals, 0);
}

// ---------------------------------------------------------------------------
// Institutional authority history tests
// ---------------------------------------------------------------------------

#[test]
fn initial_admin_records_authority_history() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);

    assert_eq!(client.get_authority_history_count(), 1);
    assert_eq!(client.get_approver_history_count(&admin), 1);

    let entry = client
        .get_authority_history_at(&1)
        .expect("entry must exist");
    assert_eq!(entry.reference, 1);
    assert_eq!(entry.approver, admin);
    assert_eq!(entry.role, ROLE_ADMIN);
    assert_eq!(entry.transition, TRANSITION_INITIALIZED);
    assert_eq!(entry.actor, Some(admin.clone()));
    assert_eq!(entry.metadata_hash, None);
    assert_eq!(entry.ledger_timestamp, env.ledger().timestamp());

    let page = client.get_authority_history(&0, &MAX_AUTHORITY_HISTORY_PAGE);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries.get(0).unwrap(), entry);
    assert_eq!(page.next_offset, 1);
    assert_eq!(page.next_cursor, None);
    assert_eq!(page.total, 1);

    let alias_page = client.get_authority_history(&0, &MAX_AUTHORITY_HISTORY_PAGE);
    assert_eq!(alias_page, page);

    let approver_page =
        client.get_approver_authority_history(&admin, &0, &MAX_AUTHORITY_HISTORY_PAGE);
    assert_eq!(approver_page.entries.len(), 1);
    assert_eq!(approver_page.entries.get(0).unwrap(), entry);
    assert_eq!(approver_page.total, 1);
    assert_eq!(approver_page.next_cursor, None);
}

#[test]
fn admin_transfer_lifecycle_records_authority_transitions() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let next_admin = Address::generate(&env);

    // Propose admin
    client.propose_admin(&admin, &next_admin);
    assert_eq!(client.get_authority_history_count(), 2);
    assert_eq!(client.get_approver_history_count(&next_admin), 1);

    let prop_entry = client.get_authority_history_at(&2).unwrap();
    assert_eq!(prop_entry.reference, 2);
    assert_eq!(prop_entry.approver, next_admin);
    assert_eq!(prop_entry.role, ROLE_ADMIN);
    assert_eq!(prop_entry.transition, TRANSITION_PROPOSED);
    assert_eq!(prop_entry.actor, Some(admin.clone()));

    // Cancel proposal
    client.cancel_admin_transfer(&admin);
    assert_eq!(client.get_authority_history_count(), 3);
    assert_eq!(client.get_approver_history_count(&next_admin), 2);

    let cancel_entry = client.get_authority_history_at(&3).unwrap();
    assert_eq!(cancel_entry.reference, 3);
    assert_eq!(cancel_entry.approver, next_admin);
    assert_eq!(cancel_entry.role, ROLE_ADMIN);
    assert_eq!(cancel_entry.transition, TRANSITION_CANCELLED);
    assert_eq!(cancel_entry.actor, Some(admin.clone()));

    // Propose again and accept
    client.propose_admin(&admin, &next_admin);
    client.accept_admin(&next_admin);

    // Entry 4: second proposal
    let prop2 = client.get_authority_history_at(&4).unwrap();
    assert_eq!(prop2.reference, 4);
    assert_eq!(prop2.transition, TRANSITION_PROPOSED);

    // Entry 5: old admin revoked
    let old_revoked = client.get_authority_history_at(&5).unwrap();
    assert_eq!(old_revoked.reference, 5);
    assert_eq!(old_revoked.approver, admin);
    assert_eq!(old_revoked.role, ROLE_ADMIN);
    assert_eq!(old_revoked.transition, TRANSITION_REVOKED);
    assert_eq!(old_revoked.actor, Some(next_admin.clone()));

    // Entry 6 is actually reference 6 if previous admin revocation was 5, let's verify total
    assert_eq!(client.get_authority_history_count(), 6);
    let new_accepted = client.get_authority_history_at(&6).unwrap();
    assert_eq!(new_accepted.reference, 6);
    assert_eq!(new_accepted.approver, next_admin);
    assert_eq!(new_accepted.role, ROLE_ADMIN);
    assert_eq!(new_accepted.transition, TRANSITION_ACCEPTED);
    assert_eq!(new_accepted.actor, Some(next_admin.clone()));

    // Verify per-approver counts
    assert_eq!(client.get_approver_history_count(&admin), 2); // init (1) + revoked (5)
    assert_eq!(client.get_approver_history_count(&next_admin), 4); // prop (2) + cancel (3) + prop (4) + accept (6)
}

#[test]
fn issuer_lifecycle_records_authority_history_with_metadata_hash() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let issuer1 = Address::generate(&env);
    let issuer2 = Address::generate(&env);
    let meta1 = b32(&env, 0x11);
    let meta2 = b32(&env, 0x22);
    let meta3 = b32(&env, 0x33);

    // Add issuer
    client.add_issuer(&admin, &issuer1, &meta1);
    let add_entry = client.get_authority_history_at(&2).unwrap();
    assert_eq!(add_entry.reference, 2);
    assert_eq!(add_entry.approver, issuer1);
    assert_eq!(add_entry.role, ROLE_ISSUER);
    assert_eq!(add_entry.transition, TRANSITION_ADDED);
    assert_eq!(add_entry.actor, Some(admin.clone()));
    assert_eq!(add_entry.metadata_hash, Some(meta1));

    // Update issuer metadata
    client.update_issuer_metadata(&admin, &issuer1, &meta2);
    let update_entry = client.get_authority_history_at(&3).unwrap();
    assert_eq!(update_entry.reference, 3);
    assert_eq!(update_entry.approver, issuer1);
    assert_eq!(update_entry.role, ROLE_ISSUER);
    assert_eq!(update_entry.transition, TRANSITION_METADATA_UPDATED);
    assert_eq!(update_entry.actor, Some(admin.clone()));
    assert_eq!(update_entry.metadata_hash, Some(meta2));

    // Add replacement issuer and rotate
    client.add_issuer(&admin, &issuer2, &meta3);
    let expires_at = client.rotate_issuer(&admin, &issuer1, &issuer2, &3600);

    let rotate_entry = client.get_authority_history_at(&5).unwrap();
    assert_eq!(rotate_entry.reference, 5);
    assert_eq!(rotate_entry.approver, issuer1);
    assert_eq!(rotate_entry.role, ROLE_ISSUER);
    assert_eq!(rotate_entry.transition, TRANSITION_ROTATED);
    assert_eq!(rotate_entry.actor, Some(admin.clone()));

    // Finalize rotation after grace expires
    env.ledger().set_timestamp(expires_at + 1);
    client.finalize_issuer_rotation(&issuer1);

    let fin_entry = client.get_authority_history_at(&7).unwrap();
    assert_eq!(fin_entry.reference, 7);
    assert_eq!(fin_entry.approver, issuer1);
    assert_eq!(fin_entry.role, ROLE_ISSUER);
    assert_eq!(fin_entry.transition, TRANSITION_FINALIZED);

    // Revoke replacement issuer
    client.revoke_issuer(&admin, &issuer2);
    let revoke_entry = client.get_authority_history_at(&8).unwrap();
    assert_eq!(revoke_entry.reference, 8);
    assert_eq!(revoke_entry.approver, issuer2);
    assert_eq!(revoke_entry.role, ROLE_ISSUER);
    assert_eq!(revoke_entry.transition, TRANSITION_REVOKED);
    assert_eq!(revoke_entry.actor, Some(admin));
}

#[test]
fn guardian_lifecycle_records_authority_history() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let guardian = Address::generate(&env);

    client.set_guardian(&admin, &guardian);
    let set_entry = client.get_authority_history_at(&2).unwrap();
    assert_eq!(set_entry.reference, 2);
    assert_eq!(set_entry.approver, guardian);
    assert_eq!(set_entry.role, ROLE_GUARDIAN);
    assert_eq!(set_entry.transition, TRANSITION_ADDED);
    assert_eq!(set_entry.actor, Some(admin.clone()));

    client.clear_guardian(&admin);
    let clear_entry = client.get_authority_history_at(&3).unwrap();
    assert_eq!(clear_entry.reference, 3);
    assert_eq!(clear_entry.approver, guardian);
    assert_eq!(clear_entry.role, ROLE_GUARDIAN);
    assert_eq!(clear_entry.transition, TRANSITION_REVOKED);
    assert_eq!(clear_entry.actor, Some(admin));
}

#[test]
fn bounded_pagination_and_cursor_navigation() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);

    // Init already recorded reference 1
    // Add 4 issuers -> total 5 transitions
    for i in 1..=4 {
        let issuer = Address::generate(&env);
        client.add_issuer(&admin, &issuer, &b32(&env, i));
    }
    assert_eq!(client.get_authority_history_count(), 5);

    // Page 1: offset 0, limit 2 -> entries 1, 2
    let p1 = client.get_authority_history(&0, &2);
    assert_eq!(p1.entries.len(), 2);
    assert_eq!(p1.entries.get(0).unwrap().reference, 1);
    assert_eq!(p1.entries.get(1).unwrap().reference, 2);
    assert_eq!(p1.next_offset, 2);
    assert_eq!(p1.next_cursor, Some(2));
    assert_eq!(p1.total, 5);

    // Page 2: offset 2, limit 2 -> entries 3, 4
    let p2 = client.get_authority_history(&p1.next_offset, &2);
    assert_eq!(p2.entries.len(), 2);
    assert_eq!(p2.entries.get(0).unwrap().reference, 3);
    assert_eq!(p2.entries.get(1).unwrap().reference, 4);
    assert_eq!(p2.next_offset, 4);
    assert_eq!(p2.next_cursor, Some(4));

    // Page 3: offset 4, limit 2 -> entry 5 (end reached)
    let p3 = client.get_authority_history(&p2.next_offset, &2);
    assert_eq!(p3.entries.len(), 1);
    assert_eq!(p3.entries.get(0).unwrap().reference, 5);
    assert_eq!(p3.next_offset, 5);
    assert_eq!(p3.next_cursor, None);

    // Page 4: offset 5, limit 2 -> empty
    let p4 = client.get_authority_history(&5, &2);
    assert_eq!(p4.entries.len(), 0);
    assert_eq!(p4.next_cursor, None);
    assert_eq!(p4.total, 5);
}

#[test]
fn approver_history_avoids_unbounded_iteration() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let target_issuer = Address::generate(&env);

    // Add noise entries for other issuers
    for i in 1..=3 {
        let other = Address::generate(&env);
        client.add_issuer(&admin, &other, &b32(&env, i));
    }

    // Add target issuer and update metadata
    client.add_issuer(&admin, &target_issuer, &b32(&env, 0xAA));
    client.update_issuer_metadata(&admin, &target_issuer, &b32(&env, 0xBB));

    // Add more noise
    let noise = Address::generate(&env);
    client.add_issuer(&admin, &noise, &b32(&env, 0xCC));

    assert_eq!(client.get_authority_history_count(), 7);
    assert_eq!(client.get_approver_history_count(&target_issuer), 2);

    let page = client.get_approver_authority_history(&target_issuer, &0, &50);
    assert_eq!(page.entries.len(), 2);
    assert_eq!(page.entries.get(0).unwrap().approver, target_issuer);
    assert_eq!(page.entries.get(0).unwrap().transition, TRANSITION_ADDED);
    assert_eq!(page.entries.get(1).unwrap().approver, target_issuer);
    assert_eq!(
        page.entries.get(1).unwrap().transition,
        TRANSITION_METADATA_UPDATED
    );
    assert_eq!(page.total, 2);

    // Unknown approver query does not scan; returns empty page in O(1)
    let unknown = Address::generate(&env);
    let empty_page = client.get_approver_authority_history(&unknown, &0, &50);
    assert_eq!(empty_page.entries.len(), 0);
    assert_eq!(empty_page.total, 0);
    assert_eq!(empty_page.next_cursor, None);

    // Lookup out of bounds returns None
    assert_eq!(client.get_authority_history_at(&0), None);
    assert_eq!(client.get_authority_history_at(&9999), None);
}

#[test]
#[should_panic(expected = "Error(Contract, #16)")] // HistoryLimitExceeded
fn authority_history_rejects_zero_limit() {
    let (env, contract_id, _admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    client.get_authority_history(&0, &0);
}

#[test]
#[should_panic(expected = "Error(Contract, #16)")] // HistoryLimitExceeded
fn authority_history_rejects_limit_exceeding_cap() {
    let (env, contract_id, _admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    client.get_authority_history(&0, &(MAX_AUTHORITY_HISTORY_PAGE + 1));
}

#[test]
#[should_panic(expected = "Error(Contract, #16)")] // HistoryLimitExceeded
fn approver_authority_history_rejects_zero_limit() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    client.get_approver_authority_history(&admin, &0, &0);
}

#[test]
#[should_panic(expected = "Error(Contract, #16)")] // HistoryLimitExceeded
fn approver_authority_history_rejects_limit_exceeding_cap() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    client.get_approver_authority_history(&admin, &0, &(MAX_AUTHORITY_HISTORY_PAGE + 1));
}

// ---------------------------------------------------------------------------
// Authority revision and conflicting role transition tests
// ---------------------------------------------------------------------------

#[test]
fn queued_compatible_role_transition_is_preserved() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate = Address::generate(&env);

    assert_eq!(client.get_role_revision(), 1);
    assert_eq!(client.get_authority_revision(), 1);

    // Initial proposal
    client.propose_admin(&admin, &candidate);
    assert_eq!(client.get_pending_admin(), Some(candidate.clone()));

    // Queuing a compatible transition (same nominee) must succeed and preserve the queued transition.
    client.propose_admin(&admin, &candidate);
    // Preserved compatible transition does not re-emit redundant proposal events.
    assert_eq!(env.events().all().events().len(), 0);
    assert_eq!(client.get_pending_admin(), Some(candidate.clone()));
    assert_eq!(client.get_role_revision(), 1);

    // Candidate accepts intent and completes the transition.
    client.accept_admin(&candidate);
    assert_eq!(client.get_admin(), Some(candidate.clone()));
    assert_eq!(client.get_pending_admin(), None);
    assert_eq!(client.get_role_revision(), 2);
}

#[test]
#[should_panic(expected = "Error(Contract, #93)")]
fn conflicting_role_transition_queued_for_same_revision_is_rejected() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate_a = Address::generate(&env);
    let candidate_b = Address::generate(&env);

    client.propose_admin(&admin, &candidate_a);
    assert_eq!(client.get_pending_admin(), Some(candidate_a.clone()));

    // Proposing candidate_b while candidate_a is already queued for the same authority revision must panic with RoleConflict (#93).
    client.propose_admin(&admin, &candidate_b);
}

#[test]
fn conflicting_transition_rejection_preserves_existing_pending_nominee() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate_a = Address::generate(&env);
    let candidate_b = Address::generate(&env);

    client.propose_admin(&admin, &candidate_a);
    assert_eq!(client.get_pending_admin(), Some(candidate_a.clone()));

    let res = client.try_propose_admin(&admin, &candidate_b);
    assert!(res.is_err(), "conflicting transition must fail");

    // The original nominee must be preserved and remain able to accept.
    assert_eq!(client.get_pending_admin(), Some(candidate_a.clone()));
    client.accept_admin(&candidate_a);
    assert_eq!(client.get_admin(), Some(candidate_a));
    assert_eq!(client.get_role_revision(), 2);
}

#[test]
fn cancelling_queued_transition_allows_new_proposal_at_same_revision() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate_a = Address::generate(&env);
    let candidate_b = Address::generate(&env);

    assert_eq!(client.get_role_revision(), 1);

    client.propose_admin(&admin, &candidate_a);
    assert_eq!(client.get_pending_admin(), Some(candidate_a));

    client.cancel_admin_transfer(&admin);
    assert_eq!(client.get_pending_admin(), None);

    // After cancellation, proposing candidate_b at the same revision succeeds.
    client.propose_admin(&admin, &candidate_b);
    assert_eq!(client.get_pending_admin(), Some(candidate_b.clone()));

    client.accept_admin(&candidate_b);
    assert_eq!(client.get_admin(), Some(candidate_b));
    assert_eq!(client.get_role_revision(), 2);
}

#[test]
#[should_panic(expected = "Error(Contract, #93)")]
fn accepting_intent_with_stale_expected_revision_is_rejected() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate = Address::generate(&env);

    client.propose_admin(&admin, &candidate);
    // Expected revision 2 does not match current revision 1 -> RoleConflict (#93).
    client.accept_admin_with_revision(&candidate, &2u32);
}

#[test]
#[should_panic(expected = "Error(Contract, #93)")]
fn propose_with_mismatched_revision_is_rejected() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate = Address::generate(&env);

    // Current revision is 1; expecting 999 must reject with RoleConflict (#93).
    client.propose_admin_with_revision(&admin, &candidate, &999u32);
}

#[test]
fn propose_and_accept_with_revision_advances_role_revision() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate = Address::generate(&env);

    assert_eq!(client.get_role_revision(), 1);
    client.propose_admin_with_revision(&admin, &candidate, &1u32);
    assert_eq!(client.get_pending_admin(), Some(candidate.clone()));

    client.accept_admin_with_revision(&candidate, &1u32);
    assert_eq!(client.get_admin(), Some(candidate.clone()));
    assert_eq!(client.get_role_revision(), 2);
    assert_eq!(client.get_authority_revision(), 2);
}

#[test]
fn rejected_conflicting_transition_has_bounded_budget() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate_a = Address::generate(&env);
    let candidate_b = Address::generate(&env);

    client.propose_admin(&admin, &candidate_a);

    env.cost_estimate().budget().reset_unlimited();
    let result = client.try_propose_admin(&admin, &candidate_b);
    assert!(
        result.is_err(),
        "expected RoleConflict for conflicting transition"
    );

    let budget = env.cost_estimate().budget();
    assert!(budget.cpu_instruction_cost() <= MAX_CPU_ROLE_CONFLICT);
    assert!(budget.memory_bytes_cost() <= MAX_MEM_ROLE_CONFLICT);

    // No new events emitted and pending nominee remains candidate_a.
    assert_eq!(env.events().all().events().len(), 0);
    assert_eq!(client.get_pending_admin(), Some(candidate_a));
}

#[test]
fn expired_queued_transition_can_be_replaced_at_same_revision() {
    let (env, contract_id, admin) = setup();
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let candidate_a = Address::generate(&env);
    let candidate_b = Address::generate(&env);

    client.propose_admin_with_expiry(&admin, &candidate_a, &300);
    assert!(client.try_propose_admin(&admin, &candidate_b).is_err());

    // An expired invitation can no longer be accepted, so it no longer blocks a new nominee.
    env.ledger().set_timestamp(env.ledger().timestamp() + 300);
    client.propose_admin(&admin, &candidate_b);
    assert_eq!(client.get_pending_admin(), Some(candidate_b.clone()));

    client.accept_admin_with_revision(&candidate_b, &1u32);
    assert_eq!(client.get_admin(), Some(candidate_b));
    assert_eq!(client.get_role_revision(), 2);
}
