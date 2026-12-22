#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    Address, BytesN, Env,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn bytes32(env: &Env, value: u8) -> BytesN<32> {
    BytesN::from_array(env, &[value; 32])
}

fn zero_payload(env: &Env) -> BytesN<32> {
    BytesN::from_array(env, &[0u8; 32])
}

fn ttl_payload(env: &Env, ttl_secs: u64) -> BytesN<32> {
    let mut arr = [0u8; 32];
    let ttl_bytes = ttl_secs.to_be_bytes();
    arr[..8].copy_from_slice(&ttl_bytes);
    BytesN::from_array(env, &arr)
}

fn setup_env() -> (Env, Address) {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(HarpocratesRegistry, ());
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);
    (env, admin)
}

fn advance_time(env: &Env, secs: u64) {
    env.ledger().set_timestamp(env.ledger().timestamp() + secs);
}

// ---------------------------------------------------------------------------
// Proposal lifecycle tests
// ---------------------------------------------------------------------------

#[test]
fn test_propose_and_query_timelocked_action() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));

    // Re-init with the same admin
    client.init(&admin);

    let target = Address::generate(&env);
    let payload = zero_payload(&env);

    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &target,
        &payload,
    );

    assert_eq!(proposal_id, 1, "first proposal should have ID 1");

    let proposal = client.get_timelock_proposal(&proposal_id).unwrap();
    assert_eq!(proposal.action, ProposalAction::SetVerifier as u32);
    assert_eq!(proposal.proposer, admin);
    assert_eq!(proposal.target, target);
    assert!(!proposal.executed);
    assert!(!proposal.cancelled);
    assert!(
        proposal.min_execution_at >= proposal.created_at + DEFAULT_TIMELOCK_MIN_DELAY_SECS,
        "min_execution_at should be at least created_at + min_delay"
    );

    let count = client.get_timelock_proposal_count();
    assert_eq!(count, 1, "proposal count should be 1");
}

#[test]
fn test_cancel_timelocked_proposal() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let target = Address::generate(&env);
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &target,
        &zero_payload(&env),
    );

    // Cancel before execution
    client.cancel_timelocked_proposal(&admin, &proposal_id);

    // Verify events — `env.events().all()` only reflects the most recent
    // invocation, so capture them before any read-only call below.
    let has_timelock_event = event_test_utils::has_event(&env, &["timelock"]);
    assert!(has_timelock_event, "should have timelock events");

    let proposal = client.get_timelock_proposal(&proposal_id).unwrap();
    assert!(proposal.cancelled);
    assert!(!proposal.executed);
}

#[test]
fn test_execute_timelocked_proposal_after_delay() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    // Initially no verifier set
    assert!(client.get_verifier().is_none());

    let new_verifier = Address::generate(&env);
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &new_verifier,
        &zero_payload(&env),
    );

    // Advance time past the minimum delay (24h default)
    advance_time(&env, DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1);

    // Execute with a non-admin caller
    let executor = Address::generate(&env);
    client.execute_timelocked_proposal(&executor, &proposal_id);

    let proposal = client.get_timelock_proposal(&proposal_id).unwrap();
    assert!(proposal.executed);

    // Verifier should now be set
    let verifier = client.get_verifier().unwrap();
    assert_eq!(
        verifier, new_verifier,
        "verifier should be updated by timelock"
    );
}

#[test]
fn test_cannot_execute_before_min_delay() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let target = Address::generate(&env);
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &target,
        &zero_payload(&env),
    );

    // Try to execute immediately (should fail)
    let executor = Address::generate(&env);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.execute_timelocked_proposal(&executor, &proposal_id);
    }));
    assert!(result.is_err(), "execution before delay should panic");
}

#[test]
fn test_cannot_execute_cancelled_proposal() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let target = Address::generate(&env);
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &target,
        &zero_payload(&env),
    );

    client.cancel_timelocked_proposal(&admin, &proposal_id);

    advance_time(&env, DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1);

    let executor = Address::generate(&env);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.execute_timelocked_proposal(&executor, &proposal_id);
    }));
    assert!(
        result.is_err(),
        "execution of cancelled proposal should panic"
    );
}

#[test]
fn test_cannot_execute_already_executed_proposal() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let target = Address::generate(&env);
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &target,
        &zero_payload(&env),
    );

    advance_time(&env, DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1);

    let executor = Address::generate(&env);
    client.execute_timelocked_proposal(&executor, &proposal_id);

    // Try to execute again
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.execute_timelocked_proposal(&executor, &proposal_id);
    }));
    assert!(result.is_err(), "double execution should panic");
}

// ---------------------------------------------------------------------------
// Emergency execution tests
// ---------------------------------------------------------------------------

#[test]
fn test_emergency_execute_before_delay() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let new_verifier = Address::generate(&env);
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &new_verifier,
        &zero_payload(&env),
    );

    // Emergency execute immediately (skip timelock)
    client.emergency_execute_timelock(&admin, &proposal_id);

    let verifier = client.get_verifier().unwrap();
    assert_eq!(
        verifier, new_verifier,
        "verifier should be set by emergency"
    );
}

#[test]
fn test_emergency_execute_only_admin() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let target = Address::generate(&env);
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &target,
        &zero_payload(&env),
    );

    // Disable mock all auths to test authorization
    env.mock_all_auths(); // re-enable for standard flow

    // Non-admin trying emergency execute (should fail)
    let non_admin = Address::generate(&env);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.emergency_execute_timelock(&non_admin, &proposal_id);
    }));
    assert!(result.is_err(), "non-admin emergency execute should panic");
}

#[test]
fn test_emergency_execute_disallowed_for_wasm_upgrade() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let wasm_hash = bytes32(&env, 0x42);
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::UpgradeWasm as u32),
        &admin,
        &wasm_hash,
    );

    // Emergency execution of UpgradeWasm must fail with InvalidProposalAction
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.emergency_execute_timelock(&admin, &proposal_id);
    }));
    assert!(
        result.is_err(),
        "emergency_execute_timelock must reject UpgradeWasm"
    );

    // The proposal must remain unexecuted and uncancelled
    let proposal = client.get_timelock_proposal(&proposal_id).unwrap();
    assert!(!proposal.executed);
    assert!(!proposal.cancelled);
}

// ---------------------------------------------------------------------------
// Timelock delay configuration tests
// ---------------------------------------------------------------------------

#[test]
fn test_set_timelock_min_delay() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let default_delay = client.get_timelock_min_delay_secs();
    assert_eq!(default_delay, DEFAULT_TIMELOCK_MIN_DELAY_SECS);

    let new_delay = DEFAULT_TIMELOCK_MIN_DELAY_SECS + 3600; // increase is immediate
    client.set_timelock_min_delay_secs(&admin, &new_delay);

    let updated_delay = client.get_timelock_min_delay_secs();
    assert_eq!(updated_delay, new_delay);
}

#[test]
fn test_cannot_set_zero_timelock_delay() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.set_timelock_min_delay_secs(&admin, &0u64);
    }));
    assert!(result.is_err(), "zero delay should be rejected");
}

#[test]
fn test_cannot_directly_decrease_timelock_delay() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let result =
        client.try_set_timelock_min_delay_secs(&admin, &(DEFAULT_TIMELOCK_MIN_DELAY_SECS - 1));
    assert_eq!(
        result,
        Err(Ok(RegistryError::TimelockDecreaseRequiresProposal.into()))
    );
    assert_eq!(
        client.get_timelock_min_delay_secs(),
        DEFAULT_TIMELOCK_MIN_DELAY_SECS
    );

    // Setting the current value again is not a decrease.
    client.set_timelock_min_delay_secs(&admin, &DEFAULT_TIMELOCK_MIN_DELAY_SECS);
}

#[test]
fn test_timelocked_proposal_to_lower_timelock_delay() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let new_delay = DEFAULT_TIMELOCK_MIN_DELAY_SECS - 3600;
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetTimelockMinDelay as u32),
        &admin,
        &ttl_payload(&env, new_delay),
    );

    // Not executable before the current (old) delay has elapsed.
    let executor = Address::generate(&env);
    advance_time(&env, DEFAULT_TIMELOCK_MIN_DELAY_SECS - 1);
    assert!(client
        .try_execute_timelocked_proposal(&executor, &proposal_id)
        .is_err());
    assert_eq!(
        client.get_timelock_min_delay_secs(),
        DEFAULT_TIMELOCK_MIN_DELAY_SECS
    );

    advance_time(&env, 2);
    client.execute_timelocked_proposal(&executor, &proposal_id);
    assert_eq!(client.get_timelock_min_delay_secs(), new_delay);
}

#[test]
fn test_timelock_delay_proposal_has_no_emergency_path() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetTimelockMinDelay as u32),
        &admin,
        &ttl_payload(&env, 60),
    );
    assert_eq!(
        client.try_emergency_execute_timelock(&admin, &proposal_id),
        Err(Ok(RegistryError::InvalidProposalAction.into()))
    );
    assert_eq!(
        client.get_timelock_min_delay_secs(),
        DEFAULT_TIMELOCK_MIN_DELAY_SECS
    );
}

#[test]
fn test_timelock_delay_proposal_rejects_out_of_range_payload() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    for delay in [0u64, MAX_TIMELOCK_MIN_DELAY_SECS + 1] {
        let result = client.try_propose_timelocked_action(
            &admin,
            &(ProposalAction::SetTimelockMinDelay as u32),
            &admin,
            &ttl_payload(&env, delay),
        );
        assert_eq!(result, Err(Ok(RegistryError::InvalidTimelockDelay.into())));
    }
}

#[test]
fn test_cannot_set_excessive_timelock_delay() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.set_timelock_min_delay_secs(&admin, &(MAX_TIMELOCK_MIN_DELAY_SECS + 1));
    }));
    assert!(result.is_err(), "excessive delay should be rejected");
}

// ---------------------------------------------------------------------------
// Multiple proposals and limits
// ---------------------------------------------------------------------------

#[test]
fn test_multiple_proposals_increment_id() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let target1 = Address::generate(&env);
    let target2 = Address::generate(&env);

    let id1 = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &target1,
        &zero_payload(&env),
    );
    let id2 = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &target2,
        &zero_payload(&env),
    );

    assert_eq!(id1, 1);
    assert_eq!(id2, 2);
    assert_eq!(client.get_timelock_proposal_count(), 2);
}

// ---------------------------------------------------------------------------
// Timelocked issuer revocation test
// ---------------------------------------------------------------------------

#[test]
fn test_timelocked_revoke_issuer() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let issuer = Address::generate(&env);
    client.add_issuer(&admin, &issuer, &bytes32(&env, 1));

    // Verify issuer exists and is active
    let record = client.get_issuer(&issuer).unwrap();
    assert!(record.active);

    // Propose revocation
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::RevokeIssuer as u32),
        &issuer,
        &zero_payload(&env),
    );

    advance_time(&env, DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1);

    let executor = Address::generate(&env);
    client.execute_timelocked_proposal(&executor, &proposal_id);

    // Verify issuer is now revoked
    let record = client.get_issuer(&issuer).unwrap();
    assert!(!record.active);
}

// ---------------------------------------------------------------------------
// Proposal events verification
// ---------------------------------------------------------------------------

#[test]
fn test_timelock_proposal_events_emitted() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let target = Address::generate(&env);
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &target,
        &zero_payload(&env),
    );

    // `events().all()` only reflects the most recent invocation, so assert the
    // proposal event before making the next call.
    assert!(
        event_test_utils::has_event(&env, &["timelock", "propose"]),
        "should have TimelockProposalCreated event"
    );

    advance_time(&env, DEFAULT_TIMELOCK_MIN_DELAY_SECS + 1);

    let executor = Address::generate(&env);
    client.execute_timelocked_proposal(&executor, &proposal_id);

    assert!(
        event_test_utils::has_event(&env, &["timelock", "exec"]),
        "should have TimelockProposalExecuted event"
    );
}

// ---------------------------------------------------------------------------
// Invalid proposal action test
// ---------------------------------------------------------------------------

#[test]
fn test_reject_invalid_proposal_action() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let target = Address::generate(&env);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.propose_timelocked_action(
            &admin,
            &0u32, // invalid action
            &target,
            &zero_payload(&env),
        );
    }));
    assert!(result.is_err(), "invalid action should be rejected");
}

#[test]
fn test_reject_unknown_proposal_action() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let target = Address::generate(&env);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.propose_timelocked_action(
            &admin,
            &99u32, // unknown action
            &target,
            &zero_payload(&env),
        );
    }));
    assert!(result.is_err(), "unknown action should be rejected");
}

#[test]
fn test_reject_action_5_and_accept_action_6() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let target = Address::generate(&env);
    // Action 5 is unassigned
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.propose_timelocked_action(&admin, &5u32, &target, &zero_payload(&env));
    }));
    assert!(result.is_err(), "unassigned action 5 should be rejected");

    // Action 6 is UpgradeWasm and must succeed
    let proposal_id = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::UpgradeWasm as u32),
        &target,
        &zero_payload(&env),
    );
    assert_eq!(proposal_id, 1);
}

// ---------------------------------------------------------------------------
// Pagination tests for list_timelock_proposals
// ---------------------------------------------------------------------------

#[test]
fn test_list_timelock_proposals_empty() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    // No proposals yet
    let page = client.list_timelock_proposals(&0, &10);
    assert_eq!(page.proposals.len(), 0);
    assert_eq!(page.next_cursor, None);

    let page_cursor1 = client.list_timelock_proposals(&1, &10);
    assert_eq!(page_cursor1.proposals.len(), 0);
    assert_eq!(page_cursor1.next_cursor, None);
}

#[test]
fn test_list_timelock_proposals_partial_page() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let t1 = Address::generate(&env);
    let t2 = Address::generate(&env);
    let id1 = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &t1,
        &zero_payload(&env),
    );
    let id2 = client.propose_timelocked_action(
        &admin,
        &(ProposalAction::RevokeIssuer as u32),
        &t2,
        &zero_payload(&env),
    );

    assert_eq!(id1, 1);
    assert_eq!(id2, 2);

    let page = client.list_timelock_proposals(&0, &10);
    assert_eq!(page.proposals.len(), 2);
    assert_eq!(page.proposals.get(0).unwrap().target, t1);
    assert_eq!(page.proposals.get(1).unwrap().target, t2);
    assert_eq!(page.next_cursor, None);
}

#[test]
fn test_list_timelock_proposals_multipage_and_ordered_disjoint() {
    let (env, admin) = setup_env();
    let client = HarpocratesRegistryClient::new(&env, &env.register(HarpocratesRegistry, ()));
    client.init(&admin);

    let mut targets = soroban_sdk::Vec::new(&env);
    for _ in 0..5 {
        let t = Address::generate(&env);
        client.propose_timelocked_action(
            &admin,
            &(ProposalAction::SetVerifier as u32),
            &t,
            &zero_payload(&env),
        );
        targets.push_back(t);
    }

    // Page 1: limit 2
    let page1 = client.list_timelock_proposals(&0, &2);
    assert_eq!(page1.proposals.len(), 2);
    assert_eq!(
        page1.proposals.get(0).unwrap().target,
        targets.get(0).unwrap()
    );
    assert_eq!(
        page1.proposals.get(1).unwrap().target,
        targets.get(1).unwrap()
    );
    assert_eq!(page1.next_cursor, Some(3));

    // Page 2: limit 2 from cursor 3
    let page2 = client.list_timelock_proposals(&page1.next_cursor.unwrap(), &2);
    assert_eq!(page2.proposals.len(), 2);
    assert_eq!(
        page2.proposals.get(0).unwrap().target,
        targets.get(2).unwrap()
    );
    assert_eq!(
        page2.proposals.get(1).unwrap().target,
        targets.get(3).unwrap()
    );
    assert_eq!(page2.next_cursor, Some(5));

    // Page 3: limit 2 from cursor 5 (last item)
    let page3 = client.list_timelock_proposals(&page2.next_cursor.unwrap(), &2);
    assert_eq!(page3.proposals.len(), 1);
    assert_eq!(
        page3.proposals.get(0).unwrap().target,
        targets.get(4).unwrap()
    );
    assert_eq!(page3.next_cursor, None);

    // Past end cursor returns empty page
    let page_past = client.list_timelock_proposals(&6, &2);
    assert_eq!(page_past.proposals.len(), 0);
    assert_eq!(page_past.next_cursor, None);
}

#[test]
fn test_list_timelock_proposals_skip_missing_and_limit_cap() {
    let (env, admin) = setup_env();
    let contract_id = env.register(HarpocratesRegistry, ());
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    client.init(&admin);

    let t1 = Address::generate(&env);
    let t2 = Address::generate(&env);
    client.propose_timelocked_action(
        &admin,
        &(ProposalAction::SetVerifier as u32),
        &t1,
        &zero_payload(&env),
    );
    client.propose_timelocked_action(
        &admin,
        &(ProposalAction::RevokeIssuer as u32),
        &t2,
        &zero_payload(&env),
    );

    // Simulate missing/deleted proposal 1 in storage
    env.as_contract(&contract_id, || {
        env.storage().persistent().remove(&DataKey::Proposal(1));
    });

    // Listing should skip proposal 1 and return proposal 2
    let page = client.list_timelock_proposals(&0, &10);
    assert_eq!(page.proposals.len(), 1);
    assert_eq!(page.proposals.get(0).unwrap().target, t2);
    assert_eq!(page.next_cursor, None);

    // Limit capping check: passing limit 0 or > MAX_TIMELOCK_PROPOSALS_PAGE (25)
    let page_cap = client.list_timelock_proposals(&0, &100);
    assert_eq!(page_cap.proposals.len(), 1);

    let page_zero = client.list_timelock_proposals(&0, &0);
    assert_eq!(page_zero.proposals.len(), 1);
}

#[test]
fn test_list_timelock_proposals_budget_full_page() {
    let (env, admin) = setup_env();
    let contract_id = env.register(HarpocratesRegistry, ());
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    client.init(&admin);

    // Populate full page of proposals (25 items)
    // Clear pending limit restriction or create proposals directly in storage
    env.as_contract(&contract_id, || {
        for i in 1..=MAX_TIMELOCK_PROPOSALS_PAGE {
            let proposal = TimelockProposal {
                action: ProposalAction::SetVerifier as u32,
                proposer: admin.clone(),
                target: Address::generate(&env),
                payload: zero_payload(&env),
                created_at: 1000,
                min_execution_at: 1000 + DEFAULT_TIMELOCK_MIN_DELAY_SECS,
                executed: false,
                cancelled: false,
            };
            env.storage()
                .persistent()
                .set(&DataKey::Proposal(i), &proposal);
        }
        env.storage()
            .persistent()
            .set(&DataKey::ProposalSeq, &MAX_TIMELOCK_PROPOSALS_PAGE);
    });

    // Reset budget and measure
    env.cost_estimate().budget().reset_unlimited();
    let page = client.list_timelock_proposals(&0, &MAX_TIMELOCK_PROPOSALS_PAGE);
    let budget = env.cost_estimate().budget();

    assert_eq!(page.proposals.len(), MAX_TIMELOCK_PROPOSALS_PAGE);
    assert_eq!(page.next_cursor, None);

    // Verify CPU and Memory costs stay well within Soroban limits
    let cpu = budget.cpu_instruction_cost();
    let mem = budget.memory_bytes_cost();

    // Standard budget check: Soroban standard tx limits are 100M CPU, 40MB mem
    assert!(
        cpu < 10_000_000,
        "CPU cost should be well within bounds: {cpu}"
    );
    assert!(
        mem < 2_000_000,
        "Memory cost should be well within bounds: {mem}"
    );
}
