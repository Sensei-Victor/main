# Harpocrates Soroban Contracts

This workspace contains the Stellar Soroban contracts for Harpocrates.

## Contracts

```text
contracts/harpocrates-registry
```

[`HarpocratesRegistry`] stores evidence records for all identity tiers:

- Tier 1 Silent Witness: anonymous Noir proof with nullifier protection.
- Tier 2 Consistent Source: Stellar account signed source.
- Tier 3 Public Seal: approved institutional issuer.

For `add_schema` and `verify_selective_disclosure`, see the
[Selective Disclosure specification](../docs/zk-selective-disclosure-spec.md)
for the circuit statement, 352-byte public-input layout, schema/version checks,
binding limits, and a reproducible age/country example.

## Build

```powershell
cargo test
stellar contract build
```

## Proof status and revocation ledger

`get_proof_status(proof_id)` keeps returning `Valid`, `Revoked`, `Expired`, or
`NotFound`. Existing status batch queries and assurance responses are unchanged.
`get_proof_status_details(proof_id)` adds a detailed response:

```rust
pub struct ProofStatusDetails {
    pub status: ProofVerificationStatus,
    pub revoked_effective_ledger: Option<u32>,
}
```

`revoked_effective_ledger` is the ledger sequence recorded when the proof first
became revoked, not a Unix timestamp or the ledger in which a query runs. Single
and batch revocation share this rule. Repeated revocation keeps the original
effective ledger while preserving the existing lifecycle history and events.
Revocation takes precedence over expiry, including after the expiry timestamp.

For example, revoke a proof in ledger 100 and query it in ledger 150:

```text
Existing get_proof_status:         Revoked
New get_proof_status_details:      { status: Revoked, revoked_effective_ledger: Some(100) }
After another revocation at 150:   { status: Revoked, revoked_effective_ledger: Some(100) }
```

Valid, expired, and unknown proofs have `revoked_effective_ledger: None`. Proofs
revoked before this feature also return `Revoked` with `None`: their historical
ledger was not recorded. Neither querying nor repeating a legacy revocation
backfills a ledger from the current sequence or guesses one from a timestamp.

The effective ledger is stored under the additive persistent key
`DataKey::ProofRevocationLedger(proof_id)`. Existing `ProofRecord` encodings,
proof IDs, statement hashes, verifier-input encodings, and identity tiers are
unchanged. No schema migration or new configuration is required. Storage
maintenance must extend and restore this key together with `DataKey::Proof(proof_id)`
for revoked proofs; read queries do not extend storage lifetimes. New code must
not interpret an unknown effective ledger as a valid proof.

Security: the existing admin authorization and atomic batch behavior apply to
the new record. The query is public and read-only and exposes only existing
status and a ledger number, never media, proof bytes, witnesses, or secrets.

Focused coverage (synthetic fixtures only):

```sh
cd contracts
cargo test -p harpocrates-registry test_proof_status_details
cargo fmt --check
cargo test
cargo build --target wasm32v1-none --release
```

## Contract Version

The registry exposes the crate release version on-chain via:

```text
version -> String
```

It returns the value of `env!("CARGO_PKG_VERSION")` from
`contracts/contracts/harpocrates-registry/Cargo.toml`, so clients can
confirm which contract release is deployed. This is distinct from
the data-layout versions reported by `get_schema_version` and
`get_storage_schema_version`.

The function performs no storage access and requires no authorization,
so it is safe to call from any client or monitoring probe.

## Contract Wasm Size Budget

Issue #346 adds a fail-closed size budget for the deployed registry artifact
`harpocrates_registry.wasm` so supply-chain accidents (an unintended
dependency, a disabled optimization, a truncated artifact) fail CI before
they can be deployed.

- Constants live in `contracts/harpocrates-registry/src/wasm_budget.rs`:
  `MAX_WASM_SIZE_BYTES = 128_000` (just under Soroban's 128 KiB upload cap),
  `MIN_WASM_SIZE_BYTES = 10_000`,
  `WASM_SIZE_REGRESSION_BAND_PCT = 15`, plus a typed `WasmBudgetError`
  contract (`ArtifactTooLarge`, `ArtifactTooSmall`, `MissingArtifact`).
- The budget manifest is `devx/wasm_size_budget.json`; the fail-closed gate
  is `devx/wasm_size_budget.py` and runs in the Contracts CI workflow after
  `stellar contract build`.
- The gate fails closed: a missing artifact, malformed manifest, size
  outside the `[min, max]` band, or drift beyond `regression_band_pct` from
  the recorded baseline all fail. Diagnostics carry sizes and digests only —
  never artifact bytes, proofs, witnesses, media, or keys.

```bash
# check the built artifact against the budget
python3 devx/wasm_size_budget.py --check

# deliberately migrate the baseline after a reviewed size change
python3 devx/wasm_size_budget.py --record

cd contracts/contracts/harpocrates-registry
make wasm-budget
```

The module is host-side only (`#[config(not(target_arch = "wasm32"))]`), so the
deployed artifact stays byte-identical to the pre-budget build, and no
exported contract function, storage key, or event schema changes. The
recorded baseline also pins the artifact's SHA-256 digest as an audit trail
for the deployed build. Rollback is reverting the gate step, the manifest,
and the budget module; no on-chain repair is required.

## Identity-Tier Property Tests

Issue #345 adds focused property tests for identity-tier invariants in
`contracts/harpocrates-registry/src/test_identity_tier_properties.r`.

The harness uses a deterministic LCG over reproducible seeds to generate
registration sequences across Silent Witness (tier 1), Consistent Source
(tier 2), and Public Seal (tier 3). After every step it checks:

- tier-shaped privacy fields (no source/issuer on tier 1; nullifier only on tier 1)
- global uniqueness of `proof_id` and `video_hash` across tiers
- nullifier uniqueness for Silent Witness registrations
- pause-domain isolation (pausing one tier never blocks the others)
- lookup consistency (`get_proof` / `get_by_video`)
- rejected duplicates leave prior storage unchanged

Failure messages report only seeds, tier tags, slot indices, and error codes —
never proof bytes, public inputs, witnesses, or media.

Run focused:

```
cargo test -p harpocrates-registry identity_tier -- --nocapture
```

This change is test-only. It does not alter exported contract entry points,
storage keys, or on-chain migration behavior.

## Registry State-Machine Fuzzing

Issue #93 adds deterministic state-machine fuzzing for the registry contract in
`contracts/harpocrates-registry/src/test_state_machine.r`. The harness drives
the real Soroban contract boundary with bounded authorized and adversarial
command streams, including duplicate proof/video/nullifier attempts, wrong
admins, revoked and unknown issuers, invalid and oversized public inputs,
missing verifier/revocation-root cases, replayed non-revocation nullifiers,
admin-transfer replacement/cancellation, TTL expiry, and client-side cancelled,
timed-out, or partial operations that must not reach contract storage.

The oracle is an explicit model of registry storage and status semantics. After
every generated command it checks:

-` Proof`, `Video`, `Nullifier`, `Issuer`, `CredentialRoot`, `Verifier`,
  `ProofTtl`, and `RevocationRoot` query results match the model.
- `get_proof_status` returns `Valid`, `Expired`, `Revoked`, or `NotFound
  according to the modeled timestamp, TTL, and revocation state.
- rejected transitions return the expected `RegistryError`, emit no contract
  event, and leave storage unchanged.
- successful transitions emit only the existing typed lifecycle events, except
  `set_proof_ttl`, which intentionally has no event.
- each command remains inside a fixed fuzz budget ceiling so hostile inputs stay
  bounded in CI.

The CI corpus is the combination of curated adversarial sequences and fixed
generated seeds in `REGRESSION_SEEDS`; it runs as part of normal
cargo test --workspace`, so no workflow or dependency upgrade is required.
Local expansion is opt-in:

```bash
cd contracts
HARPOCRATES_REGISTRY_FUZZ_RUNS=128 \
HARPOCRATES_REGISTRY_FUZZ_SEED=0x9300000000000001 \
cargo test -p harpocrates-registry registry_state_machine -- --nocapture
```

When a case fails, the runner shrinks the command stream by deletion and command
simplification, then prints the original seed, the failing step, the shrunk
command list, and the expected/actual error code. It never prints proof bytes,
public input bytes, witnesses, media, credentials, signatures, or raw metadata.
The model uses deterministic slot numbers and synthetic hashes only.

## Upgrade Compatibility Harness

Issue #347 adds a focused upgrade compatibility harness in
`contracts/harpocrates-registry/src/test_upgrade_compat.r`. It drives the
real `upgrade_storage` / `get_storage_schema_version` boundary with:

- positive V1 init + idempotent upgrade calls
- negative unauthorized upgrade attempts
- legacy registries missing `DataKey::SchemaVersion` (stamp without event)
- regression that Tier-2 source proofs and the verifier pointer survive upgrade

```bash
cd contracts
cargo test -p harpocrates-registry upgrade_compat -- --nocapture
```

### Compatibility, Migration, And Rollback

`upgrade_storage` is the only admin path that advances `DataKey::SchemaVersion`.
At V1 the call is a no-op when the key is already present. Pre-#85 deployments
that lack the key are stamped to V1 without emitting `SchemaUpgraded` because
the on-disk layout is already V1-compatible. Future V2+ migrations must land
in the sequential branch inside `upgrade_storage`, preserve existing proof /
video / nullifier records, and must never log media, secrets, witnesses, or
private keys.

A V1 wasm presented with a stored version greater than V1 leaves that version
and the rest of storage untouched; it does not attempt a downgrade. Operators
must use a wasm that supports the stored schema version.

Rollback is redeploying a prior wasm: additive `SchemaVersion` keys are
ignored by older readers, and no proof rewrite is required for the V1 stamp.
Operators should call `get_storage_schema_version` after upgrade to confirm
the stamped version before rotating verifiers.

### Threat Assumptions

The harness assumes Soroban auth + persistent storage semantics. It does not
exercise live mainnet wasm replace, cryptographic verifier soundness, or real
evidence payloads. Failure modes under test are deterministic `RegistryError`
codes (`Unauthorized`) and privacy-safe absence of `SchemaUpgraded` on no-ops.

### Compatibility And Rollout

This fuzzing change is test-only. It does not alter exported contract
functions, storage keys, event schemas, proof/public-input formats, verifier
domains, script arguments, or deployed artifact compatibility. There is no
migration. Rollout is enabling the new tests in CI through the existing
contracts workflow. Rollback is removal or revert of the test module and this
documentation; no on-chain repair is needed.

### Signals And Privacy

Production observers continue to rely on existing typed events:

```text
["proof", "reg", proof_id]        => video_hash, tier, status
["proof", "revoke", proof_id]     => status
["issuer", "add", issuer]         => metadata_hash
["issuer", "revoke", issuer]      => {}
["verif", "set", verifier]        => {}
["credroot", "add", root]       => metadata_hash, issued_at
["credroot", "revoke", root]    => {}
["admin", "propose", pending]     => current_admin
["admin", "cancel", pending]      => current_admin
["admin", "accept", new_admin]     => previous_admin
["revroot", "set", root]          => {}
["nonrev", "check", root]        => nullifier, revocation_root
```

Failures are observable as deterministic transaction reverts with typed
`RegistryError` codes, not as extra events. The fuzz runner treats failed,
cancelled, timed-out, and partial operations as privacy-sensitive and asserts
that they do not emit success signals or write registry records.

### Threat Assumptions And Limits

The harness assumes Soroban ledger execution is atomic and serializes
concurrent submissions. Concurrent behavior is modeled as interleaved retries
and collisions against the same global `Proof`, `Video`, and `Nullifier` keys.
Client-side timeouts/cancellations are modeled as commands that never submit a
transaction; submitted partial failures are modeled through contract calls that
fail after parsing or authorization gates. Real user evidence, production
secrets, live mainnet behavior, and cryptographic verifier soundness are out of
scope for this test module. Cryptographic vectors remain owned by the Noir and
verifier conformance fixtures.

### Troubleshooting

Use the printed seed and shrunk commands to reproduce a failure with
`HARPOCRATES_REGISTRY_FUZZ_SEED`. If the failure is a budget ceiling only,
compare against `src/test_budget.rs` before raising the fuzz ceiling. If a
contract error changes intentionally, update the model order to match the
contract's exact validation order and keep the fixed seed in the corpus.

The current registry exports:

```text
init
get_storage_schema_version
upgrade_storage
propose_admin
propose_admin_with_expiry
propose_admin_with_revision
cancel_admin_transfer
accept_admin
accept_admin_with_revision
get_admin
get_pending_admin
get_role_invitation
get_role_revision
get_authority_revision
get_schema_version
is_admin
is_issuer
add_credential_root
revoke_credential_root
get_credential_root
add_issuer
revoke_issuer
set_verifier
get_verifier
set_proof_ttl
get_proof_ttl
register_anonymous
register_anonymous_verified
register_source
register_seal
preflight_statement
preflight_tier_statement
revoke_proof
get_proof
get_by_video
has_nullifier
get_issuer
rotate_issuer
finalize_issuer_rotation
get_issuer_rotation
is_issuer_verifiable
get_role_revocation_readiness
set_revocation_root
get_revocation_root
check_non_revocation
get_proof_status
get_proof_status_details
get_proof_history
get_proof_history_at
get_proof_history_count
get_authority_history
get_approver_authority_history
get_authority_history_at
get_authority_history_count
get_approver_history_count
open_dispute
respond_dispute
resolve_dispute
dismiss_dispute
supersede_dispute
get_dispute
get_open_dispute_count
verify_proof
expire_proof
correct_proof
set_guardian
get_guardian
pause
unpause
is_paused
get_pause_state
version
```

## Staged verifier rotation

The registry now supports a staged verifier transition so a new verifier can be introduced without an unsafe instant cutover:

1. The admin schedules a pending verifier with an activation ledger and rollback window.
2. Once the ledger reaches the activation threshold, the admin activates the pending verifier.
3. During the rollback window, the admin can revert to the previous verifier if the new verifier misbehaves or fails validation.

The rotation state is persisted and can be inspected via `get_verifier_state`.

### Operational flow

```powershell
./scripts/schedule-verifier-rotation.ps1 -ContractId YOUR_REGISTRY -Admin harpocrates-admin -Verifier YOUR_NEW_VERIFIER -ActivationLedger 1000 -OverlapWindow 100 -RollbackWindow 200
./scripts/activate-verifier-rotation.ps1 -ContractId YOUR_REGISTRY -Admin harpocrates-admin
./scripts/rollback-verifier-rotation.ps1 -ContractId YOUR_REGISTRY -Admin harpocrates-admin
```

### Rollback and troubleshooting

- Activation is rejected before the configured activation ledger.
- Rollback is rejected once the rollback window closes.
- If the pending verifier fails validation or causes operational issues, revert to the previous verifier within the rollback window.
- If you need to reconfigure the verifier after the rotation completes, call `set_verifier` again to reset the rotation state and install a fresh verifier.

## Admin Transfer

Admin control uses a two-step transfer:

1. The current admin calls `propose_admin` (no expiry) or
   `propose_admin_with_expiry` (bounded by `MAX_ROLE_INVITATION_TTL_SECS`),
   which queues the pending admin nominee for the current authority revision.
   If the same nominee already holds the active invitation, it is preserved
   without side effects (its expiry is unchanged). If a different nominee holds
   an active invitation for the same revision, the call is rejected with
   `RoleConflict` (`#93`); the admin must call `cancel_admin_transfer` first to
   replace it. An expired invitation can be replaced directly. Callers may use
   `propose_admin_with_revision` to pass an expected authority revision.
2. The pending admin calls `accept_admin` (or `accept_admin_with_revision`)
   before expiry to complete the transfer. The contract verifies that the queued
   proposal matches the current authority revision before accepting intent;
   acceptance advances the monotonic authority revision (`get_role_revision`,
   aliased as `get_authority_revision`).

Callers can inspect the invitation's lifecycle state (`Nonexistent`, `Active`,
or `Expired`) and `expires_at` timestamp via `get_role_invitation` without
mutating contract state or performing hidden cleanup. `get_pending_admin`
remains read-only and returns `None` once an expiring invitation has lapsed.

The current admin may call `cancel_admin_transfer` before acceptance (including
to clear an expired invitation). Proposals, cancellations, and acceptances emit
`["admin", "propose"]`, `["admin", "cancel"]`, and `["admin", "accept"]`
lifecycle events.

### Storage compatibility

The existing `DataKey::Admin` value and all existing record layouts are
unchanged. `DataKey::PendingAdmin` and `DataKey::PendingAdminExpiry` are
independent persistent storage keys, so upgrading an initialized contract
preserves its current admin and all existing registry data. An upgraded
contract starts with no pending admin proposal.

## Admin and issuer role separation (storage V2)

Registry administration and Tier 3 issuance are disjoint roles. The admin can
manage protocol state, credential roots, verifiers, proofs, and the issuer
allowlist, but an active admin address cannot be granted issuer authority.
An active issuer cannot be proposed or accepted as admin. Both rejected paths
return the stable, privacy-safe `RoleConflict` contract error (`#93`); no media,
metadata, witness, proof, or key material is included.

`is_admin(address)` and `is_issuer(address)` expose the effective role without
requiring authorization. They are read-only and accept arbitrary public
addresses. `get_schema_version()` returns the storage schema version.

### V1-to-V2 migration

Fresh deployments initialize directly at storage V2. For an existing contract,
the current admin calls `upgrade_storage` once:

```text
upgrade_storage(admin)
```

The migration is idempotent and narrow. It does not rewrite proof records,
video/nullifier indexes, verifier state, credential roots, schemas, or issuer
metadata. If the current admin has an active issuer record, only that record's
`active` flag is changed to `false`; proof records and all other issuer records
remain intact. Existing `DataKey::Admin`, `DataKey::Issuer`, and evidence layouts
are unchanged. A successful migration emits the existing `IssuerRevoked` event
(for the conflicting authority only) and `SchemaUpgraded { 1, 2 }`; no sensitive
payload is emitted.

Call `upgrade_storage` before enabling the V2 artifact in production. If code
is rolled back to a prior Wasm artifact, stored evidence remains readable, but
that older artifact does not enforce disjoint roles and can grant the admin an
issuer record again. Re-upgrade and revoke that issuer record before resuming
issuer operations.

## Institutional role revocation readiness report

Before revoking an institutional key (e.g. Tier 3 Public Seal issuer or council member), operators and monitoring scripts can evaluate revocation impact and policy prerequisites in a single read-only call:

```text
get_role_revocation_readiness(role_address)
```


The call returns a `RoleRevocationReadinessReport` containing:
- `role`: Evaluated account address.
- `is_issuer`: True if an issuer record exists for the address.
- `is_active_issuer`: True if the address holds active issuer authority.
- `is_council_member`: True if the address is a member of the active admin council.
- `is_admin`: True if the address holds registry administrator authority.
- `delegations_affected`: Count of active delegations issued by this role that will be impacted by revocation.
- `outstanding_approvals`: Count of open, unexpired council proposals currently approved by this role.
- `pending_revocation_proposals`: Count of pending unexecuted revocation proposals targeting this role.
- `revocation_proposal_approvals`: Highest approval count among pending revocation council proposals targeting this role.
- `has_active_rotation_grace`: True if an unexpired rotation grace window is active for this issuer.
- `council_governance_active`: True if multi-party admin council governance is currently effective.
- `revocation_ready`: True if all prerequisites under the approved revocation policy are met. When council governance is active, this requires threshold approvals on a revocation proposal; under single-admin governance, active issuers can be revoked directly.

The query is strictly read-only, non-panicking, and preserves evidence privacy.

## Timelocked Administration

High-impact registry administrative actions (such as setting the primary verifier, revoking an issuer, setting proof TTL, and revoking credential roots) can be governed through a timelock mechanism to ensure transparency and community notice before execution. The workflow supports advance notice, admin cancellation, open execution after delay expiry, and admin emergency execution when immediate remediation is required.

See [TIMELOCK.md](TIMELOCK.md) for action kinds, payload and target semantics, delays, cancellation and emergency rules, error codes, and events.

## Admin Council Proposal Cancellations

Use `cancel_council_proposal_reasoned` to cancel an admin council proposal
with a `CouncilCancellationReason` code. The `CouncilProposalCancelled` event
retains the proposal ID as its stable identity and includes the bounded reason
code; do not include private notes or free-form text in cancellation events.
The existing `cancel_council_proposal` entrypoint remains available for
compatibility and emits `LegacyUnspecified` (code `0`). New integrations should
use a specific reason code: `Superseded` (`1`), `InvalidAction` (`2`),
`SecurityConcern` (`3`), `NoLongerNeeded` (`4`), or `Other` (`5`).

## Emergency Pause

Registration can be paused per identity tier without affecting reads or
unaffected tiers. See `EMERGENCY_PAUSE.md` for the domain model, authorization
matrix, event schema, migration/rollback notes, and troubleshooting.

## Tier 1 Verifier

`register_anonymous` is the development/demo boundary.

`register_anonymous_verified` is the real Tier 1 entrypoint. It checks public
inputs, requires an active credential root, prevents nullifier reuse, then calls
the configured verifier contract:

```text
verify_proof(public_inputs, proof)
```

See `VERIFIER_INTEGRATION.md` for the UltraHonk verifier deployment plan.

The verifier's verdict is enforced: `verify_external_proof` returning `false`
fails the registration with `InvalidProof` (`#7`).

Current Testnet verifier:

```text
CCP2EQPKT5XAYTOARX3LGHNMJ37A6W2WY3H54MRIHEZVTVAZZPUSGZQJ
```

## Statement Registration Preflight (#1199)

Read-only entry points evaluate canonical public-field framing and active on-chain registry policy without mutating state, consuming caller quotas, or executing cryptographic verification:

- `preflight_statement(env, video_hash, metadata_hash, envelope_version, proof_id, public_inputs, proof_len) -> StatementPreflightResult`
- `preflight_tier_statement(env, tier, actor, video_hash, metadata_hash, envelope_version, proof_id) -> StatementPreflightResult`

Both methods return a `StatementPreflightResult` struct:
- `preflight_accepted`: `true` if public-field framing and current policy accept the candidate statement.
- `cryptographically_verified`: **always `false`**.
- `proof_stored`: **always `false`**.
- `requires_crypto_verify`: **always `true`**.
- `stage`: **always `PreflightStage::StructureAndPolicyOnly`**.
- `registry_error_code`: non-zero `RegistryError` code when rejected by policy.
- `codec_reject_code`: non-zero `RejectCode` when rejected by framing/canonicity.


## Receipt Digest Commitment (#337)

A signed verification receipt can be anchored on-chain without storing the
receipt: the caller commits `sha256(canonical_json(receipt))` together with a
P-256 attestation from an admin-managed receipt-signing key. The attestation
signs a 129-byte domain-separated preimage that binds the contract address,
`proof_id`, and the digest, so a signature cannot be replayed against another
deployment, proof, or digest. One immutable commitment per proof; retries of
the same digest are idempotent. Registration pauses do not gate receipt
commits or signer management.

| Function | Auth |
|----------|------|
| `add_receipt_signer` / `revoke_receipt_signer` | admin only (max 8 active keys) |
| `commit_receipt_digest` | admin, the proof's tier-2 source, or its tier-3 issuer (tier 1: admin only) |
| `get_receipt_commitment` / `get_receipt_signer` | public |

See `RECEIPT_COMMITMENT.md` for the preimage layout, guard order, errors,
events, and test-vector provenance.

## Events

The registry emits typed Soroban events with `#[contractevent]`:

```text
["proof", "reg", proof_id]        => video_hash, tier, status
["proof", "revoke", proof_id]     => status
["issuer", "add", issuer]         => metadata_hash
["issuer", "revoke", issuer]      => {}
["issuer", "rotate", previous_issuer] => replacement_issuer, rotated_at, grace_expires_at, grace_secs
["issuer", "grace", issuer]       => replacement_issuer, grace_expires_at
["verif", "set", verifier]        => {}
["credroot", "add", root]         => metadata_hash, issued_at
["credroot", "revoke", root]      => {}
["proof", "history", proof_id]    => action, timestamp, actor, reason_code
["admin", "propose", pending]     => current_admin
["admin", "cancel", pending]      => current_admin
["admin", "accept", new_admin]    => previous_admin
["revroot", "set", root]          => {}
["nonrev", "check", root]         => nullifier, revocation_root
["pause", "set", domain]          => paused_by, paused_at, expires_at
["pause", "clear", domain]        => unpaused_by, unpaused_at
["guardian", "set", guardian]     => {}
["dispute", "open", dispute_id]   => proof_id, reason, reporter_hash, commitment_hash, respond_deadline
["dispute", "respond", dispute_id] => proof_id, response_commitment, resolve_deadline
["dispute", "resolve", dispute_id] => proof_id, resolved_at
["dispute", "dismiss", dispute_id] => proof_id, resolved_at
["dispute", "supersede", dispute_id] => proof_id, superseded_by, resolved_at
["verif", "schedule"]             => active_verifier, pending_verifier, activation_ledger, overlap_window, rollback_window
["verif", "activate"]             => active_verifier, previous_verifier, rollback_window_end
["verif", "rollback"]             => active_verifier, previous_verifier
["receipt", "commit", proof_id]   => receipt_digest, tier, public_key, committed_at
["signer", "add", public_key]     => added_at
["signer", "revoke", public_key]  => revoked_at
```

For every successful proof registration, `proof/reg` is emitted before the
corresponding `proof/history` event. Batch registration emits that same pair
for each derived proof in input order. Rejected registrations emit neither
event, so indexers can treat the ordered pair as the registration boundary.

## Lifecycle History (#90)

Every proof carries an append-only history of lifecycle transitions. History
entries are privacy-safe: they contain only `proof_id`, `action`, `timestamp`,
`actor`, and `reason_code`. No `video_hash`, `metadata_hash`, `nullifier`, or
proof bytes are ever stored in history or emitted in history events.

### Actions

```text
Registered  = 1
Verified    = 2
Revoked     = 3
Expired     = 4
Corrected   = 5
TtlUpdated  = 6
```

### Bounds

- `MAX_HISTORY_ENTRIES_PER_PROOF = 256` caps total entries per proof.
- `MAX_HISTORY_LIMIT = 50` caps the maximum number of entries returned by a
  single `get_proof_history` call.

### Query

```text
get_proof_history(proof_id, offset, limit) -> Vec<ProofHistoryEntry>
get_proof_history_count(proof_id) -> u32
```

`offset` is zero-based. `limit` must be `<= MAX_HISTORY_LIMIT`. Entries are
returned in chronological order.

### State Transitions

| Function | Authorization | Effect |
|----------|---------------|--------|
| `verify_proof` | Admin | Records a verification event in history. |
| `expire_proof` | Admin | Sets `status = STATUS_EXPIRED`, records history, and emits `ProofExpired` with topics `[proof, expire, proof_id]` and payload `{reason_code, admin}`. Rejects revoked proofs with `ProofAlreadyRevoked` (#119) and explicitly expired proofs with `AlreadyExpired` (#17). Existing history events remain available to indexers. |
| `correct_proof` | Admin | Updates `metadata_hash` and records history. Rejects if metadata is unchanged. |

All registration functions and `revoke_proof` automatically record history.

### Privacy Properties

- History entries contain no sensitive proof material.
- Reason codes are bounded `u32` values (`0..=255`); free-text reasons are not accepted.
- The `actor` field records the address that authorized the transition, or `None` for anonymous registrations.
- On-chain history events use the topic `["proof", "history", proof_id]` so indexers can filter without reading contract storage.

### Backward Compatibility

Proofs registered before this feature have zero history entries. `get_proof_history`
returns an empty vector for such proofs. The existing `ProofRecord` schema is unchanged.

## Institutional Authority History

The registry maintains an append-only, privacy-preserving audit trail of institutional authority transitions across administrative governance and evidence authorization boundaries:
- Admin transfers (proposals, cancellations, acceptances).
- Institutional issuer authority (additions, metadata updates, rotations, grace settlements, and direct/conflict revocations).
- Emergency pause guardians (assignment and clearing).

### Bounds and Anti-Denial-of-Service Properties

- `MAX_AUTHORITY_HISTORY_PAGE = 50` caps the maximum number of entries returned by a single paginated query, protecting against unbounded iteration costs.
- **Unbounded Iteration Protection**: In addition to global sequential indexing, every approver maintains an independent, 1-based sequential sequence index (`DataKey::ApproverAuthorityHistoryEntry(approver, seq)`). Approver-specific queries index directly into this sequential mapping in O(limit) time without scanning or iterating through historical approvers across the registry.
- Queries with `limit == 0` or `limit > MAX_AUTHORITY_HISTORY_PAGE` fail closed with `RegistryError::HistoryLimitExceeded` (`#16`).

### Query Interface

```text
get_authority_history(offset: u32, limit: u32) -> AuthorityHistoryPage
get_approver_authority_history(approver: Address, offset: u32, limit: u32) -> AuthorityHistoryPage
get_authority_history_at(reference: u32) -> Option<AuthorityHistoryEntry>
get_authority_history_count() -> u32
get_approver_history_count(approver: Address) -> u32
```

`AuthorityHistoryEntry` fields:
- `reference: u32` — stable 1-based sequential reference.
- `ledger_timestamp: u64` — ledger timestamp when the transition was committed on-chain.
- `approver: Address` — the authority principal / approver whose role transitioned.
- `role: u32` — institutional role code (`1 = Admin`, `2 = Issuer`, `3 = Guardian`).
- `transition: u32` — transition code (`1 = Initialized`, `2 = Proposed`, `3 = Cancelled`, `4 = Accepted`, `5 = Added`, `6 = Revoked`, `7 = Rotated`, `8 = Finalized`, `9 = MetadataUpdated`, `10 = ConflictRevoked`).
- `actor: Option<Address>` — authorized actor who executed the change.
- `metadata_hash: Option<BytesN<32>>` — metadata commitment (e.g. issuer metadata hash), if applicable.

`AuthorityHistoryPage` fields:
- `entries: Vec<AuthorityHistoryEntry>`
- `next_offset: u32`
- `next_cursor: Option<u32>`
- `total: u32`

### Privacy and Fail-Closed Boundaries

- Entries preserve evidence privacy: no media hashes, proof bytes, witnesses, or private keys are ever stored or emitted in authority history.
- Historical queries are permissionless and read-only.
- All newly added storage keys (`AuthorityHistorySeq`, `AuthorityHistoryEntry`, `ApproverAuthorityHistorySeq`, `ApproverAuthorityHistoryEntry`) are additive and backward-compatible.

## Dispute And Supersession

`open_dispute`, `respond_dispute`, `resolve_dispute`, `dismiss_dispute`,
`supersede_dispute`, `get_dispute`, `get_open_dispute_count`,
`get_proof_dispute_count`, and `list_proof_disputes` add a bounded,
auditable dispute/correction state machine. Disputes never modify or delete the
disputed proof and are independent of revocation - a disputed proof can still
report `Valid` from `get_proof_status`. Reporter identity is stored only as a
caller-supplied `reporter_hash` commitment, and events carry commitment hashes
and timestamps only.

Bounds: `MAX_OPEN_DISPUTES_PER_PROOF = 4`, `MAX_PROOF_DISPUTES_PAGE = 50`, `REPORTER_COOLDOWN_SECS = 86400`,
`RESPOND_DEADLINE_SECS = 604800`, `RESOLVE_DEADLINE_SECS = 1209600`. All new
storage keys (`Dispute`, `ProofOpenDisputeCount`, `ReporterCooldown`, `ProofDisputeSeq`, `ProofDispute`) are
additive, so upgrading requires no migration and rollback is a plain wasm
redeploy.

See [DISPUTE.md](DISPUTE.md) for the state machine, error codes, threat notes,
and migration/rollback details.

## Contract Error ABI (#344)

`contracts/ERROR_ABI.md` publishes the stable error ABI (`hpx-err/1`) for
`RegistryError`: every discriminant, its variant name, its failure class
(`malformed`, `oversized`, `expired`, `revoked`, `unsupported`, `dependency`,
plus `auth`, `conflict`, `resource`, `state`), and whether the same call may be
retried once an external condition clears.

Codes `1..=80` are frozen and append-only: a new failure takes the next unused
number, and an existing code is never renumbered or reused. The ABI describes
revert values only. It adds no storage keys, changes no entrypoint signature,
and requires no migration.

Failure responses stay privacy-safe: a revert is reported as a code, never as a
dump of the offending input. Proof bytes, public inputs, witnesses, nullifiers,
media, credentials, signatures, and private keys are never part of an error and
never logged, and a rejected call still emits no lifecycle event.

`contracts/harpocrates-registry/src/test_error_abi.rs` reads the document at
compile time and fails if a variant is renamed, renumbered, dropped, duplicated,
or assigned a class outside the documented set:

```bash
cd contracts
cargo test -p harpocrates-registry error_abi -- --nocapture
```

## Scripts

PowerShell helpers live in `scripts/`:

```text
add-issuer.ps1
add-credential-root.ps1
register-anonymous-verified.ps1
register-source.ps1
register-seal.ps1
revoke-credential-root.ps1
set-verifier.ps1
schedule-verifier-rotation.ps1
activate-verifier-rotation.ps1
rollback-verifier-rotation.ps1
```
