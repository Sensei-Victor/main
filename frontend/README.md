# Harpocrates Frontend

React Evidence Studio and Verification Portal.

## Run

```powershell
npm install
npm run dev
```

## Environment

Copy `.env.example` to `.env.local` and set:

```text
VITE_API_BASE=http://127.0.0.1:5050
VITE_HARPOCRATES_REGISTRY_ID=...
VITE_STELLAR_RPC_URL=https://soroban-testnet.stellar.org
VITE_STELLAR_NETWORK=testnet
VITE_STELLAR_READONLY_SOURCE=G...
```

Check both committed environment examples against runtime environment-key
references with `python devx/validate_example_env.py` from the repository root.
The checker does not open local `.env` or `.env.local` files.

## Stellar Client

The Stellar boundary is split into typed modules:

```text
src/stellarTypes.ts         shared registry types and branded hex strings
src/stellarEncoding.ts      hex and Soroban SCVal conversion helpers
src/harpocratesRegistry.ts  typed HarpocratesRegistry calls
src/transactionVerifier.ts  registration transaction envelope & contract verification
src/stellar.ts              public facade for app imports
```

### Registration transaction verification

`verifyTransactionStatus` and `pollTransactionStatus` (`src/transactionVerifier.ts`, re-exported from `src/stellar.ts`) inspect decoded Stellar `xdr.TransactionEnvelope` payloads rather than scanning raw XDR hex:

- Expects a v1 transaction envelope (`envelopeTypeTx`) containing a single `invokeHostFunction` operation whose host function is `hostFunctionTypeInvokeContract` targeting an `scAddressTypeContract` address.
- Compares the invoked 32-byte contract address directly against `StrKey.decodeContract(expectedContractId)` in constant time, setting `contractMatch` (`true`/`false`), `invokedContractId`, and `contractVerificationStatus` (`'matched'` | `'mismatch'`).
- Reports unsupported envelope types (such as `envelopeTypeTxV0` or `envelopeTypeTxFeeBump`), multi-operation transactions, non-invoke-contract operations, and invalid expected contract StrKeys explicitly via `contractVerificationStatus` (`'unsupported_envelope'` | `'multi_operation'` | `'unsupported_operation'` | `'invalid_expected_contract'`) and `contractVerificationReason` while leaving `contractMatch` `undefined` (fail-closed) rather than misreporting them as a contract mismatch.

## Browser support

The supported browser floor, required security capabilities, mobile limitations,
and fail-closed compatibility behavior are documented in
[`BROWSER_SUPPORT.md`](BROWSER_SUPPORT.md). The build consumes the same canonical
target list from `browser-support.mjs`. Verify the matrix with:

```powershell
npm run check:browser-support
```

## Build

```powershell
npm run build
```

The Vite config keeps the initial app bundle small and lazy-loads heavier
runtime code. Expected production chunks include:

```text
react
stellar
noir-runtime
noirClient
barretenberg
barretenberg-threads
```

## Test

Run the Vitest and React Testing Library suite:

```powershell
npm test
```

## Canonical Manifest Serialization

`serializeManifest` uses the shared canonical JSON encoding pinned by
`devx/fixtures/canonical-json/vectors.json`: recursively sorted object keys,
compact separators, ASCII-only escaping, lowercase top-level
`sourceHash`/`proofId` hex digests, and rejection of non-finite numbers. Run the
shared vectors with:

```powershell
npm test -- src/canonicalJson.vectors.test.ts
```

## Batch Verification & Preflight Report

The Batch Verification Workspace supports high-throughput verification of evidence files
and standalone JSON receipts with bounded browser memory and worker concurrency.

Before expensive verification operations (chunked hashing, steganography extraction,
ZK proving), the verifier performs a synchronous **batch preflight check**:
- **Duplicate inputs**: Identifies duplicate files in the input batch before computing hashes.
- **Total bytes**: Calculates aggregate byte counts across the batch upfront.
- **Unsupported formats**: Flags files that do not match supported video containers
  (`.mp4`, `.mov`, `.webm`, `.mkv`, `.avi` / `video/*`) or proof manifests (`.json` / `application/json`).
- **Oversized inputs**: Enforces per-file (`maxFileSizeBytes`) and total batch (`maxTotalSizeBytes`) bounds.

The preflight report is shown as soon as files are added, before the expensive run
starts. It is advisory: the verifier still deduplicates by content hash and enforces
its own size limits during the run. Preflight reports can be exported to JSON and CSV
and follow the selected export privacy profile (the public profile omits filenames).

## Evidence Studio & Recovery

The Evidence Studio (`useEvidence` hook and `StudioView`) allows users to upload source videos, configure identity tiers, and record evidence notes:

- **Evidence Notes Preservation**: Original user-entered evidence notes (`evidenceNotes`) are maintained in memory across recoverable API failures (such as steganography service timeouts or temporary 5xx errors).
- **Stale Server Result Guard**: In-flight server requests cannot overwrite user edits made in the UI during or after a recoverable failure.
- **Reviewed File Identity**: The retry action (`retryEvidence`) is strictly tied to the reviewed file identity (matching file name, size, and last modified timestamp). If a user selects a different file, previous notes are safely reset for the new file context.

## Browser storage policy

All application-owned browser persistence must go through the wrappers in
`src/safeStorage.ts`. The allowlist contains only these public UI preferences:

- `currentView`: the active navigation view
- `selectedTier`: the active identity-tier selection
- `vaultRecoveryRehearsed`: flag indicating whether the one-time vault recovery rehearsal has completed

Credential or nullifier seeds, proof witnesses, generated proofs, raw private
inputs, and every other field are prohibited from both `localStorage` and
`sessionStorage`. Keep secret proof-generation data in memory only.

### Encrypted credential vault bounds

When optional client-side credential vault persistence is used via
`src/credentialVault.ts`, only an encrypted `VaultEnvelope` (`{ v, salt, iv, ct }`)
is persisted under `harpocrates:credential-vault`.

- `parseVaultEnvelope` / `validateVaultEnvelope` bound serialized envelopes to
  `MAX_VAULT_ENVELOPE_BYTES` (16 KiB UTF-8) and decoded ciphertext to
  `MAX_VAULT_CIPHERTEXT_BYTES` (4 KiB / 8,192 hex characters) before JSON
  parsing, hex decoding, or PBKDF2 key derivation.
- `CredentialVault.importEnvelope` validates size, structure, and passphrase
  decryption before replacing stored state; any failure rejects with
  `VaultEnvelopeSizeError` / validation error (or `false` on decryption failure)
  while preserving the existing encrypted vault.

## Cross-tab vault change detection & recovery

The client-side credential vault (`src/credentialVault.ts`) and safe-storage wrappers (`src/safeStorage.ts`) provide explicit cross-tab vault change detection:

- **Stale view invalidation**: When another browser tab modifies, replaces, or removes the encrypted vault envelope in `localStorage`, any currently unlocked vault view in other tabs is immediately invalidated (`isStale(): true`). Active seeds and cryptographic keys in memory are quarantined and access via `getSeeds()` fails-closed (`null`) to prevent accidental generation of stale proof witnesses.
- **Active work preservation**: In-progress witness material and user-registered session work are preserved in a quarantined recovery record (`getPreservedWork()`) until the user selects an explicit recovery action or the inactivity auto-lock fires, which wipes it like an unlocked session.
- **Explicit recovery actions**:
  - `reload`: Discards the local stale session, reloads from storage, and prompts for the new vault passphrase (or unlocks directly if supplied).
  - `overwrite`: Re-encrypts the preserved active work into browser storage under a new passphrase, restoring the session to a valid unlocked state.
  - `discard`: Discards and zeroes out the quarantined active work and cleanly locks the vault.
- **Scope and fail-closed checks**: Only the live `localStorage` vault takes part; vaults on injected or isolated storage (including recovery rehearsals) neither detect cross-tab changes nor send or receive lock broadcasts. A changed envelope is classified (`envelope-updated` / `envelope-corrupted`) only through the size-bounded `parseVaultEnvelope` path and is never adopted; `reload` re-reads it through the normal `unlock` validation, and `overwrite` writes a fresh `v: 2` envelope.
- **Interaction with cross-tab lock**: Storage events never lock or broadcast on their own, and recovery actions lock only the local tab. A `credential-vault-lock` broadcast (or any `lock()`) also discards quarantined preserved work.
- **React integration**: `useCredentialVault` and `<VaultRecoveryBanner />` surface real-time stale notifications and recovery controls with accessible ARIA announcements.

## Batch verification exports & comparison

`src/batchExport.ts` exports privacy-safe batch results (`harpocrates-batch-report` v1)
and supports deterministic comparison of two versioned batch result manifests via:

- `parseBatchResultManifest(input)` — validates `harpocrates-batch-report` v1 JSON or objects and fails closed on malformed JSON, unsupported versions, count mismatches, or invalid item fields.
- `compareBatchManifests(baseline, candidate)` — matches items by canonical statement identity (`video:<hash>` for hashed items, `duplicate:<hash>:<fileName>` for duplicates, `file:<fileName>:<size>` for unhashed items) and separates `trustContextChanges` (`status`, `tier`, `chainStatus`, `metadataHash`, `sourceHash`) from `added`, `removed`, and `unchanged` entries.
- `exportBatchComparisonJSON(baseline, candidate)` — serializes a canonical, byte-for-byte deterministic `harpocrates-batch-comparison` v1 JSON report with code-unit-sorted collections and no wall-clock timestamps.

The sole encrypted exception is `CredentialVault` (`src/credentialVault.ts`),
which persists encrypted credential envelopes under `harpocrates:credential-vault`
(current format `v: 2`, AES-GCM-256 with PBKDF2-SHA256 and version-bound AAD).
Legacy `v: 1` envelopes are upgraded via staged migration (`vault.migrate(password)`
or automatically during `vault.unlock(password)`):
- Decrypts and validates the previous envelope into isolated memory before touching storage.
- Encrypts and round-trip verifies the new `v: 2` envelope in isolated memory.
- Preserves the previous encrypted envelope (including in `harpocrates:credential-vault:backup` during swap) until the new envelope verifies and primary storage readback succeeds.

Credential seeds may be stored locally only in the encrypted VaultEnvelope
managed by `CredentialVault`. To verify recovery preparedness without exposing
live credentials, use `rehearseVaultRecovery()` which executes export and
import roundtrips exclusively through isolated in-memory state containers.

## Resumable Batch Verification Checkpoints

Batch verification (`src/batchVerifier.ts`, `src/batchExport.ts`) supports
fail-closed resumable checkpoints (`harpocrates-batch-checkpoint` v1):

- **Privacy-safe persistence**: Checkpoints (`BatchVerificationCheckpoint`,
  `exportBatchCheckpoint`, `parseBatchCheckpoint`) persist only nonsecret input
  fingerprints (slot index, `inputIndex`, caller-supplied input `id`, name, byte
  size, `lastModified`, MIME type, and bounded head/tail SHA-256 `sampleHash`),
  policy limits, network context, and completed sanitized results. Raw `File`
  handles, media bytes, and wallet addresses are never persisted.
- **Fail-closed resume validation**: `BatchVerifier.resumeBatch` (and
  `runBatch(..., { checkpoint })`) validates input identities, policy limits
  (`maxFileSizeBytes`, `maxTotalSizeBytes`), and network context (`apiBase`,
  `contractId`, `network`) via `validateBatchCheckpoint` and rejects resumption
  with `BatchCheckpointError` on any mismatch or malformed payload, before any
  verifier state changes.
- **Per-item cancellation & result categories**: `BatchVerifier.cancelItem(itemId)`
  cancels a single queued (`pending`) or active (`hashing` / `processing`) item
  via a per-item `AbortController` without stopping unrelated items, returning
  `false` for unknown or already-terminal items. A cancelled canonical item
  releases its hash so a later identical file is verified instead of being
  skipped as its duplicate. `classifyBatchOutcome` maps every `BatchOutcome`
  into a canonical `BatchResultCategory` (`verified`, `skipped`, `cancelled`,
  `failed`, or `in-progress`), surfaced in `BatchSummary` (`verified`,
  `skipped`, `cancelled`, `failed`), `CleanBatchReportItem.resultCategory`,
  `exportBatchJSON` (`counts`), and `exportBatchCSV` (`Result Category`).

## Batch Verification Export Privacy Profiles

Batch verification exports (`src/batchExport.ts`) support two privacy profiles
selectable in the Batch Verification Workspace UI (defaulting to `public`):

- `public`: Shareable verification outcomes and cryptographic commitments only
  (`inputIndex`, `resultCategory`, `status`, `videoHash`, `metadataHash`,
  `sourceHash`, `tier`, `chainStatus`, `fileSizeBytes`, `durationMs`). Excludes
  raw filenames, filename-derived `archiveFileName`, caller-supplied `id` /
  `sourceItemId`, duplicate filename references, diagnostic messages, failure
  reasons, and private issuer notes. Public reports cannot be re-imported with
  `parseBatchResultManifest`.
- `owner-only` (the `exportBatchJSON` / `exportBatchCSV` /
  `sanitizeBatchResults` library default): Full local audit export adding `id`,
  `sourceItemId`, `fileName`, `archiveFileName`, `message`, `duplicateOf`,
  `failureReason`, and `issuerNote` for owner-controlled storage. Archive
  manifests (`exportBatchArchiveManifest`) are always owner-only.

`sanitizeBatchResults(results, { profile, ...archiveFilenameOptions })` takes
the profile inside its options object; `exportBatchJSON(results, profile)` and
`exportBatchCSV(results, profile)` take it as a second argument.

Unsupported profile identifiers fail closed with an error.

## Vault backup export preview

`CredentialVault` (`src/credentialVault.ts`) and `VaultBackupExportPreview`
(`src/components/VaultBackupExportPreview.tsx`) provide a fail-closed backup
export preview:

- `getBackupExportPreview()` / `buildVaultBackupPreview()` inspect the stored
  encrypted `VaultEnvelope` without decrypting it and return only the envelope
  version and nonsecret compatibility metadata (`kdf`, `kdfIterations`, `cipher`,
  and byte lengths). Passphrases, seeds, and raw `salt`/`iv`/`ct` values are
  never included in preview metadata.
- `prepareEncryptedBackupExport(destination)` and `VaultBackupExportPreview`
  require explicit user selection of an encrypted export destination
  (`file-download` or `encrypted-clipboard`) before releasing the serialized
  encrypted envelope. Export destinations are never persisted in `safeStorage`.

## Verification Portal Trust Reason Codes

`src/services/verificationFlow.ts` maps stable trust reason codes
(`TrustReasonCode`) to accessible, privacy-safe copy (`TRUST_REASON_COPY`,
`getTrustReasonCopy`, `resolveTrustReasonCode`, and `explainVerificationTrust`),
and `src/views/VerifyView.tsx` renders this explanation separately below the
underlying proof result so cryptographic proof validity is never obscured by
issuer registry standing:

| Reason Code | Meaning |
| :--- | :--- |
| `TRUSTED_ISSUER` | On-chain registry lists the issuer as active and the endorsement is current. |
| `UNKNOWN_ISSUER` | Issuer address is absent from the on-chain institutional allowlist. Explained as an issuer trust gap, distinct from an invalid signature; the underlying proof result remains visible. |
| `REVOKED_ISSUER` | Issuer is revoked in the on-chain registry; institutional endorsement is withdrawn. |
| `EXPIRED_ENDORSEMENT` | Issuer is active, but the proof record has passed its endorsement expiry window. |
| `INVALID_SIGNATURE` | Cryptographic signature or proof/metadata envelope binding failed (`INVALID_EVIDENCE` / `METADATA_ENVELOPE_MISMATCH`). Fail-closed: never downgraded to `UNKNOWN_ISSUER`. |
| `MALFORMED_ISSUER` | Issuer address on the chain record is malformed or oversized and cannot match a Stellar StrKey. |
| `ISSUER_LOOKUP_UNAVAILABLE` | Registry lookup failed. Fail-closed: neither an unknown issuer nor an invalid signature. |
| `NO_ISSUER_REQUIRED` | Identity tier (Tier 1 Silent Witness or Tier 2 Consistent Source) does not carry an institutional issuer. |
| `ISSUER_CHECK_PENDING` | Issuer lookup against the on-chain registry is still in flight. |
| `OFFLINE_NOT_CHECKED` | Offline local mode ran without querying the Stellar registry; no institutional trust decision was made. |


## Result tabs and statement digest binding

`VerificationResultTabs` (`src/components/VerificationResultTabs.tsx`) and
`resolveVerifiedStatementIdentity` (`src/services/verificationFlow.ts`) bind the
canonical verified statement digest and matching proof identifier across the
`Summary`, `Chain binding`, and `Event corroboration` result tabs. Switching
tabs preserves the exact statement identity across panels, while changing the
underlying statement digest automatically resets active tab selection and
dependent commitment/event inspection views.

## Upload Admission & Queue State

Evidence Studio exposes backend upload admission and queue limits, mapping backend capacity reasons to actionable UI states:

- **Queue & Capacity Reasons**:
  - `queue_full` (HTTP 503): Service concurrency queue is saturated. Displays actionable wait time from `Retry-After` header and provides a single-click Retry button.
  - `identity_limit` (HTTP 429): Concurrent in-flight uploads for the active identity tier or address exceeded limits. Displays queue timeout and retry button.
  - `timeout` (HTTP 503): Request queued but timed out waiting for backend processing slot. Actionable retry state.
  - `rate_limited` (HTTP 429): Standard API rate limiting with retry-after hint.
- **Distinct from Invalid Evidence**:
  - Admission rejections (queue / capacity overloads) are treated as transient and retryable, rendering the `.admission-queue-banner`.
  - Invalid evidence rejections (e.g., 400 Bad Request, 413 Payload Too Large, 415 Unsupported Media Type, or payload integrity mismatches) are distinct failure states representing malformed inputs or integrity violations, rendering the `.invalid-evidence-banner` without falsely attributing capacity limits.

## Verification Timeline Observations

The verification portal (`src/views/VerifyView.tsx`, `src/components/VerificationTimeline.tsx`,
and `src/services/verificationFlow.ts`) extends the 5-stage verification timeline
with observation provenance without replacing the stage model:

- **Observation source & ledger bounds**: Each stage labels its source
  (`Local browser`, `Backend (NeonDB)`, or `Soroban Registry`) and displays
  observed Stellar ledger sequence bounds and on-chain expiry bounds when
  available (`evaluateVerificationObservations`, `formatLedgerBounds`).
- **Stale evidence vs. source disagreements**: The timeline distinguishes
  **Stale evidence** (expired Soroban ledger bounds or backend observations
  older than `DEFAULT_OBSERVATION_STALE_MS`) from **Source disagreement**
  (contradictory identity tiers, mismatched video hashes, revoked on-chain
  records vs. active backend events, or metadata envelope mismatches).

## Evidence Processing Review

Before submitting a proof to Stellar, Evidence Studio requires an explicit
pre-registration review step (`openReview` / `EvidenceReviewSnapshot` in
`src/hooks/useEvidence.ts`, rendered by `src/views/StudioView.tsx`):

- Displays the selected **Identity Tier**, the canonical **Statement Digest**
  (SHA-256 over the public registration statement, excluding private seeds and
  raw media), and the target **Stellar Network** name and passphrase.
- Automatically invalidates an active review whenever the source file, identity
  tier, or Silent Witness proof parameters (`credentialSeed`, `nullifierSeed`)
  change, requiring a fresh review before registration can proceed.
- Enforces fail-closed registration in `registerProof`: submission is blocked
  unless a valid review snapshot matching the current file and proof parameters
  is active.
- Delegated Tier 2/3 registration (optional grantor address) also goes through
  this review: the snapshot records the grantor, the statement digest binds it,
  and `registerProof(wallet, grantor)` is refused unless the grantor matches the
  open review. The confirm button stays disabled until the on-chain delegation
  (`isDelegationActive` / `getDelegation`) is active for the tier's scope.

## Verification Export Preview

`src/views/VerifyView.tsx` provides an **Export Preview** for completed verification results, backed by `buildVerificationExportPreview` and `serializeVerificationExportPreview` in `src/services/verificationFlow.ts`.

- **Included fields**: canonical, privacy-safe summary fields (`videoHash`, `proofId`, `metadataHash`, `mode`, `status`, `summary`, `errorCode`, `chainStatus`, `tier`, `eventCount`, `contractId`, `network`).
- **Freshness**: captures `capturedAt`, `chainRecordCreatedAt`, `latestEventAt`, and freshness `state` (`fresh`, `stale`, or `unverified`).
- **Unresolved checks**: explicitly lists any checks that were not resolved (for example offline mode, missing on-chain record, revoked/expired status, missing backend events, or missing identifiers).
- **No silent refresh**: opening the preview freezes the reviewed snapshot (`trustContextRefreshedOnExport: false`), and downloading or copying JSON exports that exact snapshot without re-querying the backend or Soroban registry.

## Shared Verification Links

Shareable verification links (`src/verificationShareLink.ts`, `src/hooks/useVerification.ts`, `src/App.tsx`, `src/views/VerifyView.tsx`) carry public registry identifiers only (`videoHash`, `proofId`, `metadataHash`, `network`, `contractId`, optional `transactionRef` and `tier`) under `#verify?p=<base64url(canonical-json)>`:

- **Parse-time validation**: `createVerificationSharePayload`, `decodeVerificationSharePayload`, and `parseVerificationShareLink` validate that `network` is a recognized Stellar network passphrase (`isKnownNetworkPassphrase` in `src/networkGuard.ts`, rejecting unknown passphrases with `INVALID_NETWORK`) and `contractId` is a valid Soroban contract StrKey (`StrKey.isValidContract`, rejecting non-contract or malformed keys with `INVALID_CONTRACT_ID`), in addition to 32-byte hex digest and secret-key checks.
- **Deployment and record enforcement**: `loadSharedVerification` compares the link's `network` and `contractId` against the configured deployment before querying backend/chain services, and compares `videoHash`, `proofId`, and `metadataHash` against the loaded on-chain and database records.
- **Distinct fail-closed mismatch state**: when any shared identifier disagrees, `useVerification` sets `status: 'error'` and `errorCode: 'SHARE_LINK_MISMATCH'` (never `'success'`), `VerifyView` renders an alert mismatch banner (`role="alert"`, `data-mismatch="true"`), and `App` surfaces invalid link parse errors directly as an alert banner without invoking verification.
