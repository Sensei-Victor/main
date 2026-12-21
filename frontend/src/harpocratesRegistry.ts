import {
  Address,
  BASE_FEE,
  Contract,
  Networks,
  TransactionBuilder,
  scValToNative,
} from '@stellar/stellar-sdk'
import type { xdr } from '@stellar/stellar-sdk'

type RegistryScVal = xdr.ScVal
import { rpc } from '@stellar/stellar-sdk'
import { signTransaction } from '@stellar/freighter-api'
import {
  asHex32,
  asHexBytes,
  bytesToHex,
  scBytes,
  scBytes32,
  scU32,
} from './stellarEncoding'
import { sha256 } from './utils'
import { assertReleaseCompatibility } from './releaseCompatibility'
import type { TransactionStateMachine } from './transactionStateMachine'
import type {
  ChainDisputeRecord,
  ChainProofRecord,
  ChainVerifierState,
  Hex32,
  IdentityTier,
  IssuerRecord,
  NormalizedRegisterProofInput,
  OpenDisputeInput,
  RegisterProofInput,
  RegisterProofResult,
  RegistryMethod,
  RespondDisputeInput,
  TxState,
} from './stellarTypes'

const RPC_URL = import.meta.env.VITE_STELLAR_RPC_URL ?? 'https://soroban-testnet.stellar.org'

/**
 * The network passphrase the deployed contract was built against.
 * Exported so network-guard code can compare it with the wallet's reported
 * network without duplicating the constant.
 */
export const CONTRACT_NETWORK_PASSPHRASE: string = Networks.TESTNET

const NETWORK_PASSTHRASE = CONTRACT_NETWORK_PASSPHRASE
const READONLY_SOURCE = import.meta.env.VITE_STELLAR_READONLY_SOURCE ?? ''
const POLL_INTERVAL_MS = 1000
const POLL_TIMEOUT_MS = 30000

/** Registration-domain bits mirrored from the registry contract's pause keys. */
const PAUSE_DOMAIN_BITS = [1 << 0, 1 << 1, 1 << 2]

export function requireReadSource(source?: string): string {
  const resolved = source || READONLY_SOURCE
  if (!resolved) {
    throw new Error('Set VITE_STELLAR_READONLY_SOURCE or connect a wallet for on-chain verification.')
  }
  return resolved
}

type SendTransactionResponse = Awaited<ReturnType<rpc.Server['sendTransaction']>>

/**
 * Read a `u64` field out of a decoded contract value as Unix seconds.
 *
 * Soroban decodes `u64` to `bigint`, which JSON-style consumers cannot carry,
 * so the record types hold plain numbers. An absent or non-finite field stays
 * `null` rather than becoming `0`, because `0` means "never expires" on chain
 * and must not be produced by a decoding failure.
 */
function toUnixSeconds(value: unknown): number | null {
  if (value === null || value === undefined) return null
  const seconds = Number(value)
  return Number.isFinite(seconds) ? seconds : null
}

function initialTxState(status: string): TxState {
  if (status === 'PENDING' || status === 'DUPLICATE') return 'awaiting_confirmation'
  return 'submitting'
}

function resolveTxState(
  pollResult: rpc.Api.GetSuccessfulTransactionResponse | null,
  timedOut: boolean,
): TxState {
  if (timedOut) return 'timeout'
  if (pollResult) return 'confirmed'
  return 'failed'
}

function resolveStatus(
  isRejected: boolean,
  pollResult: rpc.Api.GetSuccessfulTransactionResponse | null,
  timedOut: boolean,
): string {
  if (isRejected) return 'REJECTED_BY_WALLET'
  if (timedOut) return 'TIMEOUT'
  if (pollResult) return 'SUCCESS'
  return 'FAILED'
}

type SimulationOutcome =
  | { kind: 'error'; message: string }
  | { kind: 'empty' }
  | { kind: 'value'; value: unknown }

/**
 * Shared read path for registry queries: build a simulation-only transaction
 * against the read source and decode the returned value.
 */
async function simulateContractRead(
  contractId: string,
  method: RegistryMethod,
  args: RegistryScVal[],
  sourceAddress?: string,
): Promise<SimulationOutcome> {
  const source = requireReadSource(sourceAddress)

  const server = new rpc.Server(RPC_URL)
  const account = await server.getAccount(source)
  const contract = new Contract(contractId)
  const transaction = new TransactionBuilder(account, {
    fee: BASE_FEE,
    networkPassphrase: NETWORK_PASSTHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build()

  const simulation = await server.simulateTransaction(transaction)
  if (rpc.Api.isSimulationError(simulation)) {
    return { kind: 'error', message: String(simulation.error) }
  }
  if (!rpc.Api.isSimulationSuccess(simulation) && !rpc.Api.isSimulationRestore(simulation)) {
    return { kind: 'empty' }
  }

  const native = simulation.result?.retval ? scValToNative(simulation.result.retval) : null
  if (native === null || native === undefined) return { kind: 'empty' }
  return { kind: 'value', value: native }
}

function requireSimulationValue(outcome: SimulationOutcome): unknown | null {
  if (outcome.kind === 'error') throw new Error(outcome.message)
  if (outcome.kind === 'empty') return null
  return outcome.value
}

/**
 * Shared write path: sign a contract call with the connected wallet, submit it,
 * and optionally poll for confirmation, reporting progress through the
 * transaction state machine when one is supplied.
 */
async function submitSignedContractCall(
  input: {
    contractId: string
    publicKey: string
    method: RegistryMethod
    args: RegistryScVal[]
    machine?: TransactionStateMachine
    waitForConfirmation?: boolean
  },
): Promise<RegisterProofResult> {
  const { contractId, publicKey, method, args, machine, waitForConfirmation = true } = input

  machine?.send({ type: 'SUBMIT' })

  try {
    const server = new rpc.Server(RPC_URL)
    const account = await server.getAccount(publicKey)
    const contract = new Contract(contractId)
    const operation = contract.call(method, ...args)

    const transaction = new TransactionBuilder(account, {
      fee: BASE_FEE,
      networkPassphrase: NETWORK_PASSTHRASE,
    })
      .addOperation(operation)
      .setTimeout(90)
      .build()

    const prepared = await server.prepareTransaction(transaction)
    const signed = await signTransaction(prepared.toXDR(), {
      networkPassphrase: NETWORK_PASSTHRASE,
      address: publicKey,
    })

    if (signed.error) {
      const err = new Error(signed.error.message || 'Transaction rejected by wallet.')
      machine?.send({ type: 'FAILED', error: err.message })
      return {
        hash: '',
        status: 'REJECTED_BY_WALLET',
        txState: 'failed',
      }
    }

    const signedTransaction = TransactionBuilder.fromXDR(signed.signedTxXdr, NETWORK_PASSTHRASE)
    const submitted: SendTransactionResponse = await server.sendTransaction(signedTransaction)

    if ('errorResultXdr' in submitted && submitted.errorResultXdr) {
      const err = new Error(`Stellar RPC rejected the transaction: ${submitted.errorResultXdr}`)
      machine?.send({ type: 'FAILED', error: err.message })
      return {
        hash: submitted.hash ?? '',
        status: 'REJECTED_BY_RPC',
        txState: 'failed',
      }
    }

    if (!waitForConfirmation) {
      return {
        hash: submitted.hash,
        status: submitted.status,
        txState: initialTxState(submitted.status),
      }
    }

    const pollResult = await pollForConfirmation(server, submitted.hash)
    const timedOut = pollResult === null
    const status = resolveStatus(false, pollResult, timedOut)

    machine?.send({ type: 'TX_HASH_RECEIVED', hash: submitted.hash })
    if (status === 'SUCCESS') {
      machine?.send({ type: 'CONFIRMED' })
    } else if (timedOut) {
      machine?.send({ type: 'TIMEOUT' })
    } else {
      machine?.send({ type: 'FAILED', error: status })
    }

    return {
      hash: submitted.hash,
      status,
      txState: resolveTxState(pollResult, timedOut),
    }
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error)
    machine?.send({ type: 'FAILED', error: msg })
    throw error
  }
}

export async function registerProofOnStellar(
  input: RegisterProofInput,
  waitForConfirmation = true,
): Promise<RegisterProofResult> {
  const normalized = normalizeRegisterProofInput(input)
  return submitSignedContractCall({
    contractId: normalized.contractId,
    publicKey: normalized.publicKey,
    method: methodForTier(normalized.tier),
    args: argsForTier(normalized),
    waitForConfirmation,
  })
}

export async function pollForConfirmation(
  server: rpc.Server,
  hash: string,
  timeoutMs = POLL_TIMEOUT_MS,
): Promise<rpc.Api.GetSuccessfulTransactionResponse | null> {
  const start = Date.now()

  while (Date.now() - start < timeoutMs) {
    const response = await server.getTransaction(hash)
    if (response.status === 'SUCCESS') {
      return response as rpc.Api.GetSuccessfulTransactionResponse
    }
    if (response.status === 'FAILED') {
      return null
    }
    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS))
  }

  return null
}

function mapProofRecord(native: Record<string, unknown>): ChainProofRecord {
  return {
    videoHash: bytesToHex(native.video_hash as Uint8Array),
    metadataHash: bytesToHex(native.metadata_hash as Uint8Array),
    tier: Number(native.tier),
    status: Number(native.status),
    createdAt: String(native.created_at),
    expiresAt: toUnixSeconds(native.expires_at),
    source: native.source ? String(native.source) : null,
    issuer: native.issuer ? String(native.issuer) : null,
  }
}

export async function getProofByVideoHash(
  contractId: string,
  videoHash: string,
  sourceAddress?: string,
): Promise<ChainProofRecord | null> {
  assertReleaseCompatibility()
  const outcome = await simulateContractRead(
    contractId,
    'get_by_video',
    [scBytes32(asHex32(videoHash, 'videoHash'))],
    sourceAddress,
  )
  const native = requireSimulationValue(outcome)
  return native ? mapProofRecord(native as Record<string, unknown>) : null
}

export async function getProof(
  contractId: string,
  proofId: string,
  sourceAddress?: string,
): Promise<ChainProofRecord | null> {
  const outcome = await simulateContractRead(
    contractId,
    'get_proof',
    [scBytes32(asHex32(proofId, 'proofId'))],
    sourceAddress,
  )
  const native = requireSimulationValue(outcome)
  return native ? mapProofRecord(native as Record<string, unknown>) : null
}

export async function getIssuerRecord(
  contractId: string,
  issuer: string,
  sourceAddress?: string,
): Promise<IssuerRecord | null> {
  const outcome = await simulateContractRead(
    contractId,
    'get_issuer',
    [new Address(issuer).toScVal()],
    sourceAddress,
  )
  const native = requireSimulationValue(outcome)
  if (!native) return null

  const record = native as Record<string, unknown>
  return {
    metadataHash: bytesToHex(record.metadata_hash as Uint8Array),
    active: Boolean(record.active),
  }
}

function mapHistoryEntry(native: Record<string, unknown>) {
  return {
    action: Number(native.action),
    timestamp: String(native.timestamp),
    actor: native.actor ? String(native.actor) : null,
    reasonCode: Number(native.reason_code),
  }
}

export async function getProofHistory(
  contractId: string,
  proofId: string,
  offset: number,
  limit: number,
  sourceAddress?: string,
) {
  const outcome = await simulateContractRead(
    contractId,
    'get_proof_history',
    [scBytes32(asHex32(proofId, 'proofId')), scU32(offset), scU32(limit)],
    sourceAddress,
  )
  const native = requireSimulationValue(outcome)
  const entries = Array.isArray(native)
    ? (native as Record<string, unknown>[]).map(mapHistoryEntry)
    : []
  return { entries, count: entries.length }
}

export async function getProofHistoryAt(
  contractId: string,
  proofId: string,
  sourceAddress?: string,
  seq?: number,
) {
  const outcome = await simulateContractRead(
    contractId,
    'get_proof_history_at',
    [scBytes32(asHex32(proofId, 'proofId')), scU32(seq ?? 1)],
    sourceAddress,
  )
  const native = requireSimulationValue(outcome)
  return native ? mapHistoryEntry(native as Record<string, unknown>) : null
}

export async function getProofHistoryCount(
  contractId: string,
  proofId: string,
  sourceAddress?: string,
): Promise<number> {
  const outcome = await simulateContractRead(
    contractId,
    'get_proof_history_count',
    [scBytes32(asHex32(proofId, 'proofId'))],
    sourceAddress,
  )
  const native = requireSimulationValue(outcome)
  return native ? Number(native) : 0
}

export async function getVerifierState(
  contractId: string,
  sourceAddress?: string,
): Promise<ChainVerifierState | null> {
  const outcome = await simulateContractRead(contractId, 'get_verifier_state', [], sourceAddress)
  const native = requireSimulationValue(outcome)
  if (!native) return null

  const record = native as Record<string, unknown>
  return {
    activeVerifier: record.active_verifier ? String(record.active_verifier) : null,
    pendingVerifier: record.pending_verifier ? String(record.pending_verifier) : null,
    previousVerifier: record.previous_verifier ? String(record.previous_verifier) : null,
    activationLedger: String(record.activation_ledger),
    overlapWindow: String(record.overlap_window),
    rollbackWindow: String(record.rollback_window),
    rollbackWindowEnd: String(record.rollback_window_end),
  }
}

export async function verifyProof(
  contractId: string,
  publicKey: string,
  proofId: string,
  reasonCode: number,
  machine?: TransactionStateMachine,
): Promise<RegisterProofResult> {
  return submitSignedContractCall({
    contractId,
    publicKey,
    method: 'verify_proof',
    args: [new Address(publicKey).toScVal(), scBytes32(asHex32(proofId, 'proofId')), scU32(reasonCode)],
    machine,
  })
}

export async function expireProof(
  contractId: string,
  publicKey: string,
  proofId: string,
  reasonCode: number,
  machine?: TransactionStateMachine,
): Promise<RegisterProofResult> {
  return submitSignedContractCall({
    contractId,
    publicKey,
    method: 'expire_proof',
    args: [new Address(publicKey).toScVal(), scBytes32(asHex32(proofId, 'proofId')), scU32(reasonCode)],
    machine,
  })
}

export async function correctProof(
  contractId: string,
  publicKey: string,
  proofId: string,
  newMetadataHash: string,
  reasonCode: number,
  machine?: TransactionStateMachine,
): Promise<RegisterProofResult> {
  return submitSignedContractCall({
    contractId,
    publicKey,
    method: 'correct_proof',
    args: [
      new Address(publicKey).toScVal(),
      scBytes32(asHex32(proofId, 'proofId')),
      scBytes32(asHex32(newMetadataHash, 'newMetadataHash')),
      scU32(reasonCode),
    ],
    machine,
  })
}

/**
 * Read the registration pause surface for the banner.
 *
 * The contract stores one bounded pause record per registration-domain bit;
 * a record whose `expires_at` has already elapsed is not a pause. The read
 * therefore re-derives "paused" locally from the raw records so a stale,
 * expired record can never be presented as an active pause.
 */
export async function getRegistrationPause(
  contractId: string,
  sourceAddress?: string,
): Promise<{ paused: boolean; expiresAt: number | null }> {
  assertReleaseCompatibility()

  let paused = false
  let expiresAt: number | null = null
  const nowMs = Date.now()

  for (const domain of PAUSE_DOMAIN_BITS) {
    const outcome = await simulateContractRead(
      contractId,
      'get_pause_state',
      [scU32(domain)],
      sourceAddress,
    )
    const native = requireSimulationValue(outcome)
    if (!native) continue

    const record = native as Record<string, unknown>
    const expiryMs = toUnixSeconds(record.expires_at)
    if (expiryMs === null) continue
    const expiryMsTotal = expiryMs * 1000
    if (expiryMsTotal <= nowMs) continue

    paused = true
    if (expiresAt === null || expiryMsTotal > expiresAt) {
      expiresAt = expiryMsTotal
    }
  }

  return { paused, expiresAt }
}

// ---------------------------------------------------------------------------
// Dispute workflow
// ---------------------------------------------------------------------------

/**
 * Stable on-chain dispute reason codes mirrored from the registry contract.
 * Kept as plain const objects (not TS enums) so the build's
 * `erasableSyntaxOnly` constraint holds.
 */
export const DisputeReason = {
  ContentError: 1,
  MetadataError: 2,
  TierMismatch: 3,
  CredentialLapsed: 4,
  PrivacyViolation: 5,
  Other: 6,
} as const

export type DisputeReason = (typeof DisputeReason)[keyof typeof DisputeReason]

export const DISPUTE_REASON_LABELS: Record<DisputeReason, string> = {
  [DisputeReason.ContentError]: 'Content error (tampered or invalid video/content)',
  [DisputeReason.MetadataError]: 'Metadata error (incorrect claims/attributes)',
  [DisputeReason.TierMismatch]: 'Tier mismatch (wrong identity tier)',
  [DisputeReason.CredentialLapsed]: 'Credential lapsed (expired or stale root)',
  [DisputeReason.PrivacyViolation]: 'Privacy violation (unauthorized disclosure)',
  [DisputeReason.Other]: 'Other',
}

export const DisputeStatus = {
  Open: 1,
  Responded: 2,
  Resolved: 3,
  Dismissed: 4,
  Superseded: 5,
} as const

export type DisputeStatus = (typeof DisputeStatus)[keyof typeof DisputeStatus]

export const DISPUTE_STATUS_LABELS: Record<DisputeStatus, string> = {
  [DisputeStatus.Open]: 'Open',
  [DisputeStatus.Responded]: 'Responded',
  [DisputeStatus.Resolved]: 'Resolved',
  [DisputeStatus.Dismissed]: 'Dismissed',
  [DisputeStatus.Superseded]: 'Superseded',
}

export function isValidDisputeReason(reason: number): reason is DisputeReason {
  return Number.isInteger(reason) && reason >= 1 && reason <= 6
}

export function isValidEvidenceHash(hash: string): boolean {
  return /^[0-9a-fA-F]{64}$/.test(hash.trim())
}

export function validateDisputeReason(reason: number): DisputeReason {
  if (!isValidDisputeReason(reason)) {
    throw new Error('Dispute reason must be an integer between 1 and 6.')
  }
  return reason as DisputeReason
}

export function validateEvidenceHash(hash: string, label = 'evidenceHash'): Hex32 {
  const trimmed = hash.trim()
  if (!isValidEvidenceHash(trimmed)) {
    throw new Error(`${label} must be a 64-character (32-byte) hex string.`)
  }
  return asHex32(trimmed, label)
}

function generateRandomHex32(): string {
  const bytes = new Uint8Array(32)
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes)
  } else {
    for (let i = 0; i < 32; i++) bytes[i] = Math.floor(Math.random() * 256)
  }
  return bytesToHex(bytes)
}

/**
 * Open a dispute challenging a registered proof on the Stellar registry.
 * Validates reason codes and evidence hash format client-side before any RPC
 * or wallet interaction, and tracks progress through the state machine when
 * one is supplied.
 */
export async function openDispute(
  input: OpenDisputeInput,
  machine?: TransactionStateMachine,
): Promise<RegisterProofResult> {
  const reason = validateDisputeReason(Number(input.reason))
  const evidenceHash = validateEvidenceHash(input.evidenceHash, 'evidenceHash')
  const proofId = asHex32(input.proofId, 'proofId')
  const disputeId = asHex32(input.disputeId ?? generateRandomHex32(), 'disputeId')

  const reporterHash = asHex32(
    input.reporterHash ?? (await sha256(`${input.publicKey}:${proofId}`)),
    'reporterHash',
  )

  return submitSignedContractCall({
    contractId: input.contractId,
    publicKey: input.publicKey,
    method: 'open_dispute',
    args: [
      new Address(input.publicKey).toScVal(),
      scBytes32(reporterHash),
      scBytes32(disputeId),
      scBytes32(proofId),
      scU32(reason),
      scBytes32(evidenceHash),
    ],
    machine,
  })
}

/**
 * Respond to an open dispute as the issuer (Tier 3) or source (Tier 2).
 * Validates the response commitment format client-side before any RPC or
 * wallet interaction, and tracks progress through the state machine when one
 * is supplied.
 */
export async function respondDispute(
  input: RespondDisputeInput,
  machine?: TransactionStateMachine,
): Promise<RegisterProofResult> {
  const disputeId = asHex32(input.disputeId, 'disputeId')
  const responseCommitment = validateEvidenceHash(input.responseCommitment, 'responseCommitment')

  return submitSignedContractCall({
    contractId: input.contractId,
    publicKey: input.publicKey,
    method: 'respond_dispute',
    args: [new Address(input.publicKey).toScVal(), scBytes32(disputeId), scBytes32(responseCommitment)],
    machine,
  })
}

/**
 * Read a dispute record from the registry by dispute ID.
 *
 * Simulation-only read; no signing is required. Resolves to `null` when the
 * contract returns an empty `Option` (no such dispute).
 */
export async function getDispute(
  contractId: string,
  disputeId: string,
  sourceAddress?: string,
): Promise<ChainDisputeRecord | null> {
  const outcome = await simulateContractRead(
    contractId,
    'get_dispute',
    [scBytes32(asHex32(disputeId, 'disputeId'))],
    sourceAddress,
  )
  const native = requireSimulationValue(outcome)
  if (!native) return null

  const record = native as Record<string, unknown>
  const reasonCode = Number(record.reason)
  return {
    disputeId: bytesToHex(record.dispute_id as Uint8Array),
    proofId: bytesToHex(record.proof_id as Uint8Array),
    reason: DISPUTE_REASON_LABELS[reasonCode as DisputeReason] ?? String(record.reason),
    status: Number(record.status),
    openedAt: toUnixSeconds(record.opened_at),
    resolvedAt: toUnixSeconds(record.resolved_at),
    opener: record.reporter ? String(record.reporter) : null,
  }
}

/**
 * Read the number of open disputes for a proof ID.
 *
 * Simulation-only read; no signing is required. Resolves to `null` when the
 * contract returns no value, and throws when the read itself fails so the
 * caller can tell "unknown" apart from "zero".
 */
export async function getOpenDisputeCount(
  contractId: string,
  proofId: string,
  sourceAddress?: string,
): Promise<number | null> {
  const outcome = await simulateContractRead(
    contractId,
    'get_open_dispute_count',
    [scBytes32(asHex32(proofId, 'proofId'))],
    sourceAddress,
  )
  const native = requireSimulationValue(outcome)
  return native ? Number(native) : null
}

function normalizeRegisterProofInput(input: RegisterProofInput): NormalizedRegisterProofInput {
  return {
    ...input,
    videoHash: asHex32(input.videoHash, 'videoHash'),
    metadataHash: asHex32(input.metadataHash, 'metadataHash'),
    proofId: asHex32(input.proofId, 'proofId'),
    silentWitness: input.silentWitness
      ? {
          publicInputs: asHexBytes(input.silentWitness.publicInputs, 'silentWitness.publicInputs'),
          proof: asHexBytes(input.silentWitness.proof, 'silentWitness.proof'),
        }
      : undefined,
  }
}

function methodForTier(tier: IdentityTier): RegistryMethod {
  if (tier === 'silent') return 'register_anonymous_verified'
  if (tier === 'seal') return 'register_seal'
  return 'register_source'
}

function argsForTier(input: NormalizedRegisterProofInput) {
  const videoHash = scBytes32(input.videoHash)
  const metadataHash = scBytes32(input.metadataHash)
  const proofId = scBytes32(input.proofId)
  const address = new Address(input.publicKey).toScVal()

  if (input.tier === 'silent') {
    if (!input.silentWitness) {
      throw new Error('Silent Witness registration requires Noir proof artifacts.')
    }

    return [
      videoHash,
      metadataHash,
      proofId,
      scBytes(input.silentWitness.publicInputs),
      scBytes(input.silentWitness.proof),
    ]
  }

  return [address, videoHash, metadataHash, proofId]
}
