import type { ChainProofRecord, IdentityTier } from '../stellarTypes'
import type { ProofManifest } from '../proofManifest'
import { EXPECTED_CIRCUIT_VERSION } from '../verifierInputs'
import { networkFromPassphrase, transactionExplorerUrl, contractExplorerUrl } from './explorerLinks'

export const NOIR_CIRCUIT_VERSION = '1' as const

export type ProvenanceMismatch = {
  field: 'videoHash' | 'metadataHash' | 'tier'
  manifestValue: string
  chainValue: string
}

export type ProvenanceStaleness =
  | { stale: false }
  | { stale: true; reason: 'no-chain-record' | 'fetch-error' | 'fetched-long-ago' }

/**
 * Open disputes against the proof, as reported by the registry's
 * `get_open_dispute_count`.
 *
 * `status` keeps the three cases apart: `loading` while the read is
 * still running or nothing was looked up, `known` with the count
 * (including zero), and `unavailable` when the read failed or gave no
 * usable answer. `openCount` is the count when known, else `null`, so
 * an unavailable read is never recorded as zero open disputes.
 */
export type ProvenanceDisputes = {
  status: 'loading' | 'known' | 'unavailable'
  openCount: number | null
}

/** Discriminated dispute-count state, as returned by the lookup hook. */
export type OpenDisputeCountInput =
  | { status: 'loading' }
  | { status: 'known'; count: number }
  | { status: 'unavailable' }

export type ProvenanceRecord = {
  circuit: {
    name: 'silent_witness'
    version: string
  }
  circuitVersion?: number | string
  verifier: {
    contractId: string
    method: string
  }
  network: {
    passphrase: string
    rpcUrl: string
    label: string
  }
  ledger: {
    transactionHash: string | null
    status: number | null
    createdAt: string | null
  }
  metadata: {
    videoHash: string
    metadataHash: string
    sourceHash: string
  }
  links: {
    transaction: string | null
    contract: string | null
  }
  mismatches: ProvenanceMismatch[]
  staleness: ProvenanceStaleness
  disputes: ProvenanceDisputes
  fetchedAt: string
}

const STALE_AFTER_MS = 5 * 60 * 1000

type BuildProvenanceInput = {
  manifest: ProofManifest
  chainProof: ChainProofRecord | null
  rpcUrl: string
  transactionHash: string | null
  method: string
  /**
   * Result of `get_open_dispute_count` as a discriminated state. A plain
   * number is still accepted as a known count, and `null`/omitted means
   * the lookup has not settled yet.
   */
  openDisputeCount?: OpenDisputeCountInput | number | null
  circuitVersion?: number | string | null
  fetchedAt?: Date
}

const TIER_TO_NUMBER: Record<IdentityTier, number> = {
  silent: 0,
  source: 1,
  seal: 2,
}

export function buildProvenanceRecord(input: BuildProvenanceInput): ProvenanceRecord {
  const fetchedAt = input.fetchedAt ?? new Date()
  const network = networkFromPassphrase(input.manifest.network)

  const mismatches = detectMismatches(input.manifest, input.chainProof)
  const staleness = computeStaleness(input.chainProof, fetchedAt)
  const circuitVersion =
    input.circuitVersion !== undefined
      ? (input.circuitVersion ?? undefined)
      : (input.manifest.selectiveDisclosure?.circuitVersion ?? EXPECTED_CIRCUIT_VERSION)

  return {
    circuit: {
      name: 'silent_witness',
      version: NOIR_CIRCUIT_VERSION,
    },
    ...(circuitVersion !== undefined ? { circuitVersion } : {}),
    verifier: {
      contractId: input.manifest.contractId,
      method: input.method,
    },
    network: {
      passphrase: input.manifest.network,
      rpcUrl: input.rpcUrl,
      label: network === 'public' ? 'Stellar Public Network' : 'Stellar Testnet',
    },
    ledger: {
      transactionHash: input.transactionHash,
      status: input.chainProof?.status ?? null,
      createdAt: input.chainProof?.createdAt ?? null,
    },
    metadata: {
      videoHash: input.manifest.videoHash,
      metadataHash: input.manifest.metadataHash,
      sourceHash: input.manifest.sourceHash,
    },
    links: {
      transaction: network && input.transactionHash
        ? transactionExplorerUrl(network, input.transactionHash)
        : null,
      contract: network ? contractExplorerUrl(network, input.manifest.contractId) : null,
    },
    mismatches,
    staleness,
    disputes: normalizeDisputes(input.openDisputeCount),
    fetchedAt: fetchedAt.toISOString(),
  }
}

function detectMismatches(
  manifest: ProofManifest,
  chainProof: ChainProofRecord | null,
): ProvenanceMismatch[] {
  if (!chainProof) return []

  const mismatches: ProvenanceMismatch[] = []

  if (manifest.videoHash !== chainProof.videoHash) {
    mismatches.push({
      field: 'videoHash',
      manifestValue: manifest.videoHash,
      chainValue: chainProof.videoHash,
    })
  }

  if (manifest.metadataHash !== chainProof.metadataHash) {
    mismatches.push({
      field: 'metadataHash',
      manifestValue: manifest.metadataHash,
      chainValue: chainProof.metadataHash,
    })
  }

  const manifestTierNumber = TIER_TO_NUMBER[manifest.tier]
  if (manifestTierNumber !== chainProof.tier) {
    mismatches.push({
      field: 'tier',
      manifestValue: String(manifestTierNumber),
      chainValue: String(chainProof.tier),
    })
  }

  return mismatches
}

function computeStaleness(
  chainProof: ChainProofRecord | null,
  fetchedAt: Date,
): ProvenanceStaleness {
  if (!chainProof) {
    return { stale: true, reason: 'no-chain-record' }
  }

  const createdAt = new Date(chainProof.createdAt)
  if (Number.isNaN(createdAt.getTime())) {
    return { stale: false }
  }

  if (fetchedAt.getTime() - createdAt.getTime() > STALE_AFTER_MS && chainProof.status === 0) {
    // Pending for a long time is worth flagging; confirmed old records are fine.
    return { stale: true, reason: 'fetched-long-ago' }
  }

  return { stale: false }
}

function normalizeDisputeCount(value: number): number | null {
  return Number.isSafeInteger(value) && value >= 0 ? value : null
}

function normalizeDisputes(
  value: OpenDisputeCountInput | number | null | undefined,
): ProvenanceDisputes {
  if (value === null || value === undefined) {
    return { status: 'loading', openCount: null }
  }
  if (typeof value === 'number') {
    const count = normalizeDisputeCount(value)
    return count === null
      ? { status: 'unavailable', openCount: null }
      : { status: 'known', openCount: count }
  }
  if (value.status === 'known') {
    const count = normalizeDisputeCount(value.count)
    return count === null
      ? { status: 'unavailable', openCount: null }
      : { status: 'known', openCount: count }
  }
  return { status: value.status, openCount: null }
}

/**
 * Text for the dispute notice, or `null` when no notice should be shown
 * (still loading, or a known count of zero open disputes). An unavailable
 * read gets its own text so it is never read as "no open disputes".
 */
export function disputeNotice(provenance: Pick<ProvenanceRecord, 'disputes'>): string | null {
  const { status, openCount: count } = provenance.disputes
  if (status === 'unavailable') {
    return 'Dispute status unavailable. The open dispute count could not be read, so this proof may still have open disputes.'
  }
  if (status !== 'known' || count === null || count <= 0) return null
  const noun = count === 1 ? 'dispute' : 'disputes'
  return `This proof has ${count} open ${noun} recorded on chain. A dispute does not by itself invalidate the proof.`
}
