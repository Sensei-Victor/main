/**
 * verificationFlow — orchestrates the verification portal flow and maps
 * stable trust reason codes to accessible, privacy-safe copy.
 *
 * Responsibility: combine the Flask extraction, NeonDB lookup, and the
 * Soroban on-chain registry into a single structured result with independent
 * trust dimensions, and bind cached verification results to their statement
 * and trust snapshot identity so incompatible context changes require a fresh
 * explicit verification result.
 * Issuer trust standing is kept separate from proof/signature validity.
 * No React state.
 */

import type { ChainProofRecord, IssuerRecord } from '../stellarTypes'
import type { ProofEvent } from '../types'
import type { VerificationErrorCode, VerificationStatus } from '../hooks/useVerification'
import {
  isLookupEligibleIssuer,
  type IssuerTrustState,
} from '../provenance/issuerTrust'
import { assertValidVideoHash } from './videoHash'
import {
  extractMetadata,
  fetchProofEventsByVideo,
  getOnChainProof,
} from './verificationService'

export type TrustDimensionKey =
  | 'contentIntegrity'
  | 'chainRegistration'
  | 'issuerTrust'
  | 'freshness'

export type TrustDimensionState =
  | 'verified'
  | 'failed'
  | 'unverified'
  | 'not_applicable'

export type TrustDimensionResult = {
  key: TrustDimensionKey
  label: string
  state: TrustDimensionState
  code: string
  summary: string
}

export type TrustDimensions = {
  contentIntegrity: TrustDimensionResult
  chainRegistration: TrustDimensionResult
  issuerTrust: TrustDimensionResult
  freshness: TrustDimensionResult
}

export type OverallTrustVerdict = 'verified' | 'failed' | 'incomplete'

export type StructuredVerificationModel = {
  overall: OverallTrustVerdict
  hasFailure: boolean
  failedDimensions: TrustDimensionKey[]
  dimensions: TrustDimensions
}

export type VerificationDimensionsInput = {
  hasHarpocratesMetadata?: boolean | null
  metadataEnvelopeMismatch?: boolean
  onChain: ChainProofRecord | null
  events?: ProofEvent[]
  issuerRecord?: IssuerRecord | null
  offline?: boolean
  errorCode?: string | null
  nowUnixSeconds?: number
}

export type VerificationCheckStatus = 'passed' | 'failed' | 'warning' | 'info'

export type PublicInputCheck = {
  id: string
  name: string
  status: VerificationCheckStatus
  summary: string
  value?: string | null
  detail?: string
}

export type ChainObservation = {
  id: string
  label: string
  value: string
  status?: VerificationCheckStatus
  detail?: string
}

export type TrustReason = {
  id: string
  title: string
  status: VerificationCheckStatus
  description: string
}

export type VerificationDetails = {
  publicInputChecks: PublicInputCheck[]
  chainObservations: ChainObservation[]
  trustReasons: TrustReason[]
}

export type VerificationDetailOptions = {
  videoHash: string
  hasHarpocratesMetadata?: boolean
  events?: ProofEvent[]
  onChain?: ChainProofRecord | null
  proofId?: string | null
  tier?: string | null
  metadataHash?: string | null
  offline?: boolean
  errorCode?: string | null
}

/**
 * Stable trust reason codes surfaced by the verification portal.
 *
 * Unknown issuer trust (`UNKNOWN_ISSUER`) is intentionally distinct from a
 * cryptographic proof or signature failure (`INVALID_SIGNATURE`) and from a
 * registry read outage (`ISSUER_LOOKUP_UNAVAILABLE`).
 */
export type TrustReasonCode =
  | 'TRUSTED_ISSUER'
  | 'UNKNOWN_ISSUER'
  | 'REVOKED_ISSUER'
  | 'EXPIRED_ENDORSEMENT'
  | 'INVALID_SIGNATURE'
  | 'MALFORMED_ISSUER'
  | 'ISSUER_LOOKUP_UNAVAILABLE'
  | 'NO_ISSUER_REQUIRED'
  | 'ISSUER_CHECK_PENDING'
  | 'OFFLINE_NOT_CHECKED'

export type TrustReasonSeverity = 'positive' | 'neutral' | 'caution' | 'critical'

export type TrustReasonCopy = {
  code: TrustReasonCode
  /** Short, accessible heading for the trust assessment. */
  heading: string
  /** Plain-language explanation of the issuer trust standing. */
  explanation: string
  /** Explicit guidance separating issuer trust from cryptographic signature validity. */
  signatureDistinction: string
  severity: TrustReasonSeverity
  /** True when the reason indicates a critical/tampered failure rather than a trust caveat. */
  isAlert: boolean
}

export const TRUST_REASON_COPY: Readonly<Record<TrustReasonCode, TrustReasonCopy>> = {
  TRUSTED_ISSUER: {
    code: 'TRUSTED_ISSUER',
    heading: 'Trusted registry issuer',
    explanation:
      'The on-chain registry lists this issuer as active, so institutional endorsement is current.',
    signatureDistinction:
      'Issuer standing is confirmed independently alongside the underlying proof result.',
    severity: 'positive',
    isAlert: false,
  },
  UNKNOWN_ISSUER: {
    code: 'UNKNOWN_ISSUER',
    heading: 'Unknown issuer (not in trust registry)',
    explanation:
      'This issuer address is not registered in the on-chain institutional allowlist, so institutional endorsement cannot be confirmed.',
    signatureDistinction:
      'This is an issuer trust gap, not an invalid signature. Review the underlying proof result above to see whether the artifact proof itself verified.',
    severity: 'caution',
    isAlert: false,
  },
  REVOKED_ISSUER: {
    code: 'REVOKED_ISSUER',
    heading: 'Issuer revoked in registry',
    explanation:
      'The on-chain registry lists this issuer as revoked. Institutional endorsement has been withdrawn.',
    signatureDistinction:
      'Revocation reflects withdrawn issuer standing, even when the underlying proof record remains registered on chain.',
    severity: 'critical',
    isAlert: true,
  },
  EXPIRED_ENDORSEMENT: {
    code: 'EXPIRED_ENDORSEMENT',
    heading: 'Issuer endorsement expired',
    explanation:
      'The issuer remains active, but this proof record has passed its endorsement expiry window.',
    signatureDistinction:
      'Expiry ends current institutional endorsement without implying the original signature was invalid.',
    severity: 'caution',
    isAlert: false,
  },
  INVALID_SIGNATURE: {
    code: 'INVALID_SIGNATURE',
    heading: 'Invalid signature or proof binding',
    explanation:
      'The cryptographic signature or proof binding failed verification. Do not treat this artifact as authentic.',
    signatureDistinction:
      'This is a cryptographic verification failure, separate from whether an issuer is listed in the trust registry.',
    severity: 'critical',
    isAlert: true,
  },
  MALFORMED_ISSUER: {
    code: 'MALFORMED_ISSUER',
    heading: 'Issuer address cannot be checked',
    explanation:
      'The issuer address on the chain record is malformed or oversized and cannot match any Stellar registry issuer.',
    signatureDistinction:
      'Issuer trust could not be evaluated; inspect the underlying proof result separately.',
    severity: 'caution',
    isAlert: false,
  },
  ISSUER_LOOKUP_UNAVAILABLE: {
    code: 'ISSUER_LOOKUP_UNAVAILABLE',
    heading: 'Issuer trust lookup unavailable',
    explanation:
      'The on-chain issuer registry could not be read, so no institutional trust decision was made.',
    signatureDistinction:
      'A registry lookup outage is neither an unknown issuer nor an invalid signature. The underlying proof result remains visible above.',
    severity: 'caution',
    isAlert: false,
  },
  NO_ISSUER_REQUIRED: {
    code: 'NO_ISSUER_REQUIRED',
    heading: 'No institutional issuer on this tier',
    explanation:
      'This identity tier does not carry an institutional issuer endorsement.',
    signatureDistinction:
      'Verification for this tier relies on the underlying proof result rather than an institutional issuer registry entry.',
    severity: 'neutral',
    isAlert: false,
  },
  ISSUER_CHECK_PENDING: {
    code: 'ISSUER_CHECK_PENDING',
    heading: 'Checking issuer trust registry',
    explanation:
      'Querying the on-chain registry to check institutional issuer standing.',
    signatureDistinction:
      'Issuer trust is resolved separately from the underlying proof result.',
    severity: 'neutral',
    isAlert: false,
  },
  OFFLINE_NOT_CHECKED: {
    code: 'OFFLINE_NOT_CHECKED',
    heading: 'Issuer trust not checked (offline)',
    explanation:
      'Offline local mode does not query the Stellar registry, so no institutional trust decision was made.',
    signatureDistinction:
      'Only local structural checks ran; neither on-chain issuer trust nor registry status was verified.',
    severity: 'neutral',
    isAlert: false,
  },
}

/** Return the canonical, privacy-safe copy for a stable trust reason code. */
export function getTrustReasonCopy(code: TrustReasonCode): TrustReasonCopy {
  return TRUST_REASON_COPY[code]
}

export type ResolveTrustReasonInput = {
  /** Whether verification ran in offline local-only mode. */
  offline?: boolean
  /** Current verification lifecycle status. */
  status?: VerificationStatus
  /** Stable verification error code, if any. */
  errorCode?: VerificationErrorCode | null
  /** Resolved issuer trust state from `resolveIssuerTrust` / `useIssuerTrust`. */
  issuerTrustState?: IssuerTrustState | null
  /** On-chain proof record, if one was loaded. */
  chainProof?: ChainProofRecord | null
}

function mapIssuerTrustState(state: IssuerTrustState): TrustReasonCode {
  switch (state) {
    case 'trusted':
      return 'TRUSTED_ISSUER'
    case 'unknown':
      return 'UNKNOWN_ISSUER'
    case 'revoked':
      return 'REVOKED_ISSUER'
    case 'expired':
      return 'EXPIRED_ENDORSEMENT'
    case 'malformed':
    case 'oversized':
      return 'MALFORMED_ISSUER'
    case 'unavailable':
      return 'ISSUER_LOOKUP_UNAVAILABLE'
    case 'checking':
      return 'ISSUER_CHECK_PENDING'
    case 'unsupported':
      return 'NO_ISSUER_REQUIRED'
  }
}

/**
 * Resolve a stable `TrustReasonCode` from verification observations.
 *
 * Precedence is fail-closed:
 * 1. Cryptographic signature / proof binding failure (`INVALID_EVIDENCE` or
 *    `METADATA_ENVELOPE_MISMATCH`) always yields `INVALID_SIGNATURE` and is
 *    never downgraded to an issuer trust caveat.
 * 2. Offline mode yields `OFFLINE_NOT_CHECKED` when no local signature failure occurred.
 * 3. Resolved issuer trust state maps 1:1 to its stable reason code.
 * 4. If no lookup state was supplied, a loaded chain record falls back to
 *    address-shape classification (`NO_ISSUER_REQUIRED`, `MALFORMED_ISSUER`,
 *    or `ISSUER_CHECK_PENDING`).
 */
export function resolveTrustReasonCode(input: ResolveTrustReasonInput): TrustReasonCode | null {
  if (input.errorCode === 'INVALID_EVIDENCE' || input.errorCode === 'METADATA_ENVELOPE_MISMATCH') {
    return 'INVALID_SIGNATURE'
  }

  if (input.offline) {
    return 'OFFLINE_NOT_CHECKED'
  }

  if (input.issuerTrustState) {
    return mapIssuerTrustState(input.issuerTrustState)
  }

  if (!input.chainProof) {
    return null
  }

  const issuer = input.chainProof.issuer
  if (issuer === null || issuer === undefined || issuer.trim() === '') {
    return 'NO_ISSUER_REQUIRED'
  }

  if (!isLookupEligibleIssuer(issuer)) {
    return 'MALFORMED_ISSUER'
  }

  return 'ISSUER_CHECK_PENDING'
}

/** Resolve and format the accessible trust explanation for a verification result. */
export function explainVerificationTrust(input: ResolveTrustReasonInput): TrustReasonCopy | null {
  const code = resolveTrustReasonCode(input)
  return code ? getTrustReasonCopy(code) : null
}

export type VerificationResult = {
  videoHash: string
  hasHarpocratesMetadata: boolean
  events: ProofEvent[]
  onChain: ChainProofRecord | null
  trust: StructuredVerificationModel
  publicInputChecks: PublicInputCheck[]
  chainObservations: ChainObservation[]
  trustReasons: TrustReason[]
  details: VerificationDetails
  /** Request revision supplied by the caller, when revision-bound. */
  revision?: number
  trustReasonCode?: TrustReasonCode | null
  trustExplanation?: TrustReasonCopy | null
  /** Per-source freshness and agreement diagnostics (#1508). */
  observations?: ObservationDiagnostics
}

export type VerificationStatementIdentity = {
  videoHash: string
  proofId?: string | null
  metadataHash?: string | null
}

export type TrustSnapshotIdentity = {
  network: string
  contractId: string
  offline: boolean
  networkMismatch?: string | null
}

export type VerificationContextIdentity = {
  statement: VerificationStatementIdentity
  trustSnapshot: TrustSnapshotIdentity
}

export type CachedVerificationEntry<T = VerificationResult> = {
  contextKey: string
  context: VerificationContextIdentity
  result: T
}

export type StaleVerificationReason =
  | 'MISSING_CACHE'
  | 'NETWORK_MISMATCH'
  | 'CONTEXT_CHANGED'

export type CachedVerificationResolution<T = VerificationResult> =
  | { usable: true; result: T }
  | { usable: false; reason: StaleVerificationReason }

function normalizeDigest(value: string | null | undefined): string {
  if (typeof value !== 'string') return ''
  return value.trim().toLowerCase()
}

function normalizeText(value: string | null | undefined): string {
  if (typeof value !== 'string') return ''
  return value.trim()
}

/**
 * Build a canonical key binding a verification result to both the statement
 * identity (videoHash, proofId, metadataHash) and the trust snapshot identity
 * (network, contractId, offline mode, networkMismatch).
 */
export function buildVerificationContextKey(
  context: VerificationContextIdentity,
): string {
  return JSON.stringify({
    statement: {
      videoHash: normalizeDigest(context.statement.videoHash),
      proofId: normalizeDigest(context.statement.proofId),
      metadataHash: normalizeDigest(context.statement.metadataHash),
    },
    trustSnapshot: {
      network: normalizeText(context.trustSnapshot.network),
      contractId: normalizeText(context.trustSnapshot.contractId),
      offline: Boolean(context.trustSnapshot.offline),
      networkMismatch: normalizeText(context.trustSnapshot.networkMismatch),
    },
  })
}

/**
 * Return true only when a cached verification result was produced for the same
 * statement and trust snapshot identity without an active network mismatch.
 */
export function isVerificationContextCompatible(
  cached: VerificationContextIdentity,
  current: VerificationContextIdentity,
): boolean {
  if (
    normalizeText(cached.trustSnapshot.networkMismatch) ||
    normalizeText(current.trustSnapshot.networkMismatch)
  ) {
    return false
  }
  if (!normalizeDigest(current.statement.videoHash)) {
    return false
  }
  return buildVerificationContextKey(cached) === buildVerificationContextKey(current)
}

/**
 * Bind a verification result to its statement and trust snapshot identity.
 */
export function createCachedVerificationEntry<T = VerificationResult>(
  context: VerificationContextIdentity,
  result: T,
): CachedVerificationEntry<T> {
  return {
    contextKey: buildVerificationContextKey(context),
    context,
    result,
  }
}

/**
 * Resolve whether a cached verification result can be displayed for the
 * current context, or whether an incompatible context change requires a fresh
 * explicit verification result.
 */
export function resolveCachedVerificationResult<T = VerificationResult>(
  entry: CachedVerificationEntry<T> | null,
  currentContext: VerificationContextIdentity,
): CachedVerificationResolution<T> {
  if (!entry) {
    return { usable: false, reason: 'MISSING_CACHE' }
  }
  if (normalizeText(currentContext.trustSnapshot.networkMismatch)) {
    return { usable: false, reason: 'NETWORK_MISMATCH' }
  }
  const currentKey = buildVerificationContextKey(currentContext)
  if (
    entry.contextKey !== currentKey ||
    !isVerificationContextCompatible(entry.context, currentContext)
  ) {
    return { usable: false, reason: 'CONTEXT_CHANGED' }
  }
  return { usable: true, result: entry.result }
}

const CONTENT_FAILURE_CODES = new Set([
  'EMPTY_INPUT',
  'UNSUPPORTED_ARTIFACT',
  'OVERSIZED_ARTIFACT',
  'INVALID_EVIDENCE',
])

const CHAIN_FAILURE_CODES = new Set([
  'DEPENDENCY_UNAVAILABLE',
  'TIMEOUT',
  'VERIFICATION_FAILED',
  'WALLET_UNAVAILABLE',
])

/**
 * Evaluate each verification trust dimension independently so a successful
 * dimension can never mask another dimension's failure.
 */
export function buildVerificationDimensions(
  input: VerificationDimensionsInput,
): StructuredVerificationModel {
  const {
    hasHarpocratesMetadata = null,
    metadataEnvelopeMismatch = false,
    onChain,
    issuerRecord,
    offline = false,
    errorCode = null,
    nowUnixSeconds = Math.floor(Date.now() / 1000),
  } = input

  // 1. Content integrity
  let contentIntegrity: TrustDimensionResult
  if (metadataEnvelopeMismatch || errorCode === 'METADATA_ENVELOPE_MISMATCH') {
    contentIntegrity = {
      key: 'contentIntegrity',
      label: 'Content Integrity',
      state: 'failed',
      code: 'METADATA_ENVELOPE_MISMATCH',
      summary: 'Embedded metadata hash does not match the on-chain envelope.',
    }
  } else if (errorCode && CONTENT_FAILURE_CODES.has(errorCode)) {
    contentIntegrity = {
      key: 'contentIntegrity',
      label: 'Content Integrity',
      state: 'failed',
      code: errorCode,
      summary: 'Artifact failed content validation or metadata extraction.',
    }
  } else if (hasHarpocratesMetadata === true) {
    contentIntegrity = {
      key: 'contentIntegrity',
      label: 'Content Integrity',
      state: 'verified',
      code: 'METADATA_CONFIRMED',
      summary: 'Embedded Harpocrates metadata was extracted and validated.',
    }
  } else {
    contentIntegrity = {
      key: 'contentIntegrity',
      label: 'Content Integrity',
      state: 'unverified',
      code: 'METADATA_ABSENT',
      summary: 'No valid embedded Harpocrates metadata was confirmed for this artifact.',
    }
  }

  // 2. Chain registration
  let chainRegistration: TrustDimensionResult
  if (offline) {
    chainRegistration = {
      key: 'chainRegistration',
      label: 'Chain Registration',
      state: 'unverified',
      code: 'OFFLINE_NOT_CHECKED',
      summary: 'On-chain registry was not queried in offline mode.',
    }
  } else if (errorCode === 'SHARE_LINK_MISMATCH') {
    chainRegistration = {
      key: 'chainRegistration',
      label: 'Chain Registration',
      state: 'failed',
      code: 'SHARE_LINK_MISMATCH',
      summary: 'Shared verification link identifiers do not match this deployment or the loaded record.',
    }
  } else if (onChain) {
    if (onChain.status === 2 || errorCode === 'REVOKED_EVIDENCE') {
      chainRegistration = {
        key: 'chainRegistration',
        label: 'Chain Registration',
        state: 'failed',
        code: 'CHAIN_REVOKED',
        summary: 'On-chain registry record has been revoked.',
      }
    } else {
      chainRegistration = {
        key: 'chainRegistration',
        label: 'Chain Registration',
        state: 'verified',
        code: 'CHAIN_REGISTERED',
        summary: 'Proof record is registered on the Stellar Soroban registry.',
      }
    }
  } else if (errorCode === 'REVOKED_EVIDENCE') {
    chainRegistration = {
      key: 'chainRegistration',
      label: 'Chain Registration',
      state: 'failed',
      code: 'CHAIN_REVOKED',
      summary: 'On-chain registry record has been revoked.',
    }
  } else if (errorCode && CHAIN_FAILURE_CODES.has(errorCode)) {
    chainRegistration = {
      key: 'chainRegistration',
      label: 'Chain Registration',
      state: 'failed',
      code: errorCode,
      summary: 'Unable to confirm on-chain registration due to a verification error.',
    }
  } else {
    chainRegistration = {
      key: 'chainRegistration',
      label: 'Chain Registration',
      state: 'unverified',
      code: 'CHAIN_NOT_FOUND',
      summary: 'No matching proof record was found on the Stellar registry.',
    }
  }

  // 3. Issuer trust (preserves Silent / Source / Seal tier separation)
  let issuerTrust: TrustDimensionResult
  if (offline) {
    issuerTrust = {
      key: 'issuerTrust',
      label: 'Issuer Trust',
      state: 'unverified',
      code: 'OFFLINE_NOT_CHECKED',
      summary: 'Issuer standing was not checked in offline mode.',
    }
  } else if (issuerRecord !== undefined && issuerRecord !== null) {
    issuerTrust = issuerRecord.active
      ? {
          key: 'issuerTrust',
          label: 'Issuer Trust',
          state: 'verified',
          code: 'ISSUER_ACTIVE',
          summary: 'Institutional issuer is active in the on-chain registry.',
        }
      : {
          key: 'issuerTrust',
          label: 'Issuer Trust',
          state: 'failed',
          code: 'ISSUER_REVOKED',
          summary: 'Institutional issuer has been revoked in the on-chain registry.',
        }
  } else if (onChain) {
    if (onChain.tier === 0) {
      issuerTrust = {
        key: 'issuerTrust',
        label: 'Issuer Trust',
        state: 'not_applicable',
        code: 'SILENT_TIER_NO_ISSUER',
        summary: 'Silent tier preserves anonymous witness privacy without an issuer.',
      }
    } else if (onChain.tier === 1) {
      issuerTrust = onChain.source
        ? {
            key: 'issuerTrust',
            label: 'Issuer Trust',
            state: 'verified',
            code: 'SOURCE_ATTRIBUTED',
            summary: 'Source tier proof is attributed to a Stellar source address.',
          }
        : {
            key: 'issuerTrust',
            label: 'Issuer Trust',
            state: 'failed',
            code: 'SOURCE_MISSING',
            summary: 'Source tier proof is missing its attributed source address.',
          }
    } else if (onChain.tier === 2) {
      if (!onChain.issuer) {
        issuerTrust = {
          key: 'issuerTrust',
          label: 'Issuer Trust',
          state: 'failed',
          code: 'ISSUER_MISSING',
          summary: 'Seal tier proof is missing an institutional issuer address.',
        }
      } else if (issuerRecord === null) {
        issuerTrust = {
          key: 'issuerTrust',
          label: 'Issuer Trust',
          state: 'failed',
          code: 'ISSUER_NOT_FOUND',
          summary: 'Institutional issuer was not found in the on-chain registry.',
        }
      } else {
        issuerTrust = {
          key: 'issuerTrust',
          label: 'Issuer Trust',
          state: 'unverified',
          code: 'ISSUER_STANDING_UNCHECKED',
          summary: 'Seal tier issuer address is present, but registry standing was not verified.',
        }
      }
    } else {
      issuerTrust = {
        key: 'issuerTrust',
        label: 'Issuer Trust',
        state: 'unverified',
        code: 'ISSUER_UNVERIFIED',
        summary: 'Issuer trust could not be determined for this identity tier.',
      }
    }
  } else {
    issuerTrust = {
      key: 'issuerTrust',
      label: 'Issuer Trust',
      state: 'unverified',
      code: 'ISSUER_UNVERIFIED',
      summary: 'No on-chain record is available to evaluate issuer trust.',
    }
  }

  // 4. Freshness
  let freshness: TrustDimensionResult
  if (offline) {
    freshness = {
      key: 'freshness',
      label: 'Freshness',
      state: 'unverified',
      code: 'OFFLINE_NOT_CHECKED',
      summary: 'Record expiry and freshness were not checked in offline mode.',
    }
  } else if (errorCode === 'EXPIRED_EVIDENCE' || onChain?.status === 3) {
    freshness = {
      key: 'freshness',
      label: 'Freshness',
      state: 'failed',
      code: 'RECORD_EXPIRED',
      summary: 'On-chain proof record has expired.',
    }
  } else if (onChain) {
    if (onChain.expiresAt === null || onChain.expiresAt === 0) {
      freshness = {
        key: 'freshness',
        label: 'Freshness',
        state: 'verified',
        code: 'NO_EXPIRY',
        summary: 'On-chain proof record does not expire.',
      }
    } else if (onChain.expiresAt <= nowUnixSeconds) {
      freshness = {
        key: 'freshness',
        label: 'Freshness',
        state: 'failed',
        code: 'RECORD_EXPIRED',
        summary: 'On-chain proof record has passed its expiration timestamp.',
      }
    } else {
      freshness = {
        key: 'freshness',
        label: 'Freshness',
        state: 'verified',
        code: 'WITHIN_VALIDITY_WINDOW',
        summary: 'On-chain proof record is within its active validity window.',
      }
    }
  } else {
    freshness = {
      key: 'freshness',
      label: 'Freshness',
      state: 'unverified',
      code: 'FRESHNESS_UNVERIFIED',
      summary: 'No on-chain record is available to evaluate freshness.',
    }
  }

  const dimensions: TrustDimensions = {
    contentIntegrity,
    chainRegistration,
    issuerTrust,
    freshness,
  }

  const dimensionList: TrustDimensionResult[] = [
    contentIntegrity,
    chainRegistration,
    issuerTrust,
    freshness,
  ]

  const failedDimensions = dimensionList
    .filter((d) => d.state === 'failed')
    .map((d) => d.key)

  const hasFailure = failedDimensions.length > 0

  let overall: OverallTrustVerdict
  if (hasFailure) {
    overall = 'failed'
  } else if (
    dimensionList.every((d) => d.state === 'verified' || d.state === 'not_applicable') &&
    dimensionList.some((d) => d.state === 'verified')
  ) {
    overall = 'verified'
  } else {
    overall = 'incomplete'
  }

  return {
    overall,
    hasFailure,
    failedDimensions,
    dimensions,
  }
}

export type VerificationFlowOptions = {
  signal?: AbortSignal
  sourceAddress?: string
  issuerRecord?: IssuerRecord | null
  nowUnixSeconds?: number
  metadataHash?: string
  proofId?: string
  tier?: string
  /** Optional monotonic request revision bound to the returned result. */
  revision?: number
  issuerTrustState?: IssuerTrustState | null
  errorCode?: VerificationErrorCode | null
}

function formatProofExpiry(expiresAt: number | null | undefined): string {
  if (expiresAt === 0) return 'Never'
  if (expiresAt === null || expiresAt === undefined || !Number.isSafeInteger(expiresAt) || expiresAt < 0) {
    return 'Unavailable'
  }
  const milliseconds = expiresAt * 1000
  if (!Number.isFinite(milliseconds)) return 'Unavailable'
  const date = new Date(milliseconds)
  return Number.isNaN(date.getTime()) ? 'Unavailable' : date.toISOString()
}

function formatIdentityTier(tier: unknown): string {
  if (tier === 1 || tier === '1' || tier === 'silent') return 'Silent (Tier 1)'
  if (tier === 2 || tier === '2' || tier === 'source') return 'Consistent Source (Tier 2)'
  if (tier === 3 || tier === '3' || tier === 'seal') return 'Institutional Seal (Tier 3)'
  if (tier !== null && tier !== undefined && tier !== '') return String(tier)
  return 'Unavailable'
}

function isValidHexHash(value: string | null | undefined): boolean {
  if (!value) return false
  return /^[0-9a-fA-F]{64}$/.test(value.trim())
}

/**
 * Builds the structured verification detail explorer model covering public-input checks,
 * chain observations, and trust reasons.
 */
export function buildVerificationDetails({
  videoHash,
  hasHarpocratesMetadata = false,
  events = [],
  onChain = null,
  proofId = null,
  tier = null,
  metadataHash = null,
  offline = false,
  errorCode = null,
}: VerificationDetailOptions): VerificationDetails {
  const trimmedHash = (videoHash || '').trim()
  const isHashValid = isValidHexHash(trimmedHash)
  const resolvedProofId =
    proofId ||
    onChain?.proofId ||
    events.find((e) => e.video_hash === trimmedHash && e.proof_id)?.proof_id ||
    events.find((e) => e.proof_id)?.proof_id ||
    null

  const resolvedTier = onChain?.tier !== undefined ? onChain.tier : tier

  // 1. Public-Input Checks
  const publicInputChecks: PublicInputCheck[] = []

  // Video hash format check
  if (!trimmedHash) {
    publicInputChecks.push({
      id: 'video-hash',
      name: 'Video Hash Encoding',
      status: 'failed',
      summary: 'Evidence fingerprint is missing or empty',
      value: null,
      detail: 'A canonical 64-character SHA-256 hash is required.',
    })
  } else if (isHashValid) {
    publicInputChecks.push({
      id: 'video-hash',
      name: 'Video Hash Encoding',
      status: 'passed',
      summary: 'Canonical 32-byte SHA-256 evidence fingerprint',
      value: trimmedHash,
      detail: 'The artifact hash is properly formatted as a 64-character lowercase hex string.',
    })
  } else {
    publicInputChecks.push({
      id: 'video-hash',
      name: 'Video Hash Encoding',
      status: 'failed',
      summary: 'Malformed evidence fingerprint',
      value: trimmedHash,
      detail: 'Fingerprint must be exactly 64 hexadecimal characters (32 bytes).',
    })
  }

  // Metadata envelope check
  publicInputChecks.push({
    id: 'metadata-envelope',
    name: 'Harpocrates Metadata Envelope',
    status: hasHarpocratesMetadata ? 'passed' : 'warning',
    summary: hasHarpocratesMetadata
      ? 'Embedded Harpocrates metadata envelope detected'
      : 'No embedded Harpocrates metadata detected in artifact',
    detail: hasHarpocratesMetadata
      ? 'Artifact carries valid embedded steganographic envelope header and parameters.'
      : 'The artifact lacks embedded Harpocrates steganography metadata.',
  })

  // Proof ID input check
  publicInputChecks.push({
    id: 'proof-id',
    name: 'Proof Identifier',
    status: resolvedProofId ? 'passed' : 'info',
    summary: resolvedProofId ? 'Proof identifier bound to verification session' : 'No proof identifier declared',
    value: resolvedProofId,
    detail: resolvedProofId
      ? 'Associated zero-knowledge proof record ID located for verification.'
      : 'Verification proceeded with video hash lookup only.',
  })

  // Metadata binding check
  const onChainMeta = onChain?.metadataHash
  if (metadataHash && onChainMeta) {
    const matches = metadataHash.trim().toLowerCase() === onChainMeta.trim().toLowerCase()
    publicInputChecks.push({
      id: 'metadata-binding',
      name: 'Metadata Hash Commitment Binding',
      status: matches ? 'passed' : 'failed',
      summary: matches
        ? 'Embedded metadata hash matches on-chain commitment'
        : 'Metadata mismatch: embedded hash does not match on-chain record',
      value: metadataHash,
      detail: matches
        ? 'Cryptographic binding between embedded metadata and smart contract registry is intact.'
        : 'Possible tampering: the extracted metadata hash differs from the registry commitment.',
    })
  } else if (onChainMeta) {
    publicInputChecks.push({
      id: 'metadata-binding',
      name: 'Metadata Hash Commitment Binding',
      status: 'info',
      summary: 'On-chain metadata commitment recorded',
      value: onChainMeta,
      detail: 'Registry holds a metadata commitment for this proof.',
    })
  } else if (metadataHash) {
    publicInputChecks.push({
      id: 'metadata-binding',
      name: 'Metadata Hash Commitment Binding',
      status: 'info',
      summary: 'Embedded metadata hash extracted',
      value: metadataHash,
      detail: 'Extracted metadata hash pending on-chain envelope comparison.',
    })
  } else {
    publicInputChecks.push({
      id: 'metadata-binding',
      name: 'Metadata Hash Commitment Binding',
      status: 'info',
      summary: 'No metadata hash commitment available',
      value: null,
      detail: 'No on-chain or extracted metadata hash was provided for comparison.',
    })
  }

  // 2. Chain Observations
  const chainObservations: ChainObservation[] = []

  let chainStatusValue = 'No record on-chain'
  let chainStatusType: VerificationCheckStatus = 'warning'
  let chainStatusDetail = 'The Stellar registry has no record for this video hash.'

  if (offline) {
    chainStatusValue = 'Not checked (offline mode)'
    chainStatusType = 'info'
    chainStatusDetail = 'Verification ran in local mode with zero network calls.'
  } else if (onChain) {
    if (onChain.status === 2) {
      chainStatusValue = 'Revoked'
      chainStatusType = 'failed'
      chainStatusDetail = 'The proof record has been marked REVOKED in the registry.'
    } else if (onChain.status === 3) {
      chainStatusValue = 'Expired'
      chainStatusType = 'failed'
      chainStatusDetail = 'The validity period for this record on-chain has lapsed.'
    } else {
      chainStatusValue = 'Confirmed (Active)'
      chainStatusType = 'passed'
      chainStatusDetail = 'Active and confirmed proof record found on-chain.'
    }
  }

  chainObservations.push({
    id: 'chain-status',
    label: 'Registry Status',
    value: chainStatusValue,
    status: chainStatusType,
    detail: chainStatusDetail,
  })

  chainObservations.push({
    id: 'chain-tier',
    label: 'Identity Tier',
    value: formatIdentityTier(resolvedTier),
    status: resolvedTier !== null && resolvedTier !== undefined ? 'passed' : 'info',
    detail: 'Cryptographic identity tier governance applied to this artifact.',
  })

  chainObservations.push({
    id: 'chain-expiry',
    label: 'Record Expiration',
    value: formatProofExpiry(onChain?.expiresAt),
    status: onChain?.status === 3 ? 'failed' : 'info',
    detail: 'Expiration ledger timestamp committed to the smart contract.',
  })

  chainObservations.push({
    id: 'chain-issuer',
    label: 'Issuer Authority',
    value: onChain?.issuer || 'None',
    status: onChain?.issuer ? 'passed' : 'info',
    detail: onChain?.issuer ? 'Stellar account address of the registering authority.' : 'No issuer address bound.',
  })

  chainObservations.push({
    id: 'chain-source',
    label: 'Source Address',
    value: onChain?.source || 'None',
    status: onChain?.source ? 'passed' : 'info',
    detail: onChain?.source ? 'Originating publisher account address.' : 'No source account bound.',
  })

  chainObservations.push({
    id: 'chain-events',
    label: 'Observed Events',
    value: offline ? 'Not queried (offline mode)' : `${events.length} event${events.length === 1 ? '' : 's'} recorded`,
    status: offline ? 'info' : events.length > 0 ? 'passed' : 'warning',
    detail: offline
      ? 'Database lookup was skipped for local verification.'
      : events.length > 0
        ? 'NeonDB event log corroborates the artifact registration history.'
        : 'No registration event records found for this artifact.',
  })

  // 3. Trust Reasons
  const trustReasons: TrustReason[] = []

  // Primary Trust Decision
  if (offline) {
    trustReasons.push({
      id: 'primary-decision',
      title: 'Local Inspection Only',
      status: 'info',
      description:
        'Offline local inspection: verification ran fully locally with no network calls. It inspects metadata structure and fingerprinting only and never yields a confirmed trust decision.',
    })
  } else if (errorCode === 'REVOKED_EVIDENCE' || onChain?.status === 2) {
    trustReasons.push({
      id: 'primary-decision',
      title: 'Revoked Evidence Record',
      status: 'failed',
      description:
        'Revoked: the chain record for this artifact has been revoked. Do not trust it as valid evidence.',
    })
  } else if (errorCode === 'EXPIRED_EVIDENCE' || onChain?.status === 3) {
    trustReasons.push({
      id: 'primary-decision',
      title: 'Expired Evidence Record',
      status: 'failed',
      description:
        'Expired: the chain record for this artifact has expired. Do not treat it as valid evidence.',
    })
  } else if (errorCode === 'METADATA_ENVELOPE_MISMATCH') {
    trustReasons.push({
      id: 'primary-decision',
      title: 'Metadata Envelope Tampering Detected',
      status: 'failed',
      description:
        'Metadata mismatch: the embedded metadata hash does not match the on-chain envelope bound to this proof. Treat this artifact as tampered with.',
    })
  } else if (errorCode === 'SHARE_LINK_MISMATCH') {
    trustReasons.push({
      id: 'primary-decision',
      title: 'Shared Verification Link Mismatch',
      status: 'failed',
      description:
        'Shared verification link identifiers disagree with the configured deployment or loaded verification record.',
    })
  } else if (hasHarpocratesMetadata && events.length > 0 && onChain) {
    trustReasons.push({
      id: 'primary-decision',
      title: 'Full Corroboration Confirmed',
      status: 'passed',
      description:
        'Confirmed: embedded Harpocrates metadata is corroborated by database and active chain records.',
    })
  } else if (hasHarpocratesMetadata) {
    trustReasons.push({
      id: 'primary-decision',
      title: 'Metadata Corroboration Only',
      status: 'warning',
      description:
        'Metadata only: embedded Harpocrates metadata lacks complete database and chain confirmation. Treat this artifact as unconfirmed.',
    })
  } else if (events.length > 0) {
    trustReasons.push({
      id: 'primary-decision',
      title: 'Database Event Only',
      status: 'warning',
      description:
        'Database record only: no valid embedded Harpocrates metadata or chain record was found. Treat this artifact as unconfirmed.',
    })
  } else {
    trustReasons.push({
      id: 'primary-decision',
      title: 'Artifact Not Verified',
      status: 'failed',
      description:
        'No verification evidence found: metadata, database, and chain records did not confirm this artifact. Treat it as unverified.',
    })
  }

  // Evidence Fingerprint Reason
  trustReasons.push({
    id: 'fingerprint-integrity',
    title: 'Cryptographic Fingerprint Integrity',
    status: isHashValid ? 'passed' : 'failed',
    description: isHashValid
      ? 'The evidence hash conforms to the required 256-bit SHA-256 canonical encoding format.'
      : 'The evidence fingerprint is either missing or contains non-canonical hex characters.',
  })

  // Registry Corroboration Reason
  trustReasons.push({
    id: 'registry-consensus',
    title: 'Stellar Soroban Consensus',
    status: offline ? 'info' : onChain && onChain.status === 1 ? 'passed' : onChain ? 'failed' : 'warning',
    description: offline
      ? 'On-chain consensus verification was bypassed in offline mode.'
      : onChain
        ? onChain.status === 2
          ? 'On-chain state explicitly marks this proof as revoked.'
          : onChain.status === 3
            ? 'On-chain state indicates this proof validity window has lapsed.'
            : 'Stellar Soroban registry confirms active, non-revoked registration state.'
        : 'Smart contract registry holds no registration record for this artifact.',
  })

  // Audit Trail Reason
  trustReasons.push({
    id: 'audit-trail',
    title: 'Audit Trail Corroboration',
    status: offline ? 'info' : events.length > 0 ? 'passed' : 'warning',
    description: offline
      ? 'Database audit log lookup bypassed in offline mode.'
      : events.length > 0
        ? `${events.length} historical NeonDB event log(s) corroborate artifact presence.`
        : 'No historical registration events exist in the event feed.',
  })

  return {
    publicInputChecks,
    chainObservations,
    trustReasons,
  }
}

export type VerificationResultTabId = 'summary' | 'chain' | 'corroboration'

export interface StatementIdentityResolutionInput {
  verifyHash?: string | null
  videoHashInput?: string | null
  proofIdInput?: string | null
  events?: ProofEvent[] | null
  chainProof?: ChainProofRecord | null
}

export interface ResolvedVerifiedStatementIdentity {
  statementDigest: string
  statementKey: string
  proofId: string | null
  metadataHash: string | null
  chainSource: string | null
  matchingEvents: ProofEvent[]
}

function normalizeStatementDigest(value?: string | null): string {
  if (!value) return ''
  const trimmed = value.trim()
  if (trimmed.startsWith('0x') || trimmed.startsWith('0X')) {
    return trimmed.slice(2).toLowerCase()
  }
  return trimmed.toLowerCase()
}

function normalizeProofId(value?: string | null): string | null {
  if (!value) return null
  const trimmed = value.trim()
  if (!trimmed) return null
  if (trimmed.startsWith('0x') || trimmed.startsWith('0X')) {
    return `0x${trimmed.slice(2).toLowerCase()}`
  }
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return `0x${trimmed.toLowerCase()}`
  }
  return trimmed
}

export function shouldResetDependentTabState(
  previousStatementKey: string,
  nextStatementKey: string,
): boolean {
  return previousStatementKey !== nextStatementKey
}

export function resolveVerifiedStatementIdentity(
  input: StatementIdentityResolutionInput,
): ResolvedVerifiedStatementIdentity {
  const statementDigest = normalizeStatementDigest(input.verifyHash)
  const statementKey = statementDigest || '__empty_statement__'

  if (!statementDigest) {
    return {
      statementDigest: '',
      statementKey: '__empty_statement__',
      proofId: null,
      metadataHash: null,
      chainSource: null,
      matchingEvents: [],
    }
  }

  const matchingEvents = (input.events || []).filter(
    (event) => normalizeStatementDigest(event.video_hash) === statementDigest,
  )

  let resolvedProofId: string | null = null

  for (const event of matchingEvents) {
    if (event.proof_id && event.proof_id.trim()) {
      resolvedProofId = normalizeProofId(event.proof_id)
      break
    }
  }

  const chainProof = input.chainProof
  const chainMatches = !!(chainProof && normalizeStatementDigest(chainProof.videoHash) === statementDigest)

  if (!resolvedProofId && chainMatches && chainProof?.proofId) {
    resolvedProofId = normalizeProofId(chainProof.proofId)
  }

  if (!resolvedProofId && input.proofIdInput) {
    const videoInput = normalizeStatementDigest(input.videoHashInput)
    if (!videoInput || videoInput === statementDigest) {
      resolvedProofId = normalizeProofId(input.proofIdInput)
    }
  }

  const metadataHash = chainMatches && chainProof?.metadataHash ? chainProof.metadataHash : null
  const chainSource = chainMatches && chainProof?.source ? chainProof.source : null

  return {
    statementDigest,
    statementKey,
    proofId: resolvedProofId,
    metadataHash,
    chainSource,
    matchingEvents,
  }
}

/**
 * Tracks monotonically increasing verification request revisions so late
 * asynchronous results from cancelled or superseded selections can be ignored.
 */
export type VerificationRevisionGuard = {
  /** Advance to a new active revision and return its identifier. */
  next: () => number
  /** Invalidate any in-flight revision (e.g. on cancel or clear) and return the new revision. */
  invalidate: () => number
  /** Return the current revision identifier. */
  current: () => number
  /** True only when `revision` is still the active revision. */
  isCurrent: (revision: number) => boolean
}

export function createVerificationRevisionGuard(): VerificationRevisionGuard {
  let activeRevision = 0
  return {
    next() {
      activeRevision += 1
      return activeRevision
    },
    invalidate() {
      activeRevision += 1
      return activeRevision
    },
    current() {
      return activeRevision
    },
    isCurrent(revision: number) {
      return revision > 0 && revision === activeRevision
    },
  }
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new DOMException('Aborted', 'AbortError')
  }
}

/** Kept for callers of the issuer-trust explanation API. */
export type RunVerificationFlowOptions = VerificationFlowOptions

/**
 * Run the verification flow for an already-computed video hash.
 *
 * The hash is validated before any network call is made so a malformed value
 * (from a share link or manifest) cannot inject path segments or query strings.
 */
export async function runVerificationFlow(
  videoHash: string,
  options: VerificationFlowOptions = {},
): Promise<VerificationResult> {
  throwIfAborted(options.signal)
  const safeHash = assertValidVideoHash(videoHash)

  const events = await fetchProofEventsByVideo(safeHash, options.signal)
  throwIfAborted(options.signal)

  const onChain = await getOnChainProof(safeHash, options.sourceAddress)
  const hasHarpocratesMetadata = events.length > 0
  const trustReasonCode = resolveTrustReasonCode({
    chainProof: onChain,
    issuerTrustState: options.issuerTrustState,
    errorCode: options.errorCode,
  })
  const trustExplanation = trustReasonCode ? getTrustReasonCopy(trustReasonCode) : null

  const details = buildVerificationDetails({
    videoHash: safeHash,
    hasHarpocratesMetadata,
    events,
    onChain,
    proofId: options.proofId,
    metadataHash: options.metadataHash,
    tier: options.tier,
  })
  throwIfAborted(options.signal)

  const result: VerificationResult = {
    videoHash: safeHash,
    hasHarpocratesMetadata,
    events,
    onChain,
    trust: buildVerificationDimensions({
      hasHarpocratesMetadata,
      events,
      onChain,
      issuerRecord: options.issuerRecord,
      nowUnixSeconds: options.nowUnixSeconds,
    }),
    publicInputChecks: details.publicInputChecks,
    chainObservations: details.chainObservations,
    trustReasons: details.trustReasons,
    details,
    trustReasonCode,
    trustExplanation,
    observations: evaluateVerificationObservations({ events, chainProof: onChain }),
  }
  if (options.revision !== undefined) {
    result.revision = options.revision
  }
  return result
}

/**
 * Convenience helper: extract metadata from an uploaded file and then run the
 * verification flow for the supplied video hash.
 */
export async function verifyUploadedVideo(
  file: File,
  videoHash: string,
  options: VerificationFlowOptions = {},
): Promise<VerificationResult> {
  throwIfAborted(options.signal)
  // Validate before hitting the network at all.
  const safeHash = assertValidVideoHash(videoHash)
  const extract = await extractMetadata(file, options.signal)
  throwIfAborted(options.signal)
  const result = await runVerificationFlow(safeHash, options)
  const hasHarpocratesMetadata = extract.hasHarpocratesMetadata
  const details = buildVerificationDetails({
    videoHash: safeHash,
    hasHarpocratesMetadata,
    events: result.events,
    onChain: result.onChain,
    proofId: options.proofId,
    metadataHash: options.metadataHash,
    tier: options.tier,
  })

  return {
    ...result,
    hasHarpocratesMetadata,
    trust: buildVerificationDimensions({
      hasHarpocratesMetadata,
      events: result.events,
      onChain: result.onChain,
      issuerRecord: options.issuerRecord,
      nowUnixSeconds: options.nowUnixSeconds,
    }),
    publicInputChecks: details.publicInputChecks,
    chainObservations: details.chainObservations,
    trustReasons: details.trustReasons,
    details,
  }
}

// --- Observation freshness and source agreement (#1508) ---

export type ObservationSource = 'local' | 'backend' | 'soroban'

export type ObservationFreshness = 'fresh' | 'stale' | 'unknown'

export type SourceAgreement = 'aligned' | 'stale' | 'contradictory' | 'incomplete'

export type LedgerBounds = {
  minLedger: number | null
  maxLedger: number | null
  expiresAt: number | null
  observedAt: string | null
}

export type SourceObservation = {
  source: ObservationSource
  label: string
  freshness: ObservationFreshness
  ledgerBounds: LedgerBounds
  detail: string
}

export type ObservationDiagnostics = {
  agreement: SourceAgreement
  freshness: ObservationFreshness
  summary: string
  ledgerBounds: LedgerBounds
  disagreementReasons: string[]
  staleReasons: string[]
  sources: {
    backend: SourceObservation
    soroban: SourceObservation
  }
}

/** Default threshold (24 hours) after which backend observations are marked stale. */
export const DEFAULT_OBSERVATION_STALE_MS = 24 * 60 * 60 * 1000

const CHAIN_TIER_MAP: Record<number, string> = {
  1: 'silent',
  2: 'source',
  3: 'seal',
}

function normaliseToken(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null
  const trimmed = value.trim().toLowerCase()
  return trimmed.length > 0 ? trimmed : null
}

function extractLedgerBoundsFromEvents(events: ProofEvent[]): LedgerBounds {
  let minLedger: number | null = null
  let maxLedger: number | null = null
  let latestMs: number | null = null
  let observedAt: string | null = null

  for (const event of events) {
    const anchors = event.time_attestation?.stellarAnchors ?? []
    for (const anchor of anchors) {
      if (Number.isSafeInteger(anchor.ledgerSequence) && anchor.ledgerSequence > 0) {
        minLedger = minLedger === null ? anchor.ledgerSequence : Math.min(minLedger, anchor.ledgerSequence)
        maxLedger = maxLedger === null ? anchor.ledgerSequence : Math.max(maxLedger, anchor.ledgerSequence)
      }
    }
    const parsed = Date.parse(event.created_at)
    if (!Number.isNaN(parsed) && (latestMs === null || parsed > latestMs)) {
      latestMs = parsed
      observedAt = event.created_at
    }
  }

  return {
    minLedger,
    maxLedger,
    expiresAt: null,
    observedAt,
  }
}

export function formatLedgerBounds(bounds: LedgerBounds): string {
  const parts: string[] = []
  if (bounds.minLedger !== null && bounds.maxLedger !== null) {
    parts.push(
      bounds.minLedger === bounds.maxLedger
        ? `Ledger #${bounds.minLedger}`
        : `Ledgers #${bounds.minLedger}–#${bounds.maxLedger}`,
    )
  }
  if (bounds.expiresAt !== null) {
    if (bounds.expiresAt === 0) {
      parts.push('No expiry bound')
    } else if (Number.isSafeInteger(bounds.expiresAt) && bounds.expiresAt > 0) {
      parts.push(`Expires ${new Date(bounds.expiresAt * 1000).toISOString().slice(0, 10)}`)
    }
  }
  return parts.length > 0 ? parts.join(' · ') : 'Ledger bounds unavailable'
}

/**
 * Evaluate observation freshness, ledger bounds, and source disagreements
 * across backend (NeonDB) events and Soroban on-chain records.
 */
export function evaluateVerificationObservations(input: {
  events: ProofEvent[]
  chainProof: ChainProofRecord | null
  errorCode?: string | null
  offline?: boolean
  nowMs?: number
  staleAfterMs?: number
}): ObservationDiagnostics {
  const nowMs = input.nowMs ?? Date.now()
  const staleAfterMs = input.staleAfterMs ?? DEFAULT_OBSERVATION_STALE_MS
  const { events, chainProof, errorCode = null, offline = false } = input

  const eventBounds = extractLedgerBoundsFromEvents(events)
  const chainExpiresAt = chainProof?.expiresAt ?? null
  const chainBounds: LedgerBounds = {
    minLedger: eventBounds.minLedger,
    maxLedger: eventBounds.maxLedger,
    expiresAt: chainExpiresAt,
    observedAt: chainProof?.createdAt ?? null,
  }
  const combinedBounds: LedgerBounds = {
    minLedger: eventBounds.minLedger,
    maxLedger: eventBounds.maxLedger,
    expiresAt: chainExpiresAt,
    observedAt: eventBounds.observedAt ?? chainProof?.createdAt ?? null,
  }

  const staleReasons: string[] = []
  const disagreementReasons: string[] = []

  // Backend freshness
  let backendFreshness: ObservationFreshness = 'unknown'
  if (events.length > 0 && eventBounds.observedAt) {
    const parsed = Date.parse(eventBounds.observedAt)
    if (!Number.isNaN(parsed)) {
      if (nowMs - parsed > staleAfterMs) {
        backendFreshness = 'stale'
        staleReasons.push('Backend event observation exceeds the freshness window.')
      } else {
        backendFreshness = 'fresh'
      }
    }
  }

  // Soroban freshness
  let sorobanFreshness: ObservationFreshness = 'unknown'
  if (chainProof) {
    const expiredByTimestamp =
      chainExpiresAt !== null &&
      Number.isSafeInteger(chainExpiresAt) &&
      chainExpiresAt > 0 &&
      chainExpiresAt * 1000 <= nowMs
    if (chainProof.status === 3 || errorCode === 'EXPIRED_EVIDENCE' || expiredByTimestamp) {
      sorobanFreshness = 'stale'
      staleReasons.push('Soroban registry record has passed its expiry ledger bound.')
    } else {
      sorobanFreshness = 'fresh'
    }
  } else if (errorCode === 'EXPIRED_EVIDENCE') {
    sorobanFreshness = 'stale'
    staleReasons.push('Soroban registry record has passed its expiry ledger bound.')
  }

  // Source disagreements (contradictory observations)
  if (errorCode === 'METADATA_ENVELOPE_MISMATCH') {
    disagreementReasons.push('Embedded metadata digest contradicts the on-chain envelope.')
  }
  if (errorCode === 'SHARE_LINK_MISMATCH') {
    disagreementReasons.push('Shared verification link identifiers disagree with the configured deployment or loaded record.')
  }

  if (chainProof && events.length > 0) {
    const chainTier = CHAIN_TIER_MAP[chainProof.tier] ?? null
    if (chainTier) {
      const mismatchedTier = events.some((event) => {
        const eventTier = normaliseToken(event.tier)
        return eventTier !== null && eventTier !== chainTier
      })
      if (mismatchedTier) {
        disagreementReasons.push('Backend tier observation disagrees with the Soroban registry tier.')
      }
    }

    const chainVideoHash = normaliseToken(chainProof.videoHash)
    if (chainVideoHash) {
      const mismatchedHash = events.some((event) => {
        const eventHash = normaliseToken(event.video_hash)
        return eventHash !== null && eventHash !== chainVideoHash
      })
      if (mismatchedHash) {
        disagreementReasons.push('Backend fingerprint observation disagrees with the Soroban registry record.')
      }
    }

    if (chainProof.status === 2 || errorCode === 'REVOKED_EVIDENCE') {
      const hasRevocationEvent = events.some((event) => /revok/i.test(event.event_type))
      if (!hasRevocationEvent) {
        disagreementReasons.push('Soroban registry reports revoked status while backend events show active registration.')
      }
    }
  }

  const overallFreshness: ObservationFreshness =
    backendFreshness === 'stale' || sorobanFreshness === 'stale'
      ? 'stale'
      : backendFreshness === 'fresh' || sorobanFreshness === 'fresh'
        ? 'fresh'
        : 'unknown'

  let agreement: SourceAgreement
  let summary: string

  if (disagreementReasons.length > 0) {
    agreement = 'contradictory'
    summary = disagreementReasons[0]
  } else if (staleReasons.length > 0) {
    agreement = 'stale'
    summary = staleReasons[0]
  } else if (!offline && events.length > 0 && chainProof) {
    agreement = 'aligned'
    summary = 'Backend and Soroban observations are fresh and aligned.'
  } else {
    agreement = 'incomplete'
    summary = offline
      ? 'Offline mode: only local browser observations are available.'
      : 'Waiting for corroborating backend and Soroban observations.'
  }

  return {
    agreement,
    freshness: overallFreshness,
    summary,
    ledgerBounds: combinedBounds,
    disagreementReasons,
    staleReasons,
    sources: {
      backend: {
        source: 'backend',
        label: 'Backend (NeonDB)',
        freshness: backendFreshness,
        ledgerBounds: eventBounds,
        detail:
          events.length > 0
            ? `${events.length} event${events.length === 1 ? '' : 's'} · ${formatLedgerBounds(eventBounds)}`
            : 'No backend observations',
      },
      soroban: {
        source: 'soroban',
        label: 'Soroban Registry',
        freshness: sorobanFreshness,
        ledgerBounds: chainBounds,
        detail: chainProof
          ? `Status ${chainProof.status} · ${formatLedgerBounds(chainBounds)}`
          : 'No Soroban observations',
      },
    },
  }
}

export type VerificationExportChainStatus =
  | 'confirmed'
  | 'revoked'
  | 'expired'
  | 'not_found'
  | 'not_checked'

export type VerificationFreshnessState = 'fresh' | 'stale' | 'unverified'

export type VerificationExportIncludedFields = {
  videoHash: string
  proofId: string | null
  metadataHash: string | null
  mode: 'offline' | 'online'
  status: string
  summary: string
  errorCode: string | null
  chainStatus: VerificationExportChainStatus
  tier: 'silent' | 'source' | 'seal' | null
  eventCount: number
  contractId: string | null
  network: string
}

export type VerificationExportFreshness = {
  capturedAt: string
  chainRecordCreatedAt: string | null
  latestEventAt: string | null
  state: VerificationFreshnessState
  maxAgeMs: number
}

export type VerificationExportPreview = {
  schema: 'harpocrates-verification-export-preview'
  version: 1
  trustContextRefreshedOnExport: false
  includedFields: VerificationExportIncludedFields
  freshness: VerificationExportFreshness
  unresolvedChecks: string[]
}

export type VerificationExportPreviewInput = {
  videoHash: string
  proofId?: string | null
  metadataHash?: string | null
  status: string
  summary: string
  errorCode?: string | null
  offline: boolean
  events: ProofEvent[]
  chainProof: ChainProofRecord | null
  contractId?: string | null
  network: string
  capturedAt?: string | Date
  now?: Date
  maxAgeMs?: number
}

export const DEFAULT_EXPORT_FRESHNESS_MAX_AGE_MS = 5 * 60 * 1000

function normalizeTier(
  eventTier: string | null | undefined,
  chainTier: number | undefined,
): 'silent' | 'source' | 'seal' | null {
  if (eventTier === 'silent' || eventTier === 'source' || eventTier === 'seal') {
    return eventTier
  }
  if (chainTier === 0) return 'silent'
  if (chainTier === 1) return 'source'
  if (chainTier === 2) return 'seal'
  return null
}

function resolveChainStatus(
  offline: boolean,
  chainProof: ChainProofRecord | null,
): VerificationExportChainStatus {
  if (offline) return 'not_checked'
  if (!chainProof) return 'not_found'
  if (chainProof.status === 2) return 'revoked'
  if (chainProof.status === 3) return 'expired'
  return 'confirmed'
}

function findLatestEventTimestamp(events: ProofEvent[]): string | null {
  let latestMs = -Infinity
  let latestIso: string | null = null
  for (const event of events) {
    if (!event.created_at) continue
    const parsed = Date.parse(event.created_at)
    if (!Number.isNaN(parsed) && parsed > latestMs) {
      latestMs = parsed
      latestIso = event.created_at
    }
  }
  return latestIso
}

export function evaluateVerificationFreshness(
  capturedAt: string,
  now: Date = new Date(),
  maxAgeMs: number = DEFAULT_EXPORT_FRESHNESS_MAX_AGE_MS,
  offline: boolean = false,
): VerificationFreshnessState {
  if (offline) return 'unverified'
  const capturedMs = Date.parse(capturedAt)
  if (Number.isNaN(capturedMs)) return 'unverified'
  const ageMs = now.getTime() - capturedMs
  if (ageMs < 0) return 'fresh'
  return ageMs > maxAgeMs ? 'stale' : 'fresh'
}

/**
 * Build a frozen, privacy-safe export preview snapshot from the currently
 * reviewed verification result. Never performs network calls or refreshes
 * trust context.
 */
export function buildVerificationExportPreview(
  input: VerificationExportPreviewInput,
): VerificationExportPreview {
  const status = input.status.trim()
  const videoHash = input.videoHash.trim()
  const summary = input.summary.trim()

  if (
    !status ||
    status === 'idle' ||
    status === 'validating' ||
    status === 'hashing' ||
    status === 'verifying'
  ) {
    throw new Error('Cannot build export preview while verification is idle or in progress.')
  }

  if (!videoHash && !summary) {
    throw new Error('Cannot build export preview without a reviewed verification result.')
  }

  const now = input.now ?? new Date()
  const capturedAtDate =
    input.capturedAt instanceof Date
      ? input.capturedAt
      : typeof input.capturedAt === 'string' && input.capturedAt.trim().length > 0
        ? new Date(input.capturedAt)
        : now
  const capturedAt = Number.isNaN(capturedAtDate.getTime())
    ? now.toISOString()
    : capturedAtDate.toISOString()
  const maxAgeMs = input.maxAgeMs ?? DEFAULT_EXPORT_FRESHNESS_MAX_AGE_MS

  const matchedEvent =
    input.events.find((event) => event.video_hash === videoHash && event.proof_id) ??
    input.events.find((event) => !!event.proof_id) ??
    input.events[0]

  const proofId = (input.proofId?.trim() || matchedEvent?.proof_id || null) ?? null
  const metadataHash = (input.metadataHash?.trim() || input.chainProof?.metadataHash || null) ?? null
  const chainStatus = resolveChainStatus(input.offline, input.chainProof)
  const tier = normalizeTier(matchedEvent?.tier, input.chainProof?.tier)
  const errorCode = input.errorCode?.trim() || null
  const contractId = input.contractId?.trim() || null

  const unresolvedChecks: string[] = []
  if (input.offline) {
    unresolvedChecks.push('On-chain Soroban registry status was not checked (offline mode).')
    unresolvedChecks.push('Backend NeonDB event feed was not queried (offline mode).')
  } else {
    if (!input.chainProof) {
      unresolvedChecks.push('No on-chain Soroban proof record was loaded.')
    } else if (input.chainProof.status === 2) {
      unresolvedChecks.push('On-chain proof record is revoked.')
    } else if (input.chainProof.status === 3) {
      unresolvedChecks.push('On-chain proof record is expired.')
    }
    if (input.events.length === 0) {
      unresolvedChecks.push('No corroborating backend NeonDB proof events were found.')
    }
  }

  if (errorCode) {
    unresolvedChecks.push(`Verification ended with error code: ${errorCode}.`)
  }
  if (!proofId) {
    unresolvedChecks.push('Proof ID could not be resolved.')
  }
  if (!metadataHash) {
    unresolvedChecks.push('Metadata hash could not be resolved.')
  }

  return {
    schema: 'harpocrates-verification-export-preview',
    version: 1,
    trustContextRefreshedOnExport: false,
    includedFields: {
      videoHash,
      proofId,
      metadataHash,
      mode: input.offline ? 'offline' : 'online',
      status,
      summary,
      errorCode,
      chainStatus,
      tier,
      eventCount: input.events.length,
      contractId,
      network: input.network,
    },
    freshness: {
      capturedAt,
      chainRecordCreatedAt: input.chainProof?.createdAt ?? null,
      latestEventAt: findLatestEventTimestamp(input.events),
      state: evaluateVerificationFreshness(capturedAt, now, maxAgeMs, input.offline),
      maxAgeMs,
    },
    unresolvedChecks,
  }
}

/**
 * Serialize the exact reviewed export preview snapshot as canonical JSON.
 */
export function serializeVerificationExportPreview(
  preview: VerificationExportPreview,
): string {
  return `${JSON.stringify(preview, null, 2)}\n`
}
