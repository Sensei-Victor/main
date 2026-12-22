import type { ChainProofRecord } from './stellar'
import { verifyArtifact, type VerificationEvent } from './verificationFlow'
import type { ProofManifest } from './proofManifest'
import { appConfig } from './config'

export type BatchOutcome =
  | 'pending'
  | 'hashing'
  | 'processing'
  | 'confirmed'
  | 'revoked'
  | 'metadata-only'
  | 'database-only'
  | 'manifest-valid'
  | 'manifest-invalid'
  | 'malformed'
  | 'oversized'
  | 'duplicate'
  | 'error'
  | 'unavailable'
  | 'cancelled'

export type BatchResultCategory = 'verified' | 'skipped' | 'cancelled' | 'failed' | 'in-progress'

/**
 * Classifies a granular BatchOutcome into a canonical result category,
 * distinguishing verified, skipped, cancelled, failed, and in-progress items.
 */
export function classifyBatchOutcome(status: BatchOutcome): BatchResultCategory {
  switch (status) {
    case 'confirmed':
    case 'manifest-valid':
      return 'verified'
    case 'duplicate':
    case 'oversized':
      return 'skipped'
    case 'cancelled':
      return 'cancelled'
    case 'pending':
    case 'hashing':
    case 'processing':
      return 'in-progress'
    case 'revoked':
    case 'metadata-only':
    case 'database-only':
    case 'manifest-invalid':
    case 'malformed':
    case 'error':
    case 'unavailable':
      return 'failed'
  }
}

export type BatchConfig = {
  maxConcurrency: number
  maxFileSizeBytes: number
  maxTotalSizeBytes: number
  apiBase: string
  contractId: string
  wallet?: string
  network?: string
}

export const BATCH_CHECKPOINT_PROTOCOL = 'harpocrates-batch-checkpoint' as const
export const BATCH_CHECKPOINT_VERSION = 1 as const

/**
 * Nonsecret fingerprint of one selected input, bound to its batch slot
 * (`index`, position in input order), its original `inputIndex`, and its
 * caller-supplied input `id` (null when the verifier generated the id).
 */
export type BatchFileFingerprint = {
  index: number
  inputIndex: number
  inputId: string | null
  fileName: string
  fileSizeBytes: number
  lastModified: number
  mimeType: string
  sampleHash: string
}

export type BatchCheckpointPolicy = {
  maxFileSizeBytes: number
  maxTotalSizeBytes: number
}

export type BatchCheckpointNetworkContext = {
  apiBase: string
  contractId: string
  network: string
}

export type BatchCheckpointCompletedItem = {
  index: number
  fileName: string
  fileSizeBytes: number
  status: BatchOutcome
  videoHash: string | null
  metadataHash: string | null
  sourceHash: string | null
  tier: string | null
  chainStatus: string | null
  message: string
  duplicateOf: string | null
  failureReason: string | null
  durationMs: number | null
}

export type BatchVerificationCheckpoint = {
  protocol: typeof BATCH_CHECKPOINT_PROTOCOL
  version: typeof BATCH_CHECKPOINT_VERSION
  createdAt: string
  updatedAt: string
  policy: BatchCheckpointPolicy
  networkContext: BatchCheckpointNetworkContext
  files: BatchFileFingerprint[]
  completed: BatchCheckpointCompletedItem[]
}

export type CheckpointMismatchReason =
  | 'invalid-format'
  | 'policy-mismatch'
  | 'network-mismatch'
  | 'files-mismatch'

export type CheckpointValidationResult =
  | { ok: true }
  | {
      ok: false
      reason: CheckpointMismatchReason
      message: string
    }

export class BatchCheckpointError extends Error {
  public readonly reason: CheckpointMismatchReason

  constructor(reason: CheckpointMismatchReason, message: string) {
    super(message)
    this.name = 'BatchCheckpointError'
    this.reason = reason
  }
}

export type BatchRunOptions = {
  checkpoint?: BatchVerificationCheckpoint
  onCheckpoint?: (checkpoint: BatchVerificationCheckpoint) => void
}

/**
 * Explicit input descriptor binding a selected File to a caller-supplied
 * identity and zero-based selection index so batch results remain stably
 * ordered across concurrent completions and subset retries.
 */
export type BatchInputItem = {
  /** Stable identifier for the selected input (auto-generated when omitted). */
  id?: string
  /** Zero-based position in the original selected input list (defaults to array index). */
  inputIndex?: number
  /** Selected evidence File or standalone JSON proof manifest. */
  file: File
}

/**
 * Accepted input entry for {@link BatchVerifier.runBatch}: either a raw `File`
 * (indexed by its array position) or a {@link BatchInputItem} with an explicit
 * original input identity.
 */
export type BatchInput = File | BatchInputItem

export type BatchItemResult = {
  id: string
  /** Zero-based position of this item in the original selected input list. */
  inputIndex?: number
  file: File
  fileName: string
  fileSizeBytes: number
  status: BatchOutcome
  videoHash: string | null
  metadataHash: string | null
  sourceHash: string | null
  tier: string | null
  chainStatus: string | null
  message: string
  events: VerificationEvent[]
  chainProof: ChainProofRecord | null
  duplicateOf: string | null
  manifest: ProofManifest | null
  durationMs: number | null
  failureReason: string | null
  issuerNote?: string | null
}

export type BatchProgress = {
  totalFiles: number
  completedFiles: number
  processedBytes: number
  totalBytes: number
  activeCount: number
  isCancelled: boolean
  isDone: boolean
}

export type BatchSummary = {
  totalFiles: number
  confirmed: number
  revoked: number
  unconfirmed: number
  manifests: number
  duplicates: number
  errors: number
  cancelled: number
  verified: number
  skipped: number
  failed: number
  totalBytes: number
  durationMs: number
}

export type PreflightDuplicateItem = {
  index: number
  fileName: string
  fileSizeBytes: number
  duplicateOf: string
  reason: string
}

export type PreflightUnsupportedItem = {
  index: number
  fileName: string
  fileSizeBytes: number
  mimeType: string
  extension: string
  reason: string
}

export type PreflightOversizedItem = {
  index: number
  fileName: string
  fileSizeBytes: number
  maxAllowedBytes: number
  reason: string
}

export type BatchPreflightReport = {
  totalFiles: number
  totalBytes: number
  validCount: number
  duplicateCount: number
  unsupportedCount: number
  oversizedCount: number
  duplicates: PreflightDuplicateItem[]
  unsupported: PreflightUnsupportedItem[]
  oversized: PreflightOversizedItem[]
  hasIssues: boolean
  canProceed: boolean
  completedAt: string
}

export const SUPPORTED_VIDEO_EXTENSIONS = ['.mp4', '.mov', '.webm', '.mkv', '.avi'] as const
export const SUPPORTED_MANIFEST_EXTENSIONS = ['.json'] as const

/**
 * Checks if a file is supported based on its file extension and MIME type.
 */
export function isSupportedFormat(file: { name: string; type?: string }): {
  isSupported: boolean
  extension: string
  mimeType: string
  reason?: string
} {
  const name = file.name || ''
  const dotIndex = name.lastIndexOf('.')
  const extension = dotIndex !== -1 ? name.slice(dotIndex).toLowerCase() : ''
  const mimeType = (file.type || '').toLowerCase()

  const isVideoExt = (SUPPORTED_VIDEO_EXTENSIONS as readonly string[]).includes(extension)
  const isManifestExt = (SUPPORTED_MANIFEST_EXTENSIONS as readonly string[]).includes(extension)
  const isVideoMime = mimeType.startsWith('video/')
  const isJsonMime = mimeType === 'application/json'

  const isSupported = isVideoExt || isManifestExt || isVideoMime || isJsonMime

  if (!isSupported) {
    return {
      isSupported: false,
      extension,
      mimeType,
      reason: `Unsupported format '${extension || mimeType || 'unknown'}'. Harpocrates accepts MP4, MOV, WEBM, MKV, AVI videos or JSON proof manifests.`,
    }
  }

  return {
    isSupported: true,
    extension,
    mimeType,
  }
}

/**
 * Formats a raw byte count into human-readable metric string.
 */
export function formatBytes(bytes: number): string {
  if (bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const val = bytes / Math.pow(1024, i)
  return `${val.toFixed(val >= 100 || i === 0 ? 0 : 1)} ${units[i]}`
}

/**
 * Fast inspection of batch candidates before expensive hashing or proving.
 * Reports duplicate inputs, total bytes, unsupported formats, and oversized files.
 */
export function runBatchPreflight(
  files: File[],
  config: Partial<BatchConfig> = {},
): BatchPreflightReport {
  const maxFileSizeBytes = config.maxFileSizeBytes ?? DEFAULT_BATCH_CONFIG.maxFileSizeBytes
  const maxTotalSizeBytes = config.maxTotalSizeBytes ?? DEFAULT_BATCH_CONFIG.maxTotalSizeBytes

  const duplicates: PreflightDuplicateItem[] = []
  const unsupported: PreflightUnsupportedItem[] = []
  const oversized: PreflightOversizedItem[] = []

  let totalBytes = 0
  let cumulativeBytes = 0

  const seenByNameAndSize = new Map<string, string>()
  const seenByName = new Map<string, string>()

  const invalidIndices = new Set<number>()

  for (let i = 0; i < files.length; i++) {
    const file = files[i]
    totalBytes += file.size

    // 1. Format check
    const formatCheck = isSupportedFormat(file)
    if (!formatCheck.isSupported) {
      invalidIndices.add(i)
      unsupported.push({
        index: i,
        fileName: file.name,
        fileSizeBytes: file.size,
        mimeType: formatCheck.mimeType,
        extension: formatCheck.extension,
        reason: formatCheck.reason ?? `Unsupported format for '${file.name}'.`,
      })
    }

    // 2. Duplicate inputs check (matched before hashing)
    const nameKey = file.name.toLowerCase()
    const sizeKey = `${nameKey}:${file.size}`
    if (seenByNameAndSize.has(sizeKey)) {
      invalidIndices.add(i)
      const orig = seenByNameAndSize.get(sizeKey)!
      duplicates.push({
        index: i,
        fileName: file.name,
        fileSizeBytes: file.size,
        duplicateOf: orig,
        reason: `Duplicate input matching '${orig}' (${file.size} bytes).`,
      })
    } else if (seenByName.has(nameKey)) {
      invalidIndices.add(i)
      const orig = seenByName.get(nameKey)!
      duplicates.push({
        index: i,
        fileName: file.name,
        fileSizeBytes: file.size,
        duplicateOf: orig,
        reason: `Duplicate input file name matching '${orig}'.`,
      })
    } else {
      seenByNameAndSize.set(sizeKey, file.name)
      seenByName.set(nameKey, file.name)
    }

    // 3. Size check
    if (file.size > maxFileSizeBytes) {
      invalidIndices.add(i)
      const limitMb = Math.round(maxFileSizeBytes / (1024 * 1024))
      const fileMb = (file.size / (1024 * 1024)).toFixed(1)
      oversized.push({
        index: i,
        fileName: file.name,
        fileSizeBytes: file.size,
        maxAllowedBytes: maxFileSizeBytes,
        reason: `File exceeds size limit (${fileMb}MB > ${limitMb}MB limit).`,
      })
    } else if (cumulativeBytes + file.size > maxTotalSizeBytes) {
      invalidIndices.add(i)
      const totalLimitMb = Math.round(maxTotalSizeBytes / (1024 * 1024))
      oversized.push({
        index: i,
        fileName: file.name,
        fileSizeBytes: file.size,
        maxAllowedBytes: maxTotalSizeBytes,
        reason: `Total batch size limit exceeded (${totalLimitMb}MB max).`,
      })
    } else {
      cumulativeBytes += file.size
    }
  }

  const validCount = files.length - invalidIndices.size

  return {
    totalFiles: files.length,
    totalBytes,
    validCount,
    duplicateCount: duplicates.length,
    unsupportedCount: unsupported.length,
    oversizedCount: oversized.length,
    duplicates,
    unsupported,
    oversized,
    hasIssues: duplicates.length > 0 || unsupported.length > 0 || oversized.length > 0,
    canProceed: validCount > 0,
    completedAt: new Date().toISOString(),
  }
}

export const DEFAULT_BATCH_CONFIG: BatchConfig = {
  maxConcurrency: 3,
  maxFileSizeBytes: 100 * 1024 * 1024, // 100 MB
  maxTotalSizeBytes: 500 * 1024 * 1024, // 500 MB
  apiBase: appConfig.apiBase,
  contractId: appConfig.registryId,
  network: import.meta.env.VITE_STELLAR_NETWORK ?? 'testnet',
}

const COMPLETED_OUTCOMES: ReadonlySet<BatchOutcome> = new Set<BatchOutcome>([
  'confirmed',
  'revoked',
  'metadata-only',
  'database-only',
  'manifest-valid',
  'manifest-invalid',
  'malformed',
  'oversized',
  'duplicate',
  'error',
  'unavailable',
])

const FINGERPRINT_SAMPLE_BYTES = 64 * 1024

export function isCompletedBatchOutcome(status: BatchOutcome): boolean {
  return COMPLETED_OUTCOMES.has(status)
}

type NormalizedBatchInput = {
  file: File
  inputIndex: number
  inputId: string | null
  position: number
}

/**
 * Resolves each input's identity (same rules as {@link BatchVerifier.runBatch})
 * and returns them in canonical input order (by `inputIndex`, ties by position).
 */
function normalizeBatchInputs(inputs: readonly BatchInput[]): NormalizedBatchInput[] {
  return inputs
    .map((entry, position) => {
      const isFile = entry instanceof File
      return {
        file: isFile ? entry : entry.file,
        inputIndex:
          !isFile && typeof entry.inputIndex === 'number' && Number.isFinite(entry.inputIndex)
            ? entry.inputIndex
            : position,
        inputId: !isFile && entry.id ? entry.id : null,
        position,
      }
    })
    .sort((a, b) => a.inputIndex - b.inputIndex || a.position - b.position)
}

function normalizeApiBase(apiBase: string): string {
  return apiBase.trim().replace(/\/+$/, '')
}

function normalizeNetworkContext(config: BatchConfig): BatchCheckpointNetworkContext {
  return {
    apiBase: normalizeApiBase(config.apiBase),
    contractId: config.contractId.trim(),
    network: (config.network ?? DEFAULT_BATCH_CONFIG.network ?? 'testnet').trim().toLowerCase(),
  }
}

function normalizePolicy(config: BatchConfig): BatchCheckpointPolicy {
  return {
    maxFileSizeBytes: config.maxFileSizeBytes,
    maxTotalSizeBytes: config.maxTotalSizeBytes,
  }
}

/**
 * Computes a nonsecret, bounded fingerprint for a File without persisting raw bytes.
 * Hashes file size plus bounded head and tail slices using SHA-256.
 */
export async function computeFileFingerprint(
  file: File,
  index: number,
  signal?: AbortSignal,
  identity: { inputIndex?: number; inputId?: string | null } = {},
): Promise<BatchFileFingerprint> {
  if (signal?.aborted) {
    throw new Error('Operation cancelled.')
  }

  const headEnd = Math.min(file.size, FINGERPRINT_SAMPLE_BYTES)
  const headBuf = new Uint8Array(await file.slice(0, headEnd).arrayBuffer())
  if (signal?.aborted) {
    throw new Error('Operation cancelled.')
  }

  let tailBuf = new Uint8Array(0)
  if (file.size > FINGERPRINT_SAMPLE_BYTES) {
    const tailStart = Math.max(headEnd, file.size - FINGERPRINT_SAMPLE_BYTES)
    tailBuf = new Uint8Array(await file.slice(tailStart, file.size).arrayBuffer())
    if (signal?.aborted) {
      throw new Error('Operation cancelled.')
    }
  }

  const sizePrefix = new TextEncoder().encode(`size:${file.size};`)
  const combined = new Uint8Array(sizePrefix.length + headBuf.length + tailBuf.length)
  combined.set(sizePrefix, 0)
  combined.set(headBuf, sizePrefix.length)
  combined.set(tailBuf, sizePrefix.length + headBuf.length)

  const digest = await crypto.subtle.digest('SHA-256', combined.buffer)

  return {
    index,
    inputIndex: identity.inputIndex ?? index,
    inputId: identity.inputId ?? null,
    fileName: file.name,
    fileSizeBytes: file.size,
    lastModified: file.lastModified,
    mimeType: file.type,
    sampleHash: hex(digest),
  }
}

/**
 * Fingerprints every input in canonical input order, so fingerprint `index`
 * matches the item's slot in the results returned by `runBatch`.
 */
export async function computeBatchFingerprints(
  inputs: readonly BatchInput[],
  signal?: AbortSignal,
): Promise<BatchFileFingerprint[]> {
  const fingerprints: BatchFileFingerprint[] = []
  const normalized = normalizeBatchInputs(inputs)
  for (let i = 0; i < normalized.length; i++) {
    const { file, inputIndex, inputId } = normalized[i]
    fingerprints.push(await computeFileFingerprint(file, i, signal, { inputIndex, inputId }))
  }
  return fingerprints
}

/**
 * Builds a privacy-safe checkpoint containing only nonsecret file fingerprints,
 * policy/network context, and completed results. `items` must be in canonical
 * input order (as held by the verifier and returned by `runBatch`).
 */
export function createBatchCheckpoint(
  files: BatchFileFingerprint[],
  items: BatchItemResult[],
  config: BatchConfig,
  createdAt?: string,
): BatchVerificationCheckpoint {
  const now = new Date().toISOString()
  const completed: BatchCheckpointCompletedItem[] = []

  for (let index = 0; index < items.length; index++) {
    const item = items[index]
    if (!isCompletedBatchOutcome(item.status)) {
      continue
    }
    completed.push({
      index,
      fileName: item.fileName,
      fileSizeBytes: item.fileSizeBytes,
      status: item.status,
      videoHash: item.videoHash,
      metadataHash: item.metadataHash,
      sourceHash: item.sourceHash,
      tier: item.tier,
      chainStatus: item.chainStatus,
      message: item.message,
      duplicateOf: item.duplicateOf,
      failureReason: item.failureReason,
      durationMs: item.durationMs !== null ? Math.round(item.durationMs) : null,
    })
  }

  return {
    protocol: BATCH_CHECKPOINT_PROTOCOL,
    version: BATCH_CHECKPOINT_VERSION,
    createdAt: createdAt ?? now,
    updatedAt: now,
    policy: normalizePolicy(config),
    networkContext: normalizeNetworkContext(config),
    files: files.map((f) => ({
      index: f.index,
      inputIndex: f.inputIndex,
      inputId: f.inputId,
      fileName: f.fileName,
      fileSizeBytes: f.fileSizeBytes,
      lastModified: f.lastModified,
      mimeType: f.mimeType,
      sampleHash: f.sampleHash,
    })),
    completed,
  }
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}

/**
 * Validates that a checkpoint is well-formed and bound to the exact input
 * identities, policy limits, and network context. Fails closed on any mismatch.
 */
export function validateBatchCheckpoint(
  checkpoint: unknown,
  files: BatchFileFingerprint[],
  config: BatchConfig,
): CheckpointValidationResult {
  if (!checkpoint || typeof checkpoint !== 'object') {
    return { ok: false, reason: 'invalid-format', message: 'Checkpoint must be a JSON object.' }
  }

  const cp = checkpoint as Partial<BatchVerificationCheckpoint>
  if (cp.protocol !== BATCH_CHECKPOINT_PROTOCOL || cp.version !== BATCH_CHECKPOINT_VERSION) {
    return {
      ok: false,
      reason: 'invalid-format',
      message: 'Unsupported checkpoint protocol or version.',
    }
  }

  if (
    !cp.policy ||
    typeof cp.policy.maxFileSizeBytes !== 'number' ||
    typeof cp.policy.maxTotalSizeBytes !== 'number' ||
    !cp.networkContext ||
    typeof cp.networkContext.apiBase !== 'string' ||
    typeof cp.networkContext.contractId !== 'string' ||
    typeof cp.networkContext.network !== 'string' ||
    !Array.isArray(cp.files) ||
    !Array.isArray(cp.completed)
  ) {
    return {
      ok: false,
      reason: 'invalid-format',
      message: 'Checkpoint is missing required fields.',
    }
  }

  const expectedPolicy = normalizePolicy(config)
  if (
    cp.policy.maxFileSizeBytes !== expectedPolicy.maxFileSizeBytes ||
    cp.policy.maxTotalSizeBytes !== expectedPolicy.maxTotalSizeBytes
  ) {
    return {
      ok: false,
      reason: 'policy-mismatch',
      message: 'Batch policy limits do not match checkpoint policy.',
    }
  }

  const expectedNetwork = normalizeNetworkContext(config)
  if (
    normalizeApiBase(cp.networkContext.apiBase) !== expectedNetwork.apiBase ||
    cp.networkContext.contractId.trim() !== expectedNetwork.contractId ||
    cp.networkContext.network.trim().toLowerCase() !== expectedNetwork.network
  ) {
    return {
      ok: false,
      reason: 'network-mismatch',
      message: 'Network context (API base, contract ID, or network) does not match checkpoint.',
    }
  }

  if (cp.files.length !== files.length) {
    return {
      ok: false,
      reason: 'files-mismatch',
      message: `Input file count (${files.length}) does not match checkpoint (${cp.files.length}).`,
    }
  }

  for (let i = 0; i < files.length; i++) {
    const expected = files[i]
    const actual = cp.files[i]
    if (
      !actual ||
      actual.index !== expected.index ||
      actual.inputIndex !== expected.inputIndex ||
      actual.inputId !== expected.inputId ||
      actual.fileName !== expected.fileName ||
      actual.fileSizeBytes !== expected.fileSizeBytes ||
      actual.lastModified !== expected.lastModified ||
      actual.mimeType !== expected.mimeType ||
      actual.sampleHash !== expected.sampleHash
    ) {
      return {
        ok: false,
        reason: 'files-mismatch',
        message: `Input file identity mismatch at index ${i} (${expected.fileName}).`,
      }
    }
  }

  const seenIndices = new Set<number>()
  for (const entry of cp.completed) {
    if (
      !entry ||
      typeof entry.index !== 'number' ||
      !Number.isInteger(entry.index) ||
      entry.index < 0 ||
      entry.index >= files.length ||
      seenIndices.has(entry.index) ||
      typeof entry.status !== 'string' ||
      !isCompletedBatchOutcome(entry.status as BatchOutcome) ||
      // Restored entries are copied into results, so they must describe the bound input.
      entry.fileName !== files[entry.index].fileName ||
      entry.fileSizeBytes !== files[entry.index].fileSizeBytes ||
      typeof entry.message !== 'string' ||
      !isNullableString(entry.videoHash) ||
      !isNullableString(entry.metadataHash) ||
      !isNullableString(entry.sourceHash) ||
      !isNullableString(entry.tier) ||
      !isNullableString(entry.chainStatus) ||
      !isNullableString(entry.duplicateOf) ||
      !isNullableString(entry.failureReason) ||
      !(entry.durationMs === null || (typeof entry.durationMs === 'number' && Number.isFinite(entry.durationMs)))
    ) {
      return {
        ok: false,
        reason: 'invalid-format',
        message: 'Checkpoint contains an invalid or non-completed result entry.',
      }
    }
    seenIndices.add(entry.index)
  }

  return { ok: true }
}

/**
 * Computes SHA-256 hex string from a File or Blob in bounded slices while
 * listening for cancellation.
 */
export async function computeChunkedSha256(
  file: File | Blob,
  signal?: AbortSignal,
  chunkSize: number = 4 * 1024 * 1024,
): Promise<string> {
  if (signal?.aborted) {
    throw new Error('Operation cancelled.')
  }

  // For small files (< 16MB), compute directly using WebCrypto
  if (file.size <= 16 * 1024 * 1024) {
    const buffer = await file.arrayBuffer()
    if (signal?.aborted) throw new Error('Operation cancelled.')
    const digest = await crypto.subtle.digest('SHA-256', buffer)
    return hex(digest)
  }

  // For larger files, read in chunks to allow responsive cancellation and avoid UI freeze
  let offset = 0
  const chunks: Uint8Array[] = []
  let totalRead = 0

  while (offset < file.size) {
    if (signal?.aborted) {
      throw new Error('Operation cancelled.')
    }
    const end = Math.min(offset + chunkSize, file.size)
    const slice = file.slice(offset, end)
    const buf = await slice.arrayBuffer()
    chunks.push(new Uint8Array(buf))
    totalRead += buf.byteLength
    offset = end
  }

  if (signal?.aborted) {
    throw new Error('Operation cancelled.')
  }

  // Concatenate chunks and digest
  const combined = new Uint8Array(totalRead)
  let pos = 0
  for (const chunk of chunks) {
    combined.set(chunk, pos)
    pos += chunk.length
  }

  const digest = await crypto.subtle.digest('SHA-256', combined.buffer)
  return hex(digest)
}

function hex(buffer: ArrayBuffer): string {
  return [...new Uint8Array(buffer)]
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('')
}

/**
 * Validates whether a file is a standalone JSON proof manifest receipt.
 */
export async function tryParseManifest(file: File): Promise<ProofManifest | null> {
  if (!file.name.endsWith('.json') && file.type !== 'application/json') {
    return null
  }

  try {
    const text = await file.text()
    const parsed = JSON.parse(text) as Record<string, unknown>
    if (
      parsed &&
      parsed.protocol === 'harpocrates' &&
      typeof parsed.version === 'number' &&
      typeof parsed.videoHash === 'string' &&
      typeof parsed.metadataHash === 'string'
    ) {
      return parsed as ProofManifest
    }
    return null
  } catch {
    return null
  }
}

/**
 * Returns a new array of batch results ordered by their original selected
 * `inputIndex`, never by asynchronous completion order or duration.
 *
 * Items carrying a finite `inputIndex` are placed first in ascending order
 * (with ties broken by relative array position); legacy items without a finite
 * `inputIndex` preserve their relative array position afterwards.
 */
export function orderBatchResults(results: readonly BatchItemResult[]): BatchItemResult[] {
  return results
    .map((item, position) => ({ item, position }))
    .sort((a, b) => {
      const aHasIndex =
        typeof a.item.inputIndex === 'number' && Number.isFinite(a.item.inputIndex)
      const bHasIndex =
        typeof b.item.inputIndex === 'number' && Number.isFinite(b.item.inputIndex)

      if (aHasIndex && bHasIndex) {
        const diff = (a.item.inputIndex as number) - (b.item.inputIndex as number)
        if (diff !== 0) return diff
        return a.position - b.position
      }
      if (aHasIndex) return -1
      if (bHasIndex) return 1
      return a.position - b.position
    })
    .map(({ item }) => item)
}

type HashClaim = {
  owner: BatchItemResult
  duplicates: BatchItemResult[]
  verificationPromise: Promise<void>
}

type RunBatchResult = {
  items: BatchItemResult[]
  summary: BatchSummary
  checkpoint: BatchVerificationCheckpoint
}

/**
 * Worker pool class for managing batch verification with bounded concurrency,
 * resource safety, and stable input-order result association regardless of
 * asynchronous completion order.
 */
export class BatchVerifier {
  private config: BatchConfig
  private items: BatchItemResult[] = []
  private abortController: AbortController | null = null
  private itemAbortControllers = new Map<string, AbortController>()
  private onProgressCallback?: (progress: BatchProgress, items: BatchItemResult[]) => void
  private onCheckpointCallback?: (checkpoint: BatchVerificationCheckpoint) => void
  private hashClaims = new Map<string, HashClaim>()
  private accumulatedTotalBytes = 0
  private currentFingerprints: BatchFileFingerprint[] = []
  private checkpointCreatedAt: string | null = null

  constructor(config: Partial<BatchConfig> = {}) {
    this.config = { ...DEFAULT_BATCH_CONFIG, ...config }
  }

  public updateConfig(config: Partial<BatchConfig>): void {
    this.config = { ...this.config, ...config }
  }

  public getConfig(): BatchConfig {
    return { ...this.config }
  }

  public getItems(): BatchItemResult[] {
    return this.snapshotItems()
  }

  public setOnProgress(cb: (progress: BatchProgress, items: BatchItemResult[]) => void): void {
    this.onProgressCallback = cb
  }

  public setOnCheckpoint(cb: (checkpoint: BatchVerificationCheckpoint) => void): void {
    this.onCheckpointCallback = cb
  }

  public getCheckpoint(): BatchVerificationCheckpoint | null {
    if (this.currentFingerprints.length === 0) {
      return null
    }
    return createBatchCheckpoint(
      this.currentFingerprints,
      this.items,
      this.config,
      this.checkpointCreatedAt ?? undefined,
    )
  }

  /**
   * Advisory preflight report over this verifier's limits. Read-only: it never
   * changes item state, so runBatch keeps its hash-based dedup and limits.
   */
  public runPreflight(files: File[]): BatchPreflightReport {
    return runBatchPreflight(files, this.config)
  }

  public cancel(): void {
    if (this.abortController) {
      this.abortController.abort()
    }
    for (const item of this.items) {
      if (item.status === 'pending' || item.status === 'hashing' || item.status === 'processing') {
        item.status = 'cancelled'
        item.message = 'Cancelled by user.'
        item.failureReason = 'Batch execution was aborted by user request.'
        this.releaseHashClaim(item)
      }
    }
    this.notifyProgress(true, true)
  }

  /**
   * Cancels a single queued (`pending`) or active (`hashing` / `processing`) item
   * without stopping unrelated items in the batch.
   * Returns true if the item was cancelled, or false if not found or already terminal.
   */
  public cancelItem(itemId: string): boolean {
    const item = this.items.find((entry) => entry.id === itemId)
    if (!item) {
      return false
    }
    if (item.status !== 'pending' && item.status !== 'hashing' && item.status !== 'processing') {
      return false
    }

    item.status = 'cancelled'
    item.message = 'Cancelled by user.'
    item.failureReason = 'Item verification was cancelled by user request.'
    this.releaseHashClaim(item)
    this.itemAbortControllers.get(itemId)?.abort()

    this.notifyProgress(this.abortController?.signal.aborted ?? false, false)
    return true
  }

  public async resumeBatch(
    inputs: readonly BatchInput[],
    checkpoint: BatchVerificationCheckpoint,
    onProgress?: (progress: BatchProgress, items: BatchItemResult[]) => void,
    options?: Omit<BatchRunOptions, 'checkpoint'>,
  ): Promise<RunBatchResult> {
    return this.runBatch(inputs, onProgress, { ...options, checkpoint })
  }

  /**
   * Verifies a batch of selected files or {@link BatchInputItem} descriptors
   * with bounded concurrency.
   *
   * Results delivered to `onProgress` and returned on resolution are always
   * associated with their original selected input identities (`id` and
   * `inputIndex`) and ordered by `inputIndex`, never by worker completion order.
   *
   * When `options.checkpoint` is given, it is validated against the inputs'
   * fingerprints, policy, and network context before any verifier state
   * changes; completed entries are restored instead of being re-verified.
   */
  public async runBatch(
    inputs: readonly BatchInput[],
    onProgress?: (progress: BatchProgress, items: BatchItemResult[]) => void,
    options?: BatchRunOptions,
  ): Promise<RunBatchResult> {
    // Installed before the first await so cancel() stays effective during fingerprinting.
    this.abortController = new AbortController()
    const signal = this.abortController.signal

    // Fail-closed checkpoint validation before mutating any item or claim state
    const fingerprints = await computeBatchFingerprints(inputs)
    const restoredByIndex = new Map<number, BatchCheckpointCompletedItem>()
    if (options?.checkpoint) {
      const validation = validateBatchCheckpoint(options.checkpoint, fingerprints, this.config)
      if (!validation.ok) {
        throw new BatchCheckpointError(validation.reason, validation.message)
      }
      for (const entry of options.checkpoint.completed) {
        restoredByIndex.set(entry.index, entry)
      }
    }

    if (onProgress) {
      this.onProgressCallback = onProgress
    }
    if (options?.onCheckpoint) {
      this.onCheckpointCallback = options.onCheckpoint
    }

    // Initialize item results bound to their original selected input identities
    const startTime = performance.now()
    this.hashClaims.clear()
    this.itemAbortControllers.clear()
    this.accumulatedTotalBytes = 0
    this.currentFingerprints = fingerprints
    this.checkpointCreatedAt = options?.checkpoint?.createdAt ?? new Date().toISOString()

    const batchNonce = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`
    const initialItems: BatchItemResult[] = normalizeBatchInputs(inputs).map(
      ({ file, inputIndex, inputId, position }) => ({
        id: inputId ?? `item-${position}-${batchNonce}`,
        inputIndex,
        file,
        fileName: file.name,
        fileSizeBytes: file.size,
        status: 'pending',
        videoHash: null,
        metadataHash: null,
        sourceHash: null,
        tier: null,
        chainStatus: null,
        message: 'Queued for verification.',
        events: [],
        chainProof: null,
        duplicateOf: null,
        manifest: null,
        durationMs: null,
        failureReason: null,
      }),
    )

    this.items = orderBatchResults(initialItems)
    this.restoreCompletedItems(restoredByIndex)

    this.notifyProgress(false, false)

    // Filter oversized files upfront based on total and per-file limits
    let currentBatchBytes = 0
    for (const item of this.items) {
      if (item.status !== 'pending') {
        // Restored item: it counted toward the total in the original run unless it was oversized.
        if (item.status !== 'oversized') {
          currentBatchBytes += item.fileSizeBytes
        }
        continue
      }

      if (item.fileSizeBytes > this.config.maxFileSizeBytes) {
        item.status = 'oversized'
        const limitMb = Math.round(this.config.maxFileSizeBytes / (1024 * 1024))
        const fileMb = (item.fileSizeBytes / (1024 * 1024)).toFixed(1)
        item.message = `File exceeds size limit (${fileMb}MB > ${limitMb}MB limit).`
        item.failureReason = `Per-file limit exceeded (${item.fileSizeBytes} bytes vs max ${this.config.maxFileSizeBytes} bytes).`
        continue
      }

      if (currentBatchBytes + item.fileSizeBytes > this.config.maxTotalSizeBytes) {
        item.status = 'oversized'
        const totalLimitMb = Math.round(this.config.maxTotalSizeBytes / (1024 * 1024))
        item.message = `Total batch size limit exceeded (${totalLimitMb}MB max).`
        item.failureReason = `Total batch memory limit exceeded by queueing ${item.fileName}.`
        continue
      }

      currentBatchBytes += item.fileSizeBytes
    }

    this.accumulatedTotalBytes = currentBatchBytes
    this.notifyProgress(false, false)

    // Execute with bounded concurrency while writing back to fixed input slots
    const queue = this.items.filter((item) => item.status === 'pending')
    const concurrency = Math.max(1, Math.min(8, this.config.maxConcurrency))

    const worker = async () => {
      while (queue.length > 0) {
        if (signal.aborted) break
        const item = queue.shift()
        if (!item) break
        // Cancelled via cancelItem() while still queued
        if (item.status === 'cancelled') continue

        const itemController = new AbortController()
        this.itemAbortControllers.set(item.id, itemController)
        const onBatchAbort = () => itemController.abort()
        signal.addEventListener('abort', onBatchAbort, { once: true })

        try {
          await this.processItem(item, itemController.signal)
        } finally {
          signal.removeEventListener('abort', onBatchAbort)
          this.itemAbortControllers.delete(item.id)
        }

        this.emitCheckpoint()
        this.notifyProgress(signal.aborted, false)
      }
    }

    const workers = Array.from({ length: concurrency }, () => worker())
    await Promise.all(workers)

    // Ensure all remaining pending/hashing items are updated if cancelled
    if (signal.aborted) {
      for (const item of this.items) {
        if (item.status === 'pending' || item.status === 'hashing' || item.status === 'processing') {
          item.status = 'cancelled'
          item.message = 'Cancelled by user.'
          item.failureReason = 'Batch execution was aborted by user request.'
        }
      }
    }

    const endTime = performance.now()
    const summary = this.computeSummary(endTime - startTime)
    const checkpoint = createBatchCheckpoint(
      this.currentFingerprints,
      this.items,
      this.config,
      this.checkpointCreatedAt,
    )
    this.emitCheckpoint(checkpoint)
    this.notifyProgress(signal.aborted, true)

    return { items: this.snapshotItems(), summary, checkpoint }
  }

  /**
   * Copies validated checkpoint entries into their bound item slots and
   * rebuilds hash claims so new items still deduplicate against restored ones.
   * A restored duplicate whose canonical item was not completed is left
   * pending and verified again, since it has no claim to attach to.
   */
  private restoreCompletedItems(restoredByIndex: Map<number, BatchCheckpointCompletedItem>): void {
    const restore = (item: BatchItemResult, entry: BatchCheckpointCompletedItem) => {
      item.status = entry.status
      item.videoHash = entry.videoHash
      item.metadataHash = entry.metadataHash
      item.sourceHash = entry.sourceHash
      item.tier = entry.tier
      item.chainStatus = entry.chainStatus
      item.message = entry.message
      item.duplicateOf = entry.duplicateOf
      item.failureReason = entry.failureReason
      item.durationMs = entry.durationMs
    }

    const duplicates: Array<[BatchItemResult, BatchCheckpointCompletedItem]> = []
    for (const [index, entry] of restoredByIndex) {
      const item = this.items[index]
      if (entry.status === 'duplicate') {
        duplicates.push([item, entry])
        continue
      }
      restore(item, entry)
      // Manifest receipts never claimed a hash in the original run, so restored ones must not either.
      if (entry.videoHash && !item.file.name.endsWith('.json') && item.file.type !== 'application/json') {
        if (!this.hashClaims.has(entry.videoHash)) {
          this.hashClaims.set(entry.videoHash, {
            owner: item,
            duplicates: [],
            verificationPromise: Promise.resolve(),
          })
        }
      }
    }

    for (const [item, entry] of duplicates) {
      const claim = entry.videoHash ? this.hashClaims.get(entry.videoHash) : undefined
      if (!claim) continue
      restore(item, entry)
      claim.duplicates.push(item)
    }
  }

  /** Releases the hash claim owned by an item that will never finish verification. */
  private releaseHashClaim(item: BatchItemResult): void {
    if (item.videoHash && this.hashClaims.get(item.videoHash)?.owner === item) {
      this.hashClaims.delete(item.videoHash)
    }
  }

  private markCancelled(item: BatchItemResult, stageMessage: string, itemStart: number): void {
    // cancelItem() / cancel() already recorded the user-facing reason
    if (item.status !== 'cancelled') {
      item.status = 'cancelled'
      item.message = stageMessage
      item.failureReason = 'Batch execution was aborted by user request.'
    }
    this.releaseHashClaim(item)
    item.durationMs = performance.now() - itemStart
  }

  private async processItem(item: BatchItemResult, signal: AbortSignal): Promise<void> {
    const itemStart = performance.now()
    try {
      if (signal.aborted) {
        this.markCancelled(item, 'Cancelled before starting.', itemStart)
        return
      }

      // Check if item is a standalone JSON proof manifest receipt
      const manifest = await tryParseManifest(item.file)
      if (signal.aborted) {
        this.markCancelled(item, 'Cancelled during manifest parsing.', itemStart)
        return
      }
      if (manifest) {
        item.manifest = manifest
        item.videoHash = manifest.videoHash
        item.metadataHash = manifest.metadataHash
        item.sourceHash = manifest.sourceHash
        item.tier = manifest.tier

        // Verify JSON manifest hashes match
        item.status = 'manifest-valid'
        item.message = `Valid Harpocrates JSON manifest for ${manifest.videoHash.slice(0, 8)}...`

        // Check on-chain record for manifest's video hash
        if (this.config.contractId && manifest.videoHash) {
          try {
            const { getProofByVideoHash } = await import('./stellar')
            const chainProof = await getProofByVideoHash(
              this.config.contractId,
              manifest.videoHash,
              this.config.wallet,
            )
            if (signal.aborted) {
              this.markCancelled(item, 'Cancelled during manifest chain check.', itemStart)
              return
            }
            item.chainProof = chainProof
            if (chainProof) {
              item.chainStatus = chainProof.status === 2 ? 'Revoked' : 'Active'
              if (chainProof.status === 2) {
                item.status = 'revoked'
                item.message = 'Manifest matches revoked on-chain record.'
              }
            }
          } catch {
            if (signal.aborted) {
              this.markCancelled(item, 'Cancelled during manifest chain check.', itemStart)
              return
            }
            // Non-fatal for manifest check
          }
        }

        item.durationMs = performance.now() - itemStart
        return
      }

      // Standard Evidence Video Processing
      item.status = 'hashing'
      item.message = 'Computing local SHA-256 commitment...'
      this.notifyProgress(this.abortController?.signal.aborted ?? false, false)

      const videoHash = await computeChunkedSha256(item.file, signal)
      item.videoHash = videoHash

      if (signal.aborted) {
        this.markCancelled(item, 'Cancelled during hashing.', itemStart)
        return
      }

      // Duplicate Check — deterministic by original inputIndex, not completion order.
      // Loops because a claim owner cancelled mid-verification releases its hash.
      for (;;) {
        const existingClaim = this.hashClaims.get(videoHash)
        if (!existingClaim) {
          const verificationPromise = this.runVerification(item, signal, itemStart)
          this.hashClaims.set(videoHash, {
            owner: item,
            duplicates: [],
            verificationPromise,
          })
          await verificationPromise
          return
        }

        // Await the owner's single verification pass before settling this item.
        await existingClaim.verificationPromise
        if (signal.aborted) {
          this.markCancelled(item, 'Cancelled.', itemStart)
          return
        }
        if (this.hashClaims.get(videoHash) !== existingClaim) {
          continue
        }

        if (this.compareInputOrder(item, existingClaim.owner) < 0) {
          // An item with a later inputIndex hashed first; transfer canonical
          // ownership of its single verification pass to this earlier item.
          const previousOwner = existingClaim.owner
          item.videoHash = previousOwner.videoHash ?? videoHash
          item.metadataHash = previousOwner.metadataHash
          item.sourceHash = previousOwner.sourceHash
          item.tier = previousOwner.tier
          item.chainProof = previousOwner.chainProof
          item.chainStatus = previousOwner.chainStatus
          item.status = previousOwner.status
          item.message = previousOwner.message
          item.events = [...previousOwner.events]
          item.failureReason = previousOwner.failureReason
          item.duplicateOf = null
          item.durationMs = performance.now() - itemStart

          previousOwner.metadataHash = null
          previousOwner.sourceHash = null
          previousOwner.tier = null
          previousOwner.chainProof = null
          previousOwner.chainStatus = null
          previousOwner.events = []
          previousOwner.failureReason = null
          existingClaim.duplicates.push(previousOwner)
          existingClaim.owner = item

          for (const dup of existingClaim.duplicates) {
            dup.status = 'duplicate'
            dup.duplicateOf = item.fileName
            dup.message = `Duplicate file detected (identical hash to ${item.fileName}).`
          }
          return
        }

        this.markAsDuplicate(item, existingClaim.owner, itemStart)
        existingClaim.duplicates.push(item)
        return
      }
    } catch (err) {
      if (signal.aborted) {
        this.markCancelled(item, 'Cancelled.', itemStart)
      } else {
        item.status = 'error'
        item.message = err instanceof Error ? err.message : 'Unknown error.'
        item.failureReason = item.message
        item.durationMs = performance.now() - itemStart
      }
    }
  }

  private async runVerification(
    item: BatchItemResult,
    signal: AbortSignal,
    itemStart: number,
  ): Promise<void> {
    try {
      // Verification Flow
      item.status = 'processing'
      item.message = 'Extracting stego metadata and checking Stellar registry...'
      this.notifyProgress(this.abortController?.signal.aborted ?? false, false)

      const result = await verifyArtifact({
        apiBase: this.config.apiBase,
        contractId: this.config.contractId,
        file: item.file,
        wallet: this.config.wallet,
        videoHash: item.videoHash ?? '',
        signal,
      })

      if (signal.aborted) {
        this.markCancelled(item, 'Cancelled during verification.', itemStart)
        return
      }

      item.status = result.outcome
      item.message = result.message
      item.events = [...result.events]
      item.chainProof = result.chainProof
      if (result.chainProof) {
        item.tier = String(result.chainProof.tier)
        item.metadataHash = result.chainProof.metadataHash
        item.chainStatus = result.chainProof.status === 2 ? 'Revoked' : 'Active'
      }

      if (result.outcome === 'malformed') {
        item.failureReason = 'Embedded Harpocrates stego metadata missing or corrupted.'
      } else if (result.outcome === 'unavailable') {
        item.failureReason = 'Stego extraction backend or Soroban RPC network unavailable.'
      }
    } catch (err) {
      if (signal.aborted || (err instanceof Error && err.message.includes('cancelled'))) {
        if (item.status !== 'cancelled') {
          item.status = 'cancelled'
          item.message = 'Cancelled by user.'
          item.failureReason = 'Batch execution aborted.'
        }
        this.releaseHashClaim(item)
      } else {
        item.status = 'error'
        item.message = err instanceof Error ? err.message : 'Unknown verification failure.'
        item.failureReason = item.message
      }
    } finally {
      item.durationMs = performance.now() - itemStart
    }
  }

  private compareInputOrder(a: BatchItemResult, b: BatchItemResult): number {
    const aIdx = typeof a.inputIndex === 'number' && Number.isFinite(a.inputIndex) ? a.inputIndex : Number.MAX_SAFE_INTEGER
    const bIdx = typeof b.inputIndex === 'number' && Number.isFinite(b.inputIndex) ? b.inputIndex : Number.MAX_SAFE_INTEGER
    if (aIdx !== bIdx) return aIdx - bIdx
    return this.items.indexOf(a) - this.items.indexOf(b)
  }

  private markAsDuplicate(item: BatchItemResult, originalItem: BatchItemResult, itemStart: number): void {
    item.status = 'duplicate'
    item.duplicateOf = originalItem.fileName
    item.message = `Duplicate file detected (identical hash to ${item.duplicateOf}).`
    item.durationMs = performance.now() - itemStart
  }

  private snapshotItems(): BatchItemResult[] {
    return orderBatchResults(this.items).map((item) => ({
      ...item,
      events: [...item.events],
    }))
  }

  private computeSummary(durationMs: number): BatchSummary {
    const summary: BatchSummary = {
      totalFiles: this.items.length,
      confirmed: 0,
      revoked: 0,
      unconfirmed: 0,
      manifests: 0,
      duplicates: 0,
      errors: 0,
      cancelled: 0,
      verified: 0,
      skipped: 0,
      failed: 0,
      totalBytes: this.items.reduce((acc, item) => acc + item.fileSizeBytes, 0),
      durationMs,
    }

    for (const item of this.items) {
      const category = classifyBatchOutcome(item.status)
      if (category === 'verified') {
        summary.verified++
      } else if (category === 'skipped') {
        summary.skipped++
      } else if (category === 'failed') {
        summary.failed++
      }

      switch (item.status) {
        case 'confirmed':
          summary.confirmed++
          break
        case 'revoked':
          summary.revoked++
          break
        case 'metadata-only':
        case 'database-only':
          summary.unconfirmed++
          break
        case 'manifest-valid':
          summary.manifests++
          break
        case 'duplicate':
          summary.duplicates++
          break
        case 'oversized':
        case 'malformed':
        case 'manifest-invalid':
        case 'error':
          summary.errors++
          break
        case 'cancelled':
          summary.cancelled++
          break
      }
    }

    return summary
  }

  private emitCheckpoint(precomputed?: BatchVerificationCheckpoint): void {
    if (!this.onCheckpointCallback || this.currentFingerprints.length === 0) return
    const snapshot =
      precomputed ??
      createBatchCheckpoint(
        this.currentFingerprints,
        this.items,
        this.config,
        this.checkpointCreatedAt ?? undefined,
      )
    this.onCheckpointCallback(snapshot)
  }

  private notifyProgress(isCancelled: boolean, isDone: boolean): void {
    if (!this.onProgressCallback) return

    const totalFiles = this.items.length
    const completedFiles = this.items.filter(
      (item) => item.status !== 'pending' && item.status !== 'hashing' && item.status !== 'processing',
    ).length
    const activeCount = this.items.filter(
      (item) => item.status === 'hashing' || item.status === 'processing',
    ).length
    const processedBytes = this.items
      .filter((item) => item.status !== 'pending')
      .reduce((acc, item) => acc + item.fileSizeBytes, 0)

    const progress: BatchProgress = {
      totalFiles,
      completedFiles,
      processedBytes,
      totalBytes: this.accumulatedTotalBytes || this.items.reduce((acc, i) => acc + i.fileSizeBytes, 0),
      activeCount,
      isCancelled,
      isDone: isDone || completedFiles === totalFiles,
    }

    this.onProgressCallback(progress, this.snapshotItems())
  }
}
