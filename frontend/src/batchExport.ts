import {
  BATCH_CHECKPOINT_PROTOCOL,
  BATCH_CHECKPOINT_VERSION,
  BatchCheckpointError,
  classifyBatchOutcome,
  isCompletedBatchOutcome,
  orderBatchResults,
  type BatchItemResult,
  type BatchOutcome,
  type BatchPreflightReport,
  type BatchResultCategory,
  type BatchVerificationCheckpoint,
} from './batchVerifier'
import type { ProofManifest } from './proofManifest'

export type ExportPrivacyProfile = 'public' | 'owner-only'

export const DEFAULT_EXPORT_PRIVACY_PROFILE: ExportPrivacyProfile = 'owner-only'

// Identity fields `id`/`sourceItemId` may be caller-supplied input IDs (possibly
// filenames) and `archiveFileName` is derived from `fileName`, so public omits them.
export const PUBLIC_EXPORT_FIELDS = [
  'inputIndex',
  'resultCategory',
  'status',
  'videoHash',
  'metadataHash',
  'sourceHash',
  'tier',
  'chainStatus',
  'fileSizeBytes',
  'durationMs',
] as const

export const OWNER_ONLY_EXPORT_FIELDS = [
  'id',
  'inputIndex',
  'sourceItemId',
  'fileName',
  'archiveFileName',
  'resultCategory',
  'fileSizeBytes',
  'status',
  'videoHash',
  'metadataHash',
  'sourceHash',
  'tier',
  'chainStatus',
  'message',
  'duplicateOf',
  'failureReason',
  'durationMs',
  'issuerNote',
] as const

export type ExportPrivacyProfileDefinition = {
  id: ExportPrivacyProfile
  label: string
  description: string
  fields: readonly string[]
}

export const EXPORT_PRIVACY_PROFILES: Record<ExportPrivacyProfile, ExportPrivacyProfileDefinition> = {
  public: {
    id: 'public',
    label: 'Public (Redacted)',
    description:
      'Shareable verification outcomes and cryptographic commitments only. Excludes raw filenames, filename-derived archive names, caller-supplied input IDs, duplicate filename references, diagnostic messages, failure reasons, and private issuer notes.',
    fields: PUBLIC_EXPORT_FIELDS,
  },
  'owner-only': {
    id: 'owner-only',
    label: 'Owner-Only (Full)',
    description:
      'Complete local audit export including raw filenames, duplicate references, failure diagnostics, and private issuer notes. Intended for owner-controlled storage only.',
    fields: OWNER_ONLY_EXPORT_FIELDS,
  },
}

export function assertValidExportPrivacyProfile(
  profile: string,
): asserts profile is ExportPrivacyProfile {
  if (profile !== 'public' && profile !== 'owner-only') {
    throw new Error(
      `Unsupported export privacy profile "${profile}". Expected "public" or "owner-only".`,
    )
  }
}

export type PublicBatchReportItem = {
  inputIndex: number
  resultCategory: BatchResultCategory
  status: string
  videoHash: string | null
  metadataHash: string | null
  sourceHash: string | null
  tier: string | null
  chainStatus: string | null
  fileSizeBytes: number
  durationMs: number | null
}

export const BATCH_REPORT_PROTOCOL = 'harpocrates-batch-report' as const
export const BATCH_REPORT_VERSION = 1 as const
export const BATCH_COMPARISON_PROTOCOL = 'harpocrates-batch-comparison' as const
export const BATCH_COMPARISON_VERSION = 1 as const

export const DEFAULT_MAX_ARCHIVE_FILENAME_LENGTH = 96
export const MIN_ARCHIVE_FILENAME_LENGTH = 16
export const MAX_ARCHIVE_FILENAME_LENGTH = 255
export const MAX_ARCHIVE_EXTENSION_LENGTH = 16

const WINDOWS_RESERVED_NAME_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/g
const UNSAFE_FILENAME_CHARS_RE = /[^A-Za-z0-9._-]+/g

export type ArchiveFilenameOptions = {
  /** Maximum length of the generated filename (excluding optional directory prefix). Defaults to 96. */
  maxLength?: number
  /** Optional replacement extension (e.g. ".json"). */
  extension?: string
  /** Optional sanitized relative directory prefix (e.g. "receipts"). */
  directory?: string
}

/** {@link sanitizeBatchResults} options: archive filename bounds plus the privacy profile. */
export type BatchExportOptions = ArchiveFilenameOptions & {
  /** Defaults to {@link DEFAULT_EXPORT_PRIVACY_PROFILE} (`owner-only`). */
  profile?: ExportPrivacyProfile
}

export type StatementConflict = {
  identifier: string
  identifierType: 'videoHash' | 'metadataHash' | 'proofId'
  firstFileName: string
  conflictingFileName: string
  reason: string
}

/**
 * Error thrown when a batch export is rejected due to duplicate conflicting
 * statement identifiers across result rows.
 */
export class BatchExportConflictError extends Error {
  readonly conflicts: StatementConflict[]

  constructor(conflicts: StatementConflict[]) {
    const summary = conflicts
      .map(
        (c) =>
          `${c.identifierType} "${c.identifier}" (${c.firstFileName} vs ${c.conflictingFileName}): ${c.reason}`,
      )
      .join('; ')
    super(`Batch export rejected due to conflicting statement identifiers: ${summary}`)
    this.name = 'BatchExportConflictError'
    this.conflicts = conflicts
  }
}

/**
 * Privacy-safe, serializable batch report entry bound to its original selected
 * input identity (`id` and `inputIndex`) without raw `File` handles or media bytes.
 */
export type CleanBatchReportItem = {
  id: string
  inputIndex: number
  sourceItemId: string
  fileName: string
  archiveFileName: string
  fileSizeBytes: number
  status: string
  resultCategory: BatchResultCategory
  videoHash: string | null
  metadataHash: string | null
  sourceHash: string | null
  tier: string | null
  chainStatus: string | null
  message: string
  duplicateOf: string | null
  failureReason: string | null
  durationMs: number | null
  issuerNote?: string | null
}

export type BatchArchiveEntry = {
  sourceItemId: string
  sourceFileName: string
  outputPath: string
  result: CleanBatchReportItem
}

export type BatchArchiveManifest = {
  protocol: 'harpocrates-batch-archive'
  version: 1
  exportedAt: string
  maxFileNameLength: number
  totalEntries: number
  entries: BatchArchiveEntry[]
}

export type BatchResultManifest = {
  protocol: typeof BATCH_REPORT_PROTOCOL
  version: typeof BATCH_REPORT_VERSION
  exportedAt: string
  totalCount: number
  /** Per-category tallies; optional so manifests exported before it still parse. */
  counts?: Record<BatchResultCategory, number>
  results: CleanBatchReportItem[]
}

/** Serialized `exportBatchJSON` report; `public` reports carry redacted rows. */
export type BatchReportExport = Omit<BatchResultManifest, 'results'> & {
  privacyProfile: ExportPrivacyProfile
  results: CleanBatchReportItem[] | PublicBatchReportItem[]
  /** Aggregate preflight counts only; never carries filenames, so it is safe for every profile. */
  preflight?: BatchPreflightSummary
}

export type BatchPreflightSummary = Pick<
  BatchPreflightReport,
  | 'totalFiles'
  | 'totalBytes'
  | 'validCount'
  | 'duplicateCount'
  | 'unsupportedCount'
  | 'oversizedCount'
  | 'canProceed'
  | 'hasIssues'
>

export type TrustContextField =
  | 'chainStatus'
  | 'metadataHash'
  | 'sourceHash'
  | 'status'
  | 'tier'

export type TrustContextSnapshot = {
  status: string
  tier: string | null
  chainStatus: string | null
  metadataHash: string | null
  sourceHash: string | null
}

export type BatchComparisonFileEntry = {
  statementId: string
  fileName: string
  fileSizeBytes: number
  videoHash: string | null
  trustContext: TrustContextSnapshot
}

export type BatchTrustContextChange = {
  statementId: string
  fileName: string
  baselineFileName: string
  videoHash: string | null
  changedFields: TrustContextField[]
  before: TrustContextSnapshot
  after: TrustContextSnapshot
}

export type BatchComparisonSummary = {
  baselineCount: number
  candidateCount: number
  addedCount: number
  removedCount: number
  trustContextChangedCount: number
  unchangedCount: number
}

export type BatchComparisonReport = {
  protocol: typeof BATCH_COMPARISON_PROTOCOL
  version: typeof BATCH_COMPARISON_VERSION
  baseline: {
    protocol: typeof BATCH_REPORT_PROTOCOL
    version: typeof BATCH_REPORT_VERSION
    exportedAt: string
    totalCount: number
  }
  candidate: {
    protocol: typeof BATCH_REPORT_PROTOCOL
    version: typeof BATCH_REPORT_VERSION
    exportedAt: string
    totalCount: number
  }
  summary: BatchComparisonSummary
  trustContextChanges: BatchTrustContextChange[]
  added: BatchComparisonFileEntry[]
  removed: BatchComparisonFileEntry[]
  unchanged: string[]
}

export type ReceiptCollection = {
  protocol: 'harpocrates-receipt-collection'
  version: 1
  exportedAt: string
  totalItems: number
  receipts: ProofManifest[]
}

function resolveMaxArchiveFilenameLength(maxLength?: number): number {
  const resolved = maxLength ?? DEFAULT_MAX_ARCHIVE_FILENAME_LENGTH
  if (
    !Number.isInteger(resolved) ||
    resolved < MIN_ARCHIVE_FILENAME_LENGTH ||
    resolved > MAX_ARCHIVE_FILENAME_LENGTH
  ) {
    throw new RangeError(
      `Archive filename maxLength must be an integer between ${MIN_ARCHIVE_FILENAME_LENGTH} and ${MAX_ARCHIVE_FILENAME_LENGTH}, received ${String(maxLength)}.`,
    )
  }
  return resolved
}

function sanitizeExtension(rawExtension: string): string {
  const cleaned = rawExtension
    .replace(CONTROL_CHARS_RE, '')
    .replace(/[^A-Za-z0-9.]+/g, '')
    .replace(/^\.+/, '')
  if (!cleaned) return ''
  const bounded = cleaned.slice(0, MAX_ARCHIVE_EXTENSION_LENGTH - 1)
  return `.${bounded}`
}

function sanitizeDirectory(directory?: string): string {
  if (!directory) return ''
  const segments = directory
    .replace(CONTROL_CHARS_RE, '')
    .split(/[/\\]+/)
    .map((segment) =>
      segment
        .replace(UNSAFE_FILENAME_CHARS_RE, '_')
        .replace(/_+/g, '_')
        .replace(/^[._]+|[._]+$/g, ''),
    )
    .filter((segment) => segment.length > 0 && segment !== '.' && segment !== '..')
  return segments.join('/')
}

function parseSanitizedNameParts(
  fileName: string,
  overrideExtension?: string,
): { stem: string; extension: string } {
  const stripped = fileName.replace(CONTROL_CHARS_RE, '').trim()
  const pathSegments = stripped
    .split(/[/\\]+/)
    .map((segment) => segment.trim())
    .filter((segment) => segment.length > 0 && segment !== '.' && segment !== '..')

  const baseName = pathSegments.length > 0 ? pathSegments[pathSegments.length - 1] : ''

  let rawStem = baseName
  let extension = ''

  if (overrideExtension !== undefined) {
    extension = sanitizeExtension(overrideExtension)
    const dotIndex = baseName.lastIndexOf('.')
    if (dotIndex > 0) {
      rawStem = baseName.slice(0, dotIndex)
    }
  } else {
    const dotIndex = baseName.lastIndexOf('.')
    if (dotIndex > 0 && dotIndex < baseName.length - 1) {
      const candidateExt = baseName.slice(dotIndex + 1)
      if (/^[A-Za-z0-9]{1,15}$/.test(candidateExt)) {
        rawStem = baseName.slice(0, dotIndex)
        extension = `.${candidateExt}`
      }
    }
  }

  let stem = rawStem
    .replace(UNSAFE_FILENAME_CHARS_RE, '_')
    .replace(/_+/g, '_')
    .replace(/^[._]+|[._]+$/g, '')

  if (!stem) {
    stem = 'item'
  }

  if (WINDOWS_RESERVED_NAME_RE.test(stem)) {
    stem = `item_${stem}`
  }

  return { stem, extension }
}

function buildBoundedFileName(
  stem: string,
  extension: string,
  maxLength: number,
  suffix = '',
): string {
  const maxStemLength = Math.max(1, maxLength - extension.length - suffix.length)
  let boundedStem = stem.slice(0, maxStemLength).replace(/[._]+$/g, '')
  if (!boundedStem) {
    boundedStem = 'item'.slice(0, maxStemLength)
  }
  return `${boundedStem}${suffix}${extension}`
}

/**
 * Normalizes and bounds a single batch archive filename, removing path traversal,
 * control characters, unsafe filesystem characters, and reserved device names.
 */
export function boundArchiveFilename(
  fileName: string,
  options: ArchiveFilenameOptions = {},
): string {
  const maxLength = resolveMaxArchiveFilenameLength(options.maxLength)
  const { stem, extension } = parseSanitizedNameParts(fileName, options.extension)
  const boundedName = buildBoundedFileName(stem, extension, maxLength)
  const dir = sanitizeDirectory(options.directory)
  return dir ? `${dir}/${boundedName}` : boundedName
}

function allocateArchivePaths(
  results: BatchItemResult[],
  options: ArchiveFilenameOptions = {},
): string[] {
  const maxLength = resolveMaxArchiveFilenameLength(options.maxLength)
  const dir = sanitizeDirectory(options.directory)
  const usedPaths = new Set<string>()

  return results.map((item) => {
    const { stem, extension } = parseSanitizedNameParts(item.fileName, options.extension)
    let fileName = buildBoundedFileName(stem, extension, maxLength)
    let outputPath = dir ? `${dir}/${fileName}` : fileName
    let key = outputPath.toLowerCase()

    if (usedPaths.has(key)) {
      let counter = 2
      while (usedPaths.has(key)) {
        const suffix = `-${counter}`
        fileName = buildBoundedFileName(stem, extension, maxLength, suffix)
        outputPath = dir ? `${dir}/${fileName}` : fileName
        key = outputPath.toLowerCase()
        counter += 1
      }
    }

    usedPaths.add(key)
    return outputPath
  })
}

/**
 * Detects contradictory result rows that share a statement identifier
 * (`videoHash`, `metadataHash`, or `manifest.proofId`) with conflicting
 * verification outcomes or claims.
 *
 * Rows marked with `status === 'duplicate'` are excluded from conflict checks
 * because they represent expected duplicate-file detections from batch hashing.
 */
export function detectConflictingStatements(results: BatchItemResult[]): StatementConflict[] {
  const conflicts: StatementConflict[] = []
  const byVideoHash = new Map<string, BatchItemResult>()
  const byMetadataHash = new Map<string, BatchItemResult>()
  const byProofId = new Map<string, BatchItemResult>()

  for (const item of results) {
    if (item.status === 'duplicate') {
      continue
    }

    if (item.videoHash) {
      const existing = byVideoHash.get(item.videoHash)
      if (existing) {
        const diff = describeRowConflict(existing, item)
        if (diff) {
          conflicts.push({
            identifier: item.videoHash,
            identifierType: 'videoHash',
            firstFileName: existing.fileName,
            conflictingFileName: item.fileName,
            reason: diff,
          })
        }
      } else {
        byVideoHash.set(item.videoHash, item)
      }
    }

    if (item.metadataHash) {
      const existing = byMetadataHash.get(item.metadataHash)
      if (existing) {
        const diff = describeRowConflict(existing, item)
        if (diff) {
          conflicts.push({
            identifier: item.metadataHash,
            identifierType: 'metadataHash',
            firstFileName: existing.fileName,
            conflictingFileName: item.fileName,
            reason: diff,
          })
        }
      } else {
        byMetadataHash.set(item.metadataHash, item)
      }
    }

    const proofId = item.manifest?.proofId
    if (proofId) {
      const existing = byProofId.get(proofId)
      if (existing) {
        const diff = describeManifestConflict(existing, item)
        if (diff) {
          conflicts.push({
            identifier: proofId,
            identifierType: 'proofId',
            firstFileName: existing.fileName,
            conflictingFileName: item.fileName,
            reason: diff,
          })
        }
      } else {
        byProofId.set(proofId, item)
      }
    }
  }

  return conflicts
}

function describeRowConflict(a: BatchItemResult, b: BatchItemResult): string | null {
  const diffs: string[] = []
  if (a.status !== b.status) diffs.push(`status (${a.status} vs ${b.status})`)
  if (a.videoHash !== b.videoHash) diffs.push(`videoHash (${a.videoHash} vs ${b.videoHash})`)
  if (a.metadataHash !== b.metadataHash) diffs.push(`metadataHash (${a.metadataHash} vs ${b.metadataHash})`)
  if (a.sourceHash !== b.sourceHash) diffs.push(`sourceHash (${a.sourceHash} vs ${b.sourceHash})`)
  if (a.tier !== b.tier) diffs.push(`tier (${a.tier} vs ${b.tier})`)
  if (a.chainStatus !== b.chainStatus) diffs.push(`chainStatus (${a.chainStatus} vs ${b.chainStatus})`)
  return diffs.length > 0 ? `conflicting ${diffs.join(', ')}` : null
}

function describeManifestConflict(a: BatchItemResult, b: BatchItemResult): string | null {
  const ma = a.manifest
  const mb = b.manifest
  if (!ma || !mb) return null
  const diffs: string[] = []
  if (ma.videoHash !== mb.videoHash) diffs.push(`videoHash (${ma.videoHash} vs ${mb.videoHash})`)
  if (ma.metadataHash !== mb.metadataHash) diffs.push(`metadataHash (${ma.metadataHash} vs ${mb.metadataHash})`)
  if (ma.tier !== mb.tier) diffs.push(`tier (${ma.tier} vs ${mb.tier})`)
  if (ma.contractId !== mb.contractId) diffs.push(`contractId (${ma.contractId} vs ${mb.contractId})`)
  return diffs.length > 0 ? `conflicting manifest ${diffs.join(', ')}` : null
}

/**
 * Validates batch results before serialization, throwing
 * {@link BatchExportConflictError} if any duplicate conflicting statement
 * identifiers are found. Preserves and returns valid unique results.
 */
export function validateBatchExportResults(results: BatchItemResult[]): BatchItemResult[] {
  const conflicts = detectConflictingStatements(results)
  if (conflicts.length > 0) {
    throw new BatchExportConflictError(conflicts)
  }
  return results
}

const TRUST_CONTEXT_FIELDS: readonly TrustContextField[] = [
  'chainStatus',
  'metadataHash',
  'sourceHash',
  'status',
  'tier',
]

function compareCodeUnits(a: string, b: string): number {
  if (a < b) return -1
  if (a > b) return 1
  return 0
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}

function isNullableNumber(value: unknown): value is number | null {
  return value === null || (typeof value === 'number' && Number.isFinite(value))
}

function normalizeNullableHash(value: string | null): string | null {
  return value === null ? null : value.toLowerCase()
}

function extractTrustContext(item: CleanBatchReportItem): TrustContextSnapshot {
  return {
    status: item.status,
    tier: item.tier,
    chainStatus: item.chainStatus,
    metadataHash: normalizeNullableHash(item.metadataHash),
    sourceHash: normalizeNullableHash(item.sourceHash),
  }
}

/**
 * Derives a deterministic statement identity for a batch report item.
 * Hashed items are keyed by their canonical videoHash (with duplicate entries
 * disambiguated by filename), while unhashed items fall back to filename + size.
 */
export function deriveStatementIdentity(item: CleanBatchReportItem): string {
  const normalizedVideoHash = item.videoHash?.trim().toLowerCase() ?? ''
  if (normalizedVideoHash.length > 0) {
    if (item.status === 'duplicate') {
      return `duplicate:${normalizedVideoHash}:${item.fileName}`
    }
    return `video:${normalizedVideoHash}`
  }
  return `file:${item.fileName}:${item.fileSizeBytes}`
}

/**
 * Parses and validates a versioned Harpocrates batch result manifest.
 * Fails closed on malformed JSON, unsupported protocol/version, or invalid items.
 */
export function parseBatchResultManifest(
  input: string | BatchResultManifest,
): BatchResultManifest {
  let raw: unknown
  if (typeof input === 'string') {
    try {
      raw = JSON.parse(input) as unknown
    } catch {
      throw new Error('Invalid batch result manifest: malformed JSON.')
    }
  } else {
    raw = input
  }

  if (!isRecord(raw)) {
    throw new Error('Invalid batch result manifest: expected a JSON object.')
  }

  if (raw.protocol !== BATCH_REPORT_PROTOCOL) {
    throw new Error(
      `Unsupported batch result manifest protocol: expected "${BATCH_REPORT_PROTOCOL}".`,
    )
  }

  if (raw.version !== BATCH_REPORT_VERSION) {
    throw new Error(
      `Unsupported batch result manifest version: expected ${BATCH_REPORT_VERSION}.`,
    )
  }

  if (typeof raw.exportedAt !== 'string' || raw.exportedAt.trim().length === 0) {
    throw new Error('Invalid batch result manifest: missing exportedAt timestamp.')
  }

  if (!Array.isArray(raw.results)) {
    throw new Error('Invalid batch result manifest: results must be an array.')
  }

  if (
    typeof raw.totalCount !== 'number' ||
    !Number.isInteger(raw.totalCount) ||
    raw.totalCount !== raw.results.length
  ) {
    throw new Error(
      'Invalid batch result manifest: totalCount must match results.length.',
    )
  }

  const validatedResults: CleanBatchReportItem[] = raw.results.map((entry, idx) => {
    if (!isRecord(entry)) {
      throw new Error(`Invalid batch result item at index ${idx}: expected an object.`)
    }
    if (typeof entry.fileName !== 'string' || entry.fileName.length === 0) {
      throw new Error(`Invalid batch result item at index ${idx}: missing fileName.`)
    }
    if (
      typeof entry.fileSizeBytes !== 'number' ||
      !Number.isFinite(entry.fileSizeBytes) ||
      entry.fileSizeBytes < 0
    ) {
      throw new Error(`Invalid batch result item at index ${idx}: invalid fileSizeBytes.`)
    }
    if (typeof entry.status !== 'string' || entry.status.length === 0) {
      throw new Error(`Invalid batch result item at index ${idx}: missing status.`)
    }
    if (
      !isNullableString(entry.videoHash) ||
      !isNullableString(entry.metadataHash) ||
      !isNullableString(entry.sourceHash) ||
      !isNullableString(entry.tier) ||
      !isNullableString(entry.chainStatus) ||
      typeof entry.message !== 'string' ||
      !isNullableString(entry.duplicateOf) ||
      !isNullableString(entry.failureReason) ||
      !isNullableNumber(entry.durationMs)
    ) {
      throw new Error(`Invalid batch result item at index ${idx}: invalid field types.`)
    }
    // Identity fields (#1487/#1492) are optional so manifests exported before them still parse.
    if (
      (entry.id !== undefined && typeof entry.id !== 'string') ||
      (entry.sourceItemId !== undefined && typeof entry.sourceItemId !== 'string') ||
      (entry.archiveFileName !== undefined && typeof entry.archiveFileName !== 'string') ||
      (entry.inputIndex !== undefined &&
        (typeof entry.inputIndex !== 'number' || !Number.isInteger(entry.inputIndex) || entry.inputIndex < 0))
    ) {
      throw new Error(`Invalid batch result item at index ${idx}: invalid identity fields.`)
    }
    const id = typeof entry.id === 'string' ? entry.id : ''

    return {
      id,
      inputIndex: typeof entry.inputIndex === 'number' ? entry.inputIndex : idx,
      sourceItemId: typeof entry.sourceItemId === 'string' ? entry.sourceItemId : id,
      archiveFileName: typeof entry.archiveFileName === 'string' ? entry.archiveFileName : entry.fileName,
      fileName: entry.fileName,
      fileSizeBytes: entry.fileSizeBytes,
      status: entry.status,
      // Always derived from status so a tampered category cannot misreport results.
      resultCategory: categoryForStatus(entry.status),
      videoHash: entry.videoHash,
      metadataHash: entry.metadataHash,
      sourceHash: entry.sourceHash,
      tier: entry.tier,
      chainStatus: entry.chainStatus,
      message: entry.message,
      duplicateOf: entry.duplicateOf,
      failureReason: entry.failureReason,
      durationMs: entry.durationMs,
    }
  })

  return {
    protocol: BATCH_REPORT_PROTOCOL,
    version: BATCH_REPORT_VERSION,
    exportedAt: raw.exportedAt,
    totalCount: validatedResults.length,
    results: validatedResults,
  }
}

function indexManifestByStatement(
  manifest: BatchResultManifest,
  label: 'baseline' | 'candidate',
): Map<string, CleanBatchReportItem> {
  const indexed = new Map<string, CleanBatchReportItem>()
  for (const item of manifest.results) {
    const statementId = deriveStatementIdentity(item)
    if (indexed.has(statementId)) {
      throw new Error(
        `Duplicate statement identity in ${label} manifest: "${statementId}".`,
      )
    }
    indexed.set(statementId, item)
  }
  return indexed
}

/**
 * Deterministically compares two versioned batch result manifests by statement identity,
 * separating trust-context changes from added or removed files.
 */
export function compareBatchManifests(
  baselineInput: string | BatchResultManifest,
  candidateInput: string | BatchResultManifest,
): BatchComparisonReport {
  const baseline = parseBatchResultManifest(baselineInput)
  const candidate = parseBatchResultManifest(candidateInput)

  const baselineMap = indexManifestByStatement(baseline, 'baseline')
  const candidateMap = indexManifestByStatement(candidate, 'candidate')

  const allStatementIds = Array.from(
    new Set([...baselineMap.keys(), ...candidateMap.keys()]),
  ).sort(compareCodeUnits)

  const trustContextChanges: BatchTrustContextChange[] = []
  const added: BatchComparisonFileEntry[] = []
  const removed: BatchComparisonFileEntry[] = []
  const unchanged: string[] = []

  for (const statementId of allStatementIds) {
    const beforeItem = baselineMap.get(statementId)
    const afterItem = candidateMap.get(statementId)

    if (!beforeItem && afterItem) {
      added.push({
        statementId,
        fileName: afterItem.fileName,
        fileSizeBytes: afterItem.fileSizeBytes,
        videoHash: normalizeNullableHash(afterItem.videoHash),
        trustContext: extractTrustContext(afterItem),
      })
      continue
    }

    if (beforeItem && !afterItem) {
      removed.push({
        statementId,
        fileName: beforeItem.fileName,
        fileSizeBytes: beforeItem.fileSizeBytes,
        videoHash: normalizeNullableHash(beforeItem.videoHash),
        trustContext: extractTrustContext(beforeItem),
      })
      continue
    }

    if (beforeItem && afterItem) {
      const beforeContext = extractTrustContext(beforeItem)
      const afterContext = extractTrustContext(afterItem)

      const changedFields = TRUST_CONTEXT_FIELDS.filter(
        (field) => beforeContext[field] !== afterContext[field],
      )

      if (changedFields.length > 0) {
        trustContextChanges.push({
          statementId,
          fileName: afterItem.fileName,
          baselineFileName: beforeItem.fileName,
          videoHash: normalizeNullableHash(afterItem.videoHash),
          changedFields,
          before: beforeContext,
          after: afterContext,
        })
      } else {
        unchanged.push(statementId)
      }
    }
  }

  return {
    protocol: BATCH_COMPARISON_PROTOCOL,
    version: BATCH_COMPARISON_VERSION,
    baseline: {
      protocol: baseline.protocol,
      version: baseline.version,
      exportedAt: baseline.exportedAt,
      totalCount: baseline.totalCount,
    },
    candidate: {
      protocol: candidate.protocol,
      version: candidate.version,
      exportedAt: candidate.exportedAt,
      totalCount: candidate.totalCount,
    },
    summary: {
      baselineCount: baseline.totalCount,
      candidateCount: candidate.totalCount,
      addedCount: added.length,
      removedCount: removed.length,
      trustContextChangedCount: trustContextChanges.length,
      unchangedCount: unchanged.length,
    },
    trustContextChanges,
    added,
    removed,
    unchanged,
  }
}

/**
 * Exports a deterministic, privacy-safe JSON comparison report between two
 * versioned batch result manifests.
 */
export function exportBatchComparisonJSON(
  baselineInput: string | BatchResultManifest,
  candidateInput: string | BatchResultManifest,
): string {
  const report = compareBatchManifests(baselineInput, candidateInput)
  return JSON.stringify(report, null, 2)
}

/**
 * Strips raw File handles and sensitive memory states, returning a clean,
 * privacy-safe serializable representation of batch verification results
 * ordered by original selected `inputIndex` (never by completion order), with
 * bounded, collision-safe deterministic archive filenames, shaped according to
 * the selected privacy profile (`options.profile`, default `owner-only`).
 */
export function sanitizeBatchResults(
  results: BatchItemResult[],
  options: BatchExportOptions & { profile: 'public' },
): PublicBatchReportItem[]
export function sanitizeBatchResults(
  results: BatchItemResult[],
  options?: ArchiveFilenameOptions & { profile?: 'owner-only' },
): CleanBatchReportItem[]
export function sanitizeBatchResults(
  results: BatchItemResult[],
  options: BatchExportOptions,
): PublicBatchReportItem[] | CleanBatchReportItem[]
export function sanitizeBatchResults(
  results: BatchItemResult[],
  options: BatchExportOptions = {},
): PublicBatchReportItem[] | CleanBatchReportItem[] {
  if (!options || typeof options !== 'object') {
    throw new TypeError('sanitizeBatchResults options must be an object, e.g. { profile: "public" }.')
  }
  const profile = options.profile ?? DEFAULT_EXPORT_PRIVACY_PROFILE
  assertValidExportPrivacyProfile(profile)

  const ordered = orderBatchResults(results)
  // Allocated for every profile so archive option validation is never skipped.
  const archivePaths = allocateArchivePaths(ordered, options)
  const inputIndexOf = (item: BatchItemResult, idx: number): number =>
    typeof item.inputIndex === 'number' && Number.isFinite(item.inputIndex) ? item.inputIndex : idx

  if (profile === 'public') {
    return ordered.map((item, idx) => ({
      inputIndex: inputIndexOf(item, idx),
      resultCategory: classifyBatchOutcome(item.status),
      status: item.status,
      videoHash: item.videoHash,
      metadataHash: item.metadataHash,
      sourceHash: item.sourceHash,
      tier: item.tier,
      chainStatus: item.chainStatus,
      fileSizeBytes: item.fileSizeBytes,
      durationMs: item.durationMs !== null ? Math.round(item.durationMs) : null,
    }))
  }

  return ordered.map((item, idx) => ({
    id: item.id,
    inputIndex: inputIndexOf(item, idx),
    sourceItemId: item.id,
    fileName: item.fileName,
    archiveFileName: archivePaths[idx],
    fileSizeBytes: item.fileSizeBytes,
    status: item.status,
    resultCategory: classifyBatchOutcome(item.status),
    videoHash: item.videoHash,
    metadataHash: item.metadataHash,
    sourceHash: item.sourceHash,
    tier: item.tier,
    chainStatus: item.chainStatus,
    message: item.message,
    duplicateOf: item.duplicateOf,
    failureReason: item.failureReason,
    durationMs: item.durationMs !== null ? Math.round(item.durationMs) : null,
    ...(item.issuerNote !== undefined ? { issuerNote: item.issuerNote } : {}),
  }))
}

/**
 * Builds collision-safe archive entries preserving the 1:1 association between
 * every exported result, its bounded output path, and its source batch item.
 */
export function buildBatchArchiveEntries(
  results: BatchItemResult[],
  options: ArchiveFilenameOptions = {},
): BatchArchiveEntry[] {
  // Order once so each sanitized row stays paired with its source item.
  const ordered = orderBatchResults(results)
  // Archive entries are filename-based by design, so they are always owner-only.
  const sanitized = sanitizeBatchResults(ordered, { ...options, profile: 'owner-only' })
  return sanitized.map((result, index) => ({
    sourceItemId: ordered[index].id,
    sourceFileName: ordered[index].fileName,
    outputPath: result.archiveFileName,
    result,
  }))
}

/**
 * Exports a deterministic JSON archive manifest mapping every source batch item
 * to its bounded, collision-safe output path and sanitized verification result.
 */
export function exportBatchArchiveManifest(
  results: BatchItemResult[],
  options: ArchiveFilenameOptions = {},
): string {
  const maxFileNameLength = resolveMaxArchiveFilenameLength(options.maxLength)
  const entries = buildBatchArchiveEntries(results, options)
  const manifest: BatchArchiveManifest = {
    protocol: 'harpocrates-batch-archive',
    version: 1,
    exportedAt: new Date().toISOString(),
    maxFileNameLength,
    totalEntries: entries.length,
    entries,
  }
  return JSON.stringify(manifest, null, 2)
}

/**
 * Export privacy-safe, machine-readable JSON representation of batch results
 * in stable original input order.
 * Preserves exact raw field values without spreadsheet-formula escaping.
 * Throws {@link BatchExportConflictError} if duplicate conflicting statement
 * identifiers are detected.
 */
export function exportBatchJSON(
  results: BatchItemResult[],
  profile: ExportPrivacyProfile = DEFAULT_EXPORT_PRIVACY_PROFILE,
  preflight?: BatchPreflightReport | null,
): string {
  assertValidExportPrivacyProfile(profile)
  const validated = validateBatchExportResults(results)
  const clean = sanitizeBatchResults(validated, { profile })
  const counts: Record<BatchResultCategory, number> = {
    verified: 0,
    skipped: 0,
    cancelled: 0,
    failed: 0,
    'in-progress': 0,
  }
  for (const item of clean) {
    counts[item.resultCategory]++
  }
  const report: BatchReportExport = {
    protocol: BATCH_REPORT_PROTOCOL,
    version: BATCH_REPORT_VERSION,
    privacyProfile: profile,
    exportedAt: new Date().toISOString(),
    totalCount: clean.length,
    counts,
    results: clean,
  }
  if (preflight) {
    report.preflight = {
      totalFiles: preflight.totalFiles,
      totalBytes: preflight.totalBytes,
      validCount: preflight.validCount,
      duplicateCount: preflight.duplicateCount,
      unsupportedCount: preflight.unsupportedCount,
      oversizedCount: preflight.oversizedCount,
      canProceed: preflight.canProceed,
      hasIssues: preflight.hasIssues,
    }
  }
  return JSON.stringify(report, null, 2)
}

/**
 * Export a preflight report as JSON. The owner-only profile keeps filenames and
 * reasons; the public profile keeps only input indexes, sizes and non-filename
 * details, since reasons and `duplicateOf` embed raw filenames.
 */
export function exportPreflightReportJSON(
  report: BatchPreflightReport,
  profile: ExportPrivacyProfile = DEFAULT_EXPORT_PRIVACY_PROFILE,
): string {
  assertValidExportPrivacyProfile(profile)
  const isPublic = profile === 'public'
  const exportData = {
    protocol: 'harpocrates-preflight-report',
    version: 1,
    privacyProfile: profile,
    exportedAt: report.completedAt || new Date().toISOString(),
    totalFiles: report.totalFiles,
    totalBytes: report.totalBytes,
    validCount: report.validCount,
    duplicateCount: report.duplicateCount,
    unsupportedCount: report.unsupportedCount,
    oversizedCount: report.oversizedCount,
    canProceed: report.canProceed,
    hasIssues: report.hasIssues,
    duplicates: isPublic
      ? report.duplicates.map(({ index, fileSizeBytes }) => ({ index, fileSizeBytes }))
      : report.duplicates,
    unsupported: isPublic
      ? report.unsupported.map(({ index, fileSizeBytes, mimeType }) => ({ index, fileSizeBytes, mimeType }))
      : report.unsupported,
    oversized: isPublic
      ? report.oversized.map(({ index, fileSizeBytes, maxAllowedBytes }) => ({ index, fileSizeBytes, maxAllowedBytes }))
      : report.oversized,
  }
  return JSON.stringify(exportData, null, 2)
}

/**
 * Export preflight issues as CSV with formula-injection escaping on every text
 * column. The public profile omits the filename-bearing columns.
 */
export function exportPreflightReportCSV(
  report: BatchPreflightReport,
  profile: ExportPrivacyProfile = DEFAULT_EXPORT_PRIVACY_PROFILE,
): string {
  assertValidExportPrivacyProfile(profile)
  const issues = [
    ...report.duplicates.map((item) => ({
      category: 'Duplicate Input',
      item,
      details: `Duplicate of ${item.duplicateOf}`,
      publicDetails: '',
    })),
    ...report.unsupported.map((item) => ({
      category: 'Unsupported Format',
      item,
      details: `Type: ${item.mimeType || 'unknown'} | Ext: ${item.extension || 'none'}`,
      publicDetails: `Type: ${item.mimeType || 'unknown'}`,
    })),
    ...report.oversized.map((item) => ({
      category: 'Oversized',
      item,
      details: `Limit: ${item.maxAllowedBytes} bytes`,
      publicDetails: `Limit: ${item.maxAllowedBytes} bytes`,
    })),
  ]

  if (profile === 'public') {
    const headers = ['Category', 'Size (Bytes)', 'Details', 'Input Index']
    const rows = issues.map(({ category, item, publicDetails }) => [
      escapeCSV(category),
      String(item.fileSizeBytes),
      escapeCSV(publicDetails),
      String(item.index),
    ])
    return [headers.join(','), ...rows.map((r) => r.join(','))].join('\n')
  }

  const headers = ['Category', 'File Name', 'Size (Bytes)', 'Details', 'Reason', 'Input Index']
  const rows = issues.map(({ category, item, details }) => [
    escapeCSV(category),
    escapeCSV(item.fileName),
    String(item.fileSizeBytes),
    escapeCSV(details),
    escapeCSV(item.reason),
    String(item.index),
  ])
  return [headers.join(','), ...rows.map((r) => r.join(','))].join('\n')
}

/**
 * Export privacy-safe, human-oriented CSV representation of batch results in
 * stable original input order, with `Result Category`, `Input Index`, and `Input ID` columns appended.
 * Neutralizes leading spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`)
 * with a leading apostrophe (`'`) while retaining exact digest and numeric fields.
 * For machine-readable consumption with unescaped field values, use `exportBatchJSON`.
 * Throws {@link BatchExportConflictError} if duplicate conflicting statement
 * identifiers are detected.
 */
export function exportBatchCSV(
  results: BatchItemResult[],
  profile: ExportPrivacyProfile = DEFAULT_EXPORT_PRIVACY_PROFILE,
): string {
  assertValidExportPrivacyProfile(profile)
  const validated = validateBatchExportResults(results)

  if (profile === 'public') {
    const clean = sanitizeBatchResults(validated, { profile: 'public' })
    const headers = [
      'Status',
      'Video Hash',
      'Metadata Hash',
      'Source Hash',
      'Tier',
      'Chain Status',
      'Size (Bytes)',
      'Duration (ms)',
      'Result Category',
      'Input Index',
    ]

    const rows = clean.map((item) => [
      escapeCSV(item.status),
      escapeCSV(item.videoHash ?? ''),
      escapeCSV(item.metadataHash ?? ''),
      escapeCSV(item.sourceHash ?? ''),
      escapeCSV(item.tier ?? ''),
      escapeCSV(item.chainStatus ?? ''),
      String(item.fileSizeBytes),
      item.durationMs !== null ? String(item.durationMs) : '',
      escapeCSV(item.resultCategory),
      String(item.inputIndex),
    ])

    return [headers.join(','), ...rows.map((r) => r.join(','))].join('\n')
  }

  const clean = sanitizeBatchResults(validated, { profile: 'owner-only' })
  const headers = [
    'File Name',
    'Size (Bytes)',
    'Status',
    'Video Hash',
    'Metadata Hash',
    'Source Hash',
    'Tier',
    'Chain Status',
    'Message',
    'Duplicate Of',
    'Failure Reason',
    'Duration (ms)',
    'Issuer Note',
    'Result Category',
    'Input Index',
    'Input ID',
  ]

  const rows = clean.map((item) => [
    escapeCSV(item.fileName),
    String(item.fileSizeBytes),
    escapeCSV(item.status),
    escapeCSV(item.videoHash ?? ''),
    escapeCSV(item.metadataHash ?? ''),
    escapeCSV(item.sourceHash ?? ''),
    escapeCSV(item.tier ?? ''),
    escapeCSV(item.chainStatus ?? ''),
    escapeCSV(item.message),
    escapeCSV(item.duplicateOf ?? ''),
    escapeCSV(item.failureReason ?? ''),
    item.durationMs !== null ? String(item.durationMs) : '',
    escapeCSV(item.issuerNote ?? ''),
    escapeCSV(item.resultCategory),
    String(item.inputIndex),
    escapeCSV(item.id),
  ])

  return [headers.join(','), ...rows.map((r) => r.join(','))].join('\n')
}

/**
 * Export standalone collection of valid ProofManifest receipts from the batch
 * in stable original input order.
 * Throws {@link BatchExportConflictError} if duplicate conflicting statement
 * identifiers are detected.
 */
export function exportReceiptCollection(results: BatchItemResult[]): string {
  const validated = validateBatchExportResults(results)
  const manifests: ProofManifest[] = []

  for (const item of orderBatchResults(validated)) {
    if (item.manifest) {
      manifests.push(item.manifest)
    } else if (item.status === 'confirmed' && item.videoHash && item.metadataHash && item.tier) {
      manifests.push({
        protocol: 'harpocrates',
        version: 1,
        proofId: item.chainProof?.metadataHash ?? item.videoHash,
        tier: (item.tier as 'silent' | 'source' | 'seal') || 'source',
        network: 'testnet',
        contractId: item.chainProof?.issuer ?? '',
        transactionRef: item.events[0]?.tx_hash ?? '',
        videoHash: item.videoHash,
        metadataHash: item.metadataHash,
        sourceHash: item.sourceHash ?? item.videoHash,
        timestamp: new Date().toISOString(),
        verifierScope: '0',
        epoch: 0,
      })
    }
  }

  const collection: ReceiptCollection = {
    protocol: 'harpocrates-receipt-collection',
    version: 1,
    exportedAt: new Date().toISOString(),
    totalItems: manifests.length,
    receipts: manifests,
  }

  return JSON.stringify(collection, null, 2)
}

/**
 * Serializes a batch verification checkpoint to privacy-safe JSON,
 * persisting only nonsecret file fingerprints, policy/network context,
 * and completed results.
 */
export function exportBatchCheckpoint(checkpoint: BatchVerificationCheckpoint): string {
  const sanitized: BatchVerificationCheckpoint = {
    protocol: BATCH_CHECKPOINT_PROTOCOL,
    version: BATCH_CHECKPOINT_VERSION,
    createdAt: checkpoint.createdAt,
    updatedAt: checkpoint.updatedAt,
    policy: {
      maxFileSizeBytes: checkpoint.policy.maxFileSizeBytes,
      maxTotalSizeBytes: checkpoint.policy.maxTotalSizeBytes,
    },
    networkContext: {
      apiBase: checkpoint.networkContext.apiBase,
      contractId: checkpoint.networkContext.contractId,
      network: checkpoint.networkContext.network,
    },
    files: checkpoint.files.map((f) => ({
      index: f.index,
      inputIndex: f.inputIndex,
      inputId: f.inputId,
      fileName: f.fileName,
      fileSizeBytes: f.fileSizeBytes,
      lastModified: f.lastModified,
      mimeType: f.mimeType,
      sampleHash: f.sampleHash,
    })),
    completed: checkpoint.completed
      .filter((item) => isCompletedBatchOutcome(item.status))
      .map((item) => ({
        index: item.index,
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
      })),
  }

  return JSON.stringify(sanitized, null, 2)
}

/**
 * Parses and structurally validates a serialized batch verification checkpoint.
 * Fails closed with BatchCheckpointError on malformed or unsupported payloads.
 */
export function parseBatchCheckpoint(raw: string): BatchVerificationCheckpoint {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new BatchCheckpointError('invalid-format', 'Checkpoint JSON is malformed.')
  }

  if (!parsed || typeof parsed !== 'object') {
    throw new BatchCheckpointError('invalid-format', 'Checkpoint must be a JSON object.')
  }

  const cp = parsed as Partial<BatchVerificationCheckpoint>
  if (cp.protocol !== BATCH_CHECKPOINT_PROTOCOL || cp.version !== BATCH_CHECKPOINT_VERSION) {
    throw new BatchCheckpointError('invalid-format', 'Unsupported checkpoint protocol or version.')
  }

  if (
    typeof cp.createdAt !== 'string' ||
    typeof cp.updatedAt !== 'string' ||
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
    throw new BatchCheckpointError('invalid-format', 'Checkpoint is missing required fields.')
  }

  for (const f of cp.files) {
    if (
      !f ||
      typeof f.index !== 'number' ||
      typeof f.inputIndex !== 'number' ||
      !(f.inputId === null || typeof f.inputId === 'string') ||
      typeof f.fileName !== 'string' ||
      typeof f.fileSizeBytes !== 'number' ||
      typeof f.lastModified !== 'number' ||
      typeof f.mimeType !== 'string' ||
      typeof f.sampleHash !== 'string'
    ) {
      throw new BatchCheckpointError('invalid-format', 'Checkpoint contains an invalid file fingerprint.')
    }
  }

  for (const item of cp.completed) {
    if (
      !item ||
      typeof item.index !== 'number' ||
      typeof item.fileName !== 'string' ||
      typeof item.fileSizeBytes !== 'number' ||
      typeof item.status !== 'string' ||
      !isCompletedBatchOutcome(item.status as BatchOutcome)
    ) {
      throw new BatchCheckpointError(
        'invalid-format',
        'Checkpoint contains an invalid or non-completed result entry.',
      )
    }
  }

  return cp as BatchVerificationCheckpoint
}

const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/

const KNOWN_BATCH_OUTCOMES: ReadonlySet<string> = new Set<BatchOutcome>([
  'pending',
  'hashing',
  'processing',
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
  'cancelled',
])

/** Maps a parsed status string to its category; unknown statuses count as failed. */
function categoryForStatus(status: string): BatchResultCategory {
  return KNOWN_BATCH_OUTCOMES.has(status) ? classifyBatchOutcome(status as BatchOutcome) : 'failed'
}

function escapeCSV(val: string): string {
  if (!val) return '""'
  const neutralized = FORMULA_PREFIX_RE.test(val) ? `'${val}` : val
  const needsQuotes =
    neutralized.includes(',') ||
    neutralized.includes('"') ||
    neutralized.includes('\n') ||
    neutralized.includes('\r')
  const escaped = neutralized.replace(/"/g, '""')
  return needsQuotes ? `"${escaped}"` : escaped
}
