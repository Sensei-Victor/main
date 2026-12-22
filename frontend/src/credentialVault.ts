import type { SeedPair } from './seedVault'
import {
  VaultStorageError,
  classifyErrorCode,
  createIsolatedStateContainer,
  createSafeStorage,
  addCrossTabStorageListener,
  type SafeStorageLike,
  type VaultErrorCode,
} from './safeStorage'

export { VaultStorageError }

export const VAULT_STORAGE_KEY = 'harpocrates:credential-vault'
export const VAULT_BACKUP_STORAGE_KEY = 'harpocrates:credential-vault:backup'
export const VAULT_VERSION_V1 = 1
export const VAULT_VERSION = 2
const VAULT_KDF_VERSION = 'pbkdf2-sha256-v1' as const
const V2_KDF = 'PBKDF2-SHA256' as const
const V2_CIPHER = 'AES-GCM-256' as const
const PBKDF2_ITERATIONS = 600000
const PBKDF2_HASH = 'SHA-256' as const
const SALT_BYTES = 16
const AES_KEY_LENGTH_BITS = 256
const AES_IV_BYTES = 12
const AES_GCM_TAG_BYTES = 16
const DEFAULT_TIMEOUT_MS = 15 * 60 * 1000 // 15 minutes
const HEX_PATTERN = /^[0-9a-fA-F]+$/
const V2_AAD_TEXT = 'harpocrates:credential-vault:v2|PBKDF2-SHA256|AES-GCM-256'

export interface VaultKdfDescriptor {
  readonly id: typeof VAULT_KDF_VERSION
  readonly algorithm: 'PBKDF2'
  readonly hash: typeof PBKDF2_HASH
  readonly iterations: typeof PBKDF2_ITERATIONS
  readonly saltBytes: typeof SALT_BYTES
}

export interface VaultCipherDescriptor {
  readonly algorithm: 'AES-GCM'
  readonly keyLengthBits: typeof AES_KEY_LENGTH_BITS
  readonly ivBytes: typeof AES_IV_BYTES
}

/**
 * Machine-readable compatibility descriptor for the client-side credential vault format.
 * Documents supported envelope versions, key-derivation parameters, cipher parameters,
 * and field encoding so callers and auditors can inspect compatibility without secrets.
 */
export interface VaultFormatCompatibilityDescriptor {
  readonly storageKey: string
  readonly backupStorageKey: string
  readonly currentEnvelopeVersion: typeof VAULT_VERSION
  readonly supportedEnvelopeVersions: readonly [typeof VAULT_VERSION_V1, typeof VAULT_VERSION]
  readonly currentKdfVersion: typeof VAULT_KDF_VERSION
  readonly supportedKdfVersions: readonly [typeof VAULT_KDF_VERSION]
  readonly kdf: VaultKdfDescriptor
  readonly cipher: VaultCipherDescriptor
  readonly encoding: 'hex'
}

export const VAULT_FORMAT_COMPATIBILITY: VaultFormatCompatibilityDescriptor = Object.freeze({
  storageKey: VAULT_STORAGE_KEY,
  backupStorageKey: VAULT_BACKUP_STORAGE_KEY,
  currentEnvelopeVersion: VAULT_VERSION,
  supportedEnvelopeVersions: Object.freeze([VAULT_VERSION_V1, VAULT_VERSION] as const),
  currentKdfVersion: VAULT_KDF_VERSION,
  supportedKdfVersions: Object.freeze([VAULT_KDF_VERSION] as const),
  kdf: Object.freeze({
    id: VAULT_KDF_VERSION,
    algorithm: 'PBKDF2',
    hash: PBKDF2_HASH,
    iterations: PBKDF2_ITERATIONS,
    saltBytes: SALT_BYTES,
  }),
  cipher: Object.freeze({
    algorithm: 'AES-GCM',
    keyLengthBits: AES_KEY_LENGTH_BITS,
    ivBytes: AES_IV_BYTES,
  }),
  encoding: 'hex',
})

/** Return the public machine-readable vault format compatibility descriptor. */
export function getVaultFormatCompatibility(): VaultFormatCompatibilityDescriptor {
  return VAULT_FORMAT_COMPATIBILITY
}

const MIN_CIPHERTEXT_HEX_LENGTH = AES_GCM_TAG_BYTES * 2

/**
 * Maximum serialized UTF-8 byte size accepted for an encrypted vault envelope.
 * Rejects oversized payloads before JSON parsing, hex decoding, or PBKDF2 key derivation.
 */
export const MAX_VAULT_ENVELOPE_BYTES = 16 * 1024 // 16 KiB

/**
 * Maximum decoded ciphertext size in bytes for a vault envelope.
 * Checked against the hex length before decoding ciphertext or deriving keys.
 */
export const MAX_VAULT_CIPHERTEXT_BYTES = 4 * 1024 // 4 KiB
const MAX_CIPHERTEXT_HEX_LENGTH = MAX_VAULT_CIPHERTEXT_BYTES * 2

export interface VaultEnvelopeV1 {
  v: 1
  salt: string // hex
  iv: string // hex
  ct: string // hex (ciphertext)
}

export interface VaultEnvelopeV2 {
  v: 2
  kdf: typeof V2_KDF
  iterations: number
  cipher: typeof V2_CIPHER
  salt: string // hex
  iv: string // hex
  ct: string // hex (ciphertext)
}

export type VaultEnvelope = VaultEnvelopeV1 | VaultEnvelopeV2

export type VaultStatus = 'locked' | 'unlocked' | 'stale'

export type StaleReason = 'envelope-updated' | 'envelope-removed' | 'envelope-corrupted'

export type RecoveryAction = 'reload' | 'overwrite' | 'discard'

export interface PreservedActiveWork {
  readonly seeds: SeedPair
  readonly capturedAt: number
  readonly staleReason: StaleReason
  readonly customData?: unknown
}

export type VaultEvent =
  | { type: 'stale'; reason: StaleReason; preservedWork: PreservedActiveWork }
  | { type: 'recovered'; action: RecoveryAction }
  | { type: 'locked' }
  | { type: 'unlocked' }

export type VaultEventListener = (event: VaultEvent) => void

export interface RecoveryOptions {
  password?: string
}

export interface VaultMigrationResult {
  migrated: boolean
  fromVersion: number
  toVersion: number
}

export type VaultStorage = SafeStorageLike

export interface CredentialVaultOptions {
  inactivityTimeoutMs?: number
  storage?: SafeStorageLike
}

export interface VaultMigrateOptions {
  verifyEnvelope?: (
    serialized: string,
    password: string,
    expectedSeeds: SeedPair
  ) => Promise<void>
}

class VaultDecryptionError extends Error {
  constructor(message = 'Unable to decrypt credential vault') {
    super(message)
    this.name = 'VaultDecryptionError'
  }
}

export class VaultValidationError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'VaultValidationError'
  }
}

export class VaultMigrationError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'VaultMigrationError'
  }
}

export class VaultEnvelopeSizeError extends Error {
  readonly actualBytes: number
  readonly maxBytes: number

  constructor(message: string, actualBytes: number, maxBytes: number) {
    super(message)
    this.name = 'VaultEnvelopeSizeError'
    this.actualBytes = actualBytes
    this.maxBytes = maxBytes
  }
}

function assertHexField(value: unknown, fieldName: string, expectedBytes?: number): string {
  if (typeof value !== 'string' || value.length === 0 || value.length % 2 !== 0 || !HEX_PATTERN.test(value)) {
    throw new Error(`Unsupported vault parameter: ${fieldName} must be a non-empty hex string`)
  }
  if (expectedBytes !== undefined && value.length !== expectedBytes * 2) {
    throw new Error(
      `Unsupported vault parameter: ${fieldName} must be ${expectedBytes} bytes (${expectedBytes * 2} hex chars)`
    )
  }
  return value
}

function assertCiphertextSize(value: unknown): void {
  if (typeof value === 'string' && value.length > MAX_CIPHERTEXT_HEX_LENGTH) {
    const actualCiphertextBytes = Math.ceil(value.length / 2)
    throw new VaultEnvelopeSizeError(
      `Vault ciphertext exceeds maximum size of ${MAX_VAULT_CIPHERTEXT_BYTES} bytes (got ${actualCiphertextBytes} bytes)`,
      actualCiphertextBytes,
      MAX_VAULT_CIPHERTEXT_BYTES
    )
  }
}

function assertCiphertext(value: unknown): string {
  assertCiphertextSize(value)
  const ct = assertHexField(value, 'ct')
  if (ct.length < MIN_CIPHERTEXT_HEX_LENGTH) {
    throw new Error('Vault corrupted: invalid ciphertext encoding')
  }
  return ct
}

/** Legacy v1 envelopes may carry explicit parameters; each must equal the only supported value. */
function assertV1ParameterOverrides(record: Record<string, unknown>): void {
  if (
    record.kdf !== undefined &&
    (typeof record.kdf !== 'string' ||
      !(VAULT_FORMAT_COMPATIBILITY.supportedKdfVersions as readonly string[]).includes(record.kdf))
  ) {
    throw new Error(`Unsupported vault parameter: kdf "${String(record.kdf)}"`)
  }
  if (record.cipher !== undefined && record.cipher !== VAULT_FORMAT_COMPATIBILITY.cipher.algorithm) {
    throw new Error(`Unsupported vault parameter: cipher "${String(record.cipher)}"`)
  }
  if (record.iterations !== undefined && record.iterations !== VAULT_FORMAT_COMPATIBILITY.kdf.iterations) {
    throw new Error(`Unsupported vault parameter: iterations "${String(record.iterations)}"`)
  }
  if (record.hash !== undefined && record.hash !== VAULT_FORMAT_COMPATIBILITY.kdf.hash) {
    throw new Error(`Unsupported vault parameter: hash "${String(record.hash)}"`)
  }
  if (record.keyLengthBits !== undefined && record.keyLengthBits !== VAULT_FORMAT_COMPATIBILITY.cipher.keyLengthBits) {
    throw new Error(`Unsupported vault parameter: keyLengthBits "${String(record.keyLengthBits)}"`)
  }
}

/**
 * Validate a parsed vault envelope against `VAULT_FORMAT_COMPATIBILITY`.
 * Fails closed on unsupported envelope versions, invalid required parameters,
 * incompatible KDF/cipher parameters, or oversized ciphertext (checked before
 * any hex decoding or key derivation).
 *
 * Checks run in a fixed fail-closed order: version, parameter overrides,
 * ciphertext size, then salt/iv/ct encoding.
 */
export function validateVaultEnvelope(candidate: unknown): VaultEnvelope {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    throw new Error('Vault corrupted: envelope must be an object')
  }

  const record = candidate as Record<string, unknown>

  if (
    typeof record.v !== 'number' ||
    !(VAULT_FORMAT_COMPATIBILITY.supportedEnvelopeVersions as readonly number[]).includes(record.v)
  ) {
    throw new Error(`Unsupported vault version: ${String(record.v)}`)
  }

  if (record.v === VAULT_VERSION_V1) {
    assertV1ParameterOverrides(record)
  } else {
    if (record.kdf !== V2_KDF) {
      throw new Error(`Unsupported vault parameter: kdf "${String(record.kdf)}"`)
    }
    if (record.cipher !== V2_CIPHER) {
      throw new Error(`Unsupported vault parameter: cipher "${String(record.cipher)}"`)
    }
    // Fail closed: a weaker iteration count is never accepted from storage or an import.
    if (record.iterations !== PBKDF2_ITERATIONS) {
      throw new Error(`Unsupported vault parameter: iterations "${String(record.iterations)}"`)
    }
  }

  // Fail closed on ciphertext size before decoding salt/iv hex, so an
  // oversized envelope is rejected before any further field processing.
  assertCiphertextSize(record.ct)
  const salt = assertHexField(record.salt, 'salt', SALT_BYTES)
  const iv = assertHexField(record.iv, 'iv', AES_IV_BYTES)
  const ct = assertCiphertext(record.ct)

  if (record.v === VAULT_VERSION_V1) {
    return { v: VAULT_VERSION_V1, salt, iv, ct }
  }
  return { v: VAULT_VERSION, kdf: V2_KDF, iterations: PBKDF2_ITERATIONS, cipher: V2_CIPHER, salt, iv, ct }
}

function assertVaultEnvelopeSize(serialized: string, maxEnvelopeBytes: number): void {
  // Fast-path lower bound: UTF-8 byte length is always >= UTF-16 code-unit length.
  if (serialized.length > maxEnvelopeBytes) {
    throw new VaultEnvelopeSizeError(
      `Vault envelope exceeds maximum size of ${maxEnvelopeBytes} bytes`,
      serialized.length,
      maxEnvelopeBytes
    )
  }

  const byteLength = new TextEncoder().encode(serialized).byteLength
  if (byteLength > maxEnvelopeBytes) {
    throw new VaultEnvelopeSizeError(
      `Vault envelope exceeds maximum size of ${maxEnvelopeBytes} bytes (got ${byteLength} bytes)`,
      byteLength,
      maxEnvelopeBytes
    )
  }
}

/**
 * Parses and validates a serialized vault envelope, rejecting oversized inputs
 * before JSON parsing, ciphertext decoding, or PBKDF2 key derivation.
 */
export function parseVaultEnvelope(
  serialized: string,
  maxEnvelopeBytes = MAX_VAULT_ENVELOPE_BYTES
): VaultEnvelope {
  if (typeof serialized !== 'string') {
    throw new Error('Vault corrupted: unable to parse envelope')
  }
  assertVaultEnvelopeSize(serialized, maxEnvelopeBytes)

  let parsed: unknown
  try {
    parsed = JSON.parse(serialized)
  } catch {
    throw new Error('Vault corrupted: unable to parse envelope')
  }

  return validateVaultEnvelope(parsed)
}

/** Parse a stored envelope, reporting unparseable storage as a redacted VaultStorageError. */
function parseStoredEnvelope(stored: string, operation: string): VaultEnvelope {
  assertVaultEnvelopeSize(stored, MAX_VAULT_ENVELOPE_BYTES)
  let parsed: unknown
  try {
    parsed = JSON.parse(stored)
  } catch (err) {
    throw new VaultStorageError('VAULT_CORRUPTED', operation, {
      message: 'Vault corrupted: unable to parse envelope',
      cause: err,
    })
  }
  return validateVaultEnvelope(parsed)
}

function bufToHex(buffer: ArrayBuffer): string {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

function hexToBuf(hex: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(Math.ceil(hex.length / 2))
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

function v2AdditionalData(): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(V2_AAD_TEXT) as Uint8Array<ArrayBuffer>
}

function zeroSeeds(seeds: SeedPair | null): void {
  if (!seeds) return
  seeds.credentialSeed = ''
  seeds.nullifierSeed = ''
}

function validateSeedPair(value: unknown): SeedPair {
  if (!value || typeof value !== 'object') {
    throw new VaultValidationError('Vault payload is not a valid seed object')
  }

  const candidate = value as Record<string, unknown>
  if (typeof candidate.credentialSeed !== 'string' || typeof candidate.nullifierSeed !== 'string') {
    throw new VaultValidationError('Vault payload is missing required seed strings')
  }

  const credentialSeed = candidate.credentialSeed
  const nullifierSeed = candidate.nullifierSeed

  if (
    credentialSeed.trim().length === 0 ||
    nullifierSeed.trim().length === 0 ||
    credentialSeed.trim().length > 256 ||
    nullifierSeed.trim().length > 256
  ) {
    throw new VaultValidationError('Vault payload contains invalid or empty seeds')
  }

  return { credentialSeed, nullifierSeed }
}

async function deriveKey(
  password: string,
  salt: ArrayBuffer,
  iterations = PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  const enc = new TextEncoder()
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits', 'deriveKey']
  )
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations,
      hash: PBKDF2_HASH,
    },
    keyMaterial,
    { name: 'AES-GCM', length: AES_KEY_LENGTH_BITS },
    false, // extractable
    ['encrypt', 'decrypt']
  )
}

async function decryptEnvelopeIsolated(
  envelope: VaultEnvelope,
  password: string
): Promise<{ key: CryptoKey; seeds: SeedPair }> {
  const salt = hexToBuf(envelope.salt)
  const iv = hexToBuf(envelope.iv)
  const ct = hexToBuf(envelope.ct)
  const iterations = envelope.v === VAULT_VERSION ? envelope.iterations : PBKDF2_ITERATIONS

  let key: CryptoKey
  let pt: ArrayBuffer
  try {
    key = await deriveKey(password, salt as unknown as ArrayBuffer, iterations)
    const algorithm: AesGcmParams =
      envelope.v === VAULT_VERSION
        ? {
            name: 'AES-GCM',
            iv: iv as unknown as ArrayBuffer,
            additionalData: v2AdditionalData() as unknown as ArrayBuffer,
          }
        : {
            name: 'AES-GCM',
            iv: iv as unknown as ArrayBuffer,
          }
    pt = await crypto.subtle.decrypt(algorithm, key, ct as unknown as ArrayBuffer)
  } catch {
    // Typically an OperationError if decryption fails due to bad password
    throw new VaultDecryptionError()
  }

  let parsedPayload: unknown
  try {
    parsedPayload = JSON.parse(new TextDecoder().decode(pt))
  } catch {
    throw new VaultValidationError('Vault payload is not valid JSON')
  }

  return { key, seeds: validateSeedPair(parsedPayload) }
}

async function encryptEnvelopeV2(
  password: string,
  seeds: SeedPair
): Promise<{ key: CryptoKey; envelope: VaultEnvelopeV2; serialized: string }> {
  const validated = validateSeedPair(seeds)
  const pt = new TextEncoder().encode(JSON.stringify(validated))
  const projectedCiphertextBytes = pt.byteLength + AES_GCM_TAG_BYTES
  if (projectedCiphertextBytes > MAX_VAULT_CIPHERTEXT_BYTES) {
    throw new VaultEnvelopeSizeError(
      `Vault ciphertext exceeds maximum size of ${MAX_VAULT_CIPHERTEXT_BYTES} bytes (got ${projectedCiphertextBytes} bytes)`,
      projectedCiphertextBytes,
      MAX_VAULT_CIPHERTEXT_BYTES
    )
  }

  let key: CryptoKey
  let envelope: VaultEnvelopeV2
  try {
    const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES))
    key = await deriveKey(password, salt as unknown as ArrayBuffer, PBKDF2_ITERATIONS)

    const iv = crypto.getRandomValues(new Uint8Array(AES_IV_BYTES))
    const ct = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: iv as unknown as ArrayBuffer,
        additionalData: v2AdditionalData() as unknown as ArrayBuffer,
      },
      key,
      pt
    )

    envelope = {
      v: VAULT_VERSION,
      kdf: V2_KDF,
      iterations: PBKDF2_ITERATIONS,
      cipher: V2_CIPHER,
      salt: bufToHex(salt as unknown as ArrayBuffer),
      iv: bufToHex(iv as unknown as ArrayBuffer),
      ct: bufToHex(ct),
    }
  } catch (err) {
    throw new VaultStorageError('VAULT_ENCRYPTION_FAILED', 'setup', { cause: err })
  }

  const serialized = JSON.stringify(envelope)
  // Self-check: never persist an envelope the reader would reject.
  parseVaultEnvelope(serialized)
  return { key, envelope, serialized }
}

async function verifyStagedEnvelope(
  serialized: string,
  password: string,
  expectedSeeds: SeedPair
): Promise<void> {
  const stagedEnvelope = parseVaultEnvelope(serialized)
  if (stagedEnvelope.v !== VAULT_VERSION) {
    throw new VaultMigrationError(`Expected staged vault version ${VAULT_VERSION}, got ${stagedEnvelope.v}`)
  }

  const verified = await decryptEnvelopeIsolated(stagedEnvelope, password)
  try {
    if (
      verified.seeds.credentialSeed !== expectedSeeds.credentialSeed ||
      verified.seeds.nullifierSeed !== expectedSeeds.nullifierSeed
    ) {
      throw new VaultMigrationError('Staged vault envelope failed round-trip verification')
    }
  } finally {
    zeroSeeds(verified.seeds)
  }
}

export const VAULT_EXPORT_DESTINATIONS = ['file-download', 'encrypted-clipboard'] as const
export type VaultExportDestination = (typeof VAULT_EXPORT_DESTINATIONS)[number]

export interface VaultBackupCompatibilityMetadata {
  envelopeVersion: number
  compatible: boolean
  compatibilityNote: string
  kdf: 'PBKDF2-SHA256'
  kdfIterations: number
  cipher: 'AES-256-GCM'
  saltBytes: number
  ivBytes: number
  ciphertextBytes: number
  encryptedPayloadBytes: number
  containsSecretsInPreview: false
}

export type VaultBackupPreviewErrorCode =
  | 'NO_VAULT'
  | 'CORRUPTED_ENVELOPE'
  | 'UNSUPPORTED_VERSION'
  | 'INVALID_ENVELOPE_FIELDS'

export type VaultBackupPreviewResult =
  | {
      ok: true
      metadata: VaultBackupCompatibilityMetadata
      requiresDestinationSelection: true
    }
  | {
      ok: false
      code: VaultBackupPreviewErrorCode
      message: string
      envelopeVersion?: number
    }

export type VaultExportErrorCode = VaultBackupPreviewErrorCode | 'DESTINATION_REQUIRED' | 'INVALID_DESTINATION'

export type VaultExportResult =
  | {
      ok: true
      destination: VaultExportDestination
      serializedEnvelope: string
      metadata: VaultBackupCompatibilityMetadata
    }
  | {
      ok: false
      code: VaultExportErrorCode
      message: string
    }

export function isVaultExportDestination(value: unknown): value is VaultExportDestination {
  return typeof value === 'string' && (VAULT_EXPORT_DESTINATIONS as readonly string[]).includes(value)
}

function previewFailure(rawEnvelope: string, err: unknown): VaultBackupPreviewResult {
  const message = err instanceof Error ? err.message : 'Vault envelope is invalid.'
  if (err instanceof VaultEnvelopeSizeError) {
    return { ok: false, code: 'INVALID_ENVELOPE_FIELDS', message }
  }
  if (message.startsWith('Vault corrupted: unable to parse') || message.includes('envelope must be an object')) {
    return { ok: false, code: 'CORRUPTED_ENVELOPE', message }
  }
  // Size was already bounded by parseVaultEnvelope, so a second parse is cheap.
  let version: number | undefined
  try {
    const v = (JSON.parse(rawEnvelope) as { v?: unknown }).v
    version = typeof v === 'number' && Number.isInteger(v) ? v : undefined
  } catch {
    version = undefined
  }
  if (message.startsWith('Unsupported vault version')) {
    return version === undefined
      ? { ok: false, code: 'INVALID_ENVELOPE_FIELDS', message: 'Vault envelope is missing a valid integer version.' }
      : { ok: false, code: 'UNSUPPORTED_VERSION', message, envelopeVersion: version }
  }
  return { ok: false, code: 'INVALID_ENVELOPE_FIELDS', message, ...(version !== undefined ? { envelopeVersion: version } : {}) }
}

/**
 * Builds a nonsecret backup export preview from a serialized vault envelope.
 * Uses the same size and format validation as import/unlock. Never decrypts or
 * exposes `salt`, `iv`, `ct`, passphrases, or credential seeds.
 */
export function buildVaultBackupPreview(rawEnvelope: string | null): VaultBackupPreviewResult {
  if (!rawEnvelope) {
    return { ok: false, code: 'NO_VAULT', message: 'No encrypted credential vault is stored on this device.' }
  }

  let envelope: VaultEnvelope
  try {
    envelope = parseVaultEnvelope(rawEnvelope)
  } catch (err) {
    return previewFailure(rawEnvelope, err)
  }

  const note =
    envelope.v === VAULT_VERSION
      ? `Compatible with Harpocrates Credential Vault v${VAULT_VERSION} (PBKDF2-SHA256 + AES-256-GCM).`
      : `Legacy vault v${envelope.v}; restorable and migrated to v${VAULT_VERSION} on unlock (PBKDF2-SHA256 + AES-256-GCM).`

  return {
    ok: true,
    requiresDestinationSelection: true,
    metadata: {
      envelopeVersion: envelope.v,
      compatible: true,
      compatibilityNote: note,
      kdf: 'PBKDF2-SHA256',
      kdfIterations: PBKDF2_ITERATIONS,
      cipher: 'AES-256-GCM',
      saltBytes: envelope.salt.length / 2,
      ivBytes: envelope.iv.length / 2,
      ciphertextBytes: envelope.ct.length / 2,
      encryptedPayloadBytes: new TextEncoder().encode(rawEnvelope).byteLength,
      containsSecretsInPreview: false,
    },
  }
}

/** Classify a changed stored envelope via the strict size-bounded parse path; never adopts it. */
function classifyChangedEnvelope(serialized: string): StaleReason {
  try {
    parseVaultEnvelope(serialized)
    return 'envelope-updated'
  } catch {
    return 'envelope-corrupted'
  }
}

/** Default storage: window.localStorage, resolved on each call so test doubles apply. */
const browserLocalStorage: SafeStorageLike = {
  getItem: (key) => window.localStorage.getItem(key),
  setItem: (key, value) => window.localStorage.setItem(key, value),
  removeItem: (key) => window.localStorage.removeItem(key),
}

/** BroadcastChannel name used to propagate vault lock events across tabs. */
export const VAULT_LOCK_CHANNEL_NAME = 'credential-vault-lock'
const VAULT_LOCK_MESSAGE = 'lock'

let vaultLockChannel: BroadcastChannel | null | undefined

/** Shared cross-tab lock channel, or null where BroadcastChannel is unavailable. */
function getVaultLockChannel(): BroadcastChannel | null {
  if (vaultLockChannel === undefined) {
    try {
      vaultLockChannel =
        typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel(VAULT_LOCK_CHANNEL_NAME)
    } catch {
      vaultLockChannel = null
    }
  }
  return vaultLockChannel
}

export class CredentialVault {
  private memoryKey: CryptoKey | null = null
  private seeds: SeedPair | null = null
  private timeoutId: ReturnType<typeof setTimeout> | null = null
  private inactivityTimeoutMs: number
  private storage: SafeStorageLike

  // Cross-tab change detection and active work recovery state (live browser vault only)
  private currentEnvelopeRaw: string | null = null
  private staleReason: StaleReason | null = null
  private preservedWork: PreservedActiveWork | null = null
  private customActiveWork: unknown = null
  private unsubscribeStorage: (() => void) | null = null
  private lockChannelHandler: ((event: MessageEvent) => void) | null = null
  private listeners: Set<VaultEventListener> = new Set()

  constructor(
    optionsOrTimeout: number | CredentialVaultOptions = DEFAULT_TIMEOUT_MS,
    storage?: VaultStorage
  ) {
    if (typeof optionsOrTimeout === 'number') {
      this.inactivityTimeoutMs = optionsOrTimeout
      this.storage = storage ?? browserLocalStorage
    } else {
      this.inactivityTimeoutMs = optionsOrTimeout.inactivityTimeoutMs ?? DEFAULT_TIMEOUT_MS
      this.storage = optionsOrTimeout.storage ?? storage ?? browserLocalStorage
    }
    // Only the live browser vault takes part in cross-tab locking; isolated
    // (rehearsal or injected) vaults must never lock the user's other tabs.
    if (!this.participatesCrossTab()) return
    this.lockChannelHandler = (event: MessageEvent) => {
      // Lock locally without rebroadcasting, so tabs never loop. lockLocally also
      // discards any quarantined stale-view seeds: a lock elsewhere wins over recovery.
      if (event.data === VAULT_LOCK_MESSAGE) this.lockLocally()
    }
    getVaultLockChannel()?.addEventListener('message', this.lockChannelHandler)
    // Storage events only signal envelope changes; they never lock or broadcast by themselves.
    this.unsubscribeStorage = addCrossTabStorageListener(VAULT_STORAGE_KEY, () => {
      this.checkStaleness()
    })
  }

  private participatesCrossTab(): boolean {
    return this.storage === browserLocalStorage
  }

  private read(key: string, operation: string): string | null {
    try {
      return this.storage.getItem(key)
    } catch (err) {
      throw new VaultStorageError(classifyErrorCode(err, 'VAULT_STORAGE_READ_FAILED'), operation, { cause: err })
    }
  }

  private write(key: string, value: string, operation: string): void {
    try {
      this.storage.setItem(key, value)
    } catch (err) {
      throw new VaultStorageError(classifyErrorCode(err, 'VAULT_STORAGE_WRITE_FAILED'), operation, { cause: err })
    }
  }

  private remove(key: string, operation: string, fallback: VaultErrorCode = 'VAULT_STORAGE_REMOVE_FAILED'): void {
    try {
      this.storage.removeItem(key)
    } catch (err) {
      throw new VaultStorageError(classifyErrorCode(err, fallback), operation, { cause: err })
    }
  }

  private readRequired(operation: string): string {
    const stored = this.read(VAULT_STORAGE_KEY, operation)
    if (!stored) {
      throw new VaultStorageError('VAULT_EMPTY', operation, { message: 'Vault is empty' })
    }
    return stored
  }

  getStorage(): VaultStorage {
    return this.storage
  }

  isLocked(): boolean {
    return this.memoryKey === null || this.seeds === null || this.isStale()
  }

  isStale(): boolean {
    return this.checkStaleness()
  }

  getStatus(): VaultStatus {
    if (this.isStale()) return 'stale'
    if (this.isLocked()) return 'locked'
    return 'unlocked'
  }

  getStaleReason(): StaleReason | null {
    return this.staleReason
  }

  hasPreservedWork(): boolean {
    return this.preservedWork !== null
  }

  getPreservedWork(): PreservedActiveWork | null {
    return this.preservedWork
  }

  setActiveWork(data: unknown): void {
    this.customActiveWork = data
  }

  getActiveWork(): unknown {
    return this.customActiveWork
  }

  getSeeds(): SeedPair | null {
    if (this.isStale()) {
      return null
    }
    this.resetTimeout()
    return this.seeds
  }

  /**
   * Detects whether the stored envelope changed underneath an unlocked view (another tab
   * or vault instance wrote, replaced or removed it). Only the live browser vault takes
   * part. The new envelope is only classified through the strict parse path; it is never
   * adopted. Any read failure fails closed into the stale state.
   */
  checkStaleness(): boolean {
    if (this.staleReason !== null) return true
    if (!this.participatesCrossTab() || this.memoryKey === null || this.seeds === null) return false

    let reason: StaleReason
    try {
      const currentStored = this.read(VAULT_STORAGE_KEY, 'checkStaleness')
      if (currentStored === this.currentEnvelopeRaw) return false
      reason = currentStored ? classifyChangedEnvelope(currentStored) : 'envelope-removed'
    } catch {
      reason = 'envelope-corrupted'
    }
    this.invalidateStaleView(reason)
    return true
  }

  subscribe(listener: VaultEventListener): () => void {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  hasVault(): boolean {
    return !!this.read(VAULT_STORAGE_KEY, 'hasVault')
  }

  hasBackup(): boolean {
    return !!this.read(VAULT_BACKUP_STORAGE_KEY, 'hasBackup')
  }

  getVaultVersion(): number | null {
    const stored = this.read(VAULT_STORAGE_KEY, 'getVaultVersion')
    if (!stored) return null
    return parseStoredEnvelope(stored, 'getVaultVersion').v
  }

  needsMigration(): boolean {
    const version = this.getVaultVersion()
    return version !== null && version < VAULT_VERSION
  }

  async setup(password: string, seeds: SeedPair): Promise<void> {
    const { key, serialized } = await encryptEnvelopeV2(password, seeds)

    this.write(VAULT_STORAGE_KEY, serialized, 'setup')
    this.remove(VAULT_BACKUP_STORAGE_KEY, 'setup')
    this.currentEnvelopeRaw = serialized
    this.clearPreservedWork()
    this.memoryKey = key
    this.seeds = { credentialSeed: seeds.credentialSeed, nullifierSeed: seeds.nullifierSeed }
    this.resetTimeout()
    this.notifyListeners({ type: 'unlocked' })
  }

  /**
   * Staged format migration:
   * 1. Decrypts and validates the existing envelope into isolated memory without mutating storage or unlocked state.
   * 2. Encrypts a new v2 envelope in isolated memory and verifies it via round-trip decryption.
   * 3. Preserves the previous encrypted envelope until the new envelope verifies and primary storage readback succeeds.
   */
  async migrate(
    password: string,
    options: VaultMigrateOptions = {}
  ): Promise<VaultMigrationResult> {
    const previousRaw = this.readRequired('migrate')
    const previousEnvelope = parseStoredEnvelope(previousRaw, 'migrate')
    if (previousEnvelope.v === VAULT_VERSION) {
      return { migrated: false, fromVersion: VAULT_VERSION, toVersion: VAULT_VERSION }
    }

    const isolated = await decryptEnvelopeIsolated(previousEnvelope, password)
    try {
      const staged = await encryptEnvelopeV2(password, isolated.seeds)
      const verifyFn = options.verifyEnvelope ?? verifyStagedEnvelope
      await verifyFn(staged.serialized, password, isolated.seeds)

      // Preserve the previous encrypted envelope in backup storage before replacing primary storage.
      this.write(VAULT_BACKUP_STORAGE_KEY, previousRaw, 'migrate')

      try {
        this.storage.setItem(VAULT_STORAGE_KEY, staged.serialized)
        const persisted = this.storage.getItem(VAULT_STORAGE_KEY)
        if (persisted !== staged.serialized) {
          throw new VaultMigrationError('Primary vault storage readback mismatch after migration')
        }
      } catch (err) {
        try {
          this.storage.setItem(VAULT_STORAGE_KEY, previousRaw)
        } catch {
          // Previous envelope remains preserved in VAULT_BACKUP_STORAGE_KEY.
        }
        throw err instanceof VaultMigrationError
          ? err
          : new VaultMigrationError('Failed to persist verified vault envelope; previous envelope preserved')
      }

      this.remove(VAULT_BACKUP_STORAGE_KEY, 'migrate')
      return { migrated: true, fromVersion: previousEnvelope.v, toVersion: VAULT_VERSION }
    } finally {
      zeroSeeds(isolated.seeds)
    }
  }

  /**
   * Returns envelope version and nonsecret compatibility metadata for the
   * currently stored encrypted vault without decrypting or unlocking it.
   */
  getBackupExportPreview(): VaultBackupPreviewResult {
    return buildVaultBackupPreview(this.read(VAULT_STORAGE_KEY, 'getBackupExportPreview'))
  }

  /**
   * Prepares the encrypted vault envelope for export only after an explicit
   * destination has been selected by the user.
   */
  prepareEncryptedBackupExport(destination: VaultExportDestination | null | undefined): VaultExportResult {
    if (destination === null || destination === undefined || (destination as string) === '') {
      return {
        ok: false,
        code: 'DESTINATION_REQUIRED',
        message: 'Explicit user selection of an encrypted export destination is required.',
      }
    }
    if (!isVaultExportDestination(destination)) {
      return {
        ok: false,
        code: 'INVALID_DESTINATION',
        message: `Unsupported encrypted export destination: ${String(destination)}.`,
      }
    }

    const stored = this.read(VAULT_STORAGE_KEY, 'prepareEncryptedBackupExport')
    const preview = buildVaultBackupPreview(stored)
    if (!preview.ok) {
      return { ok: false, code: preview.code, message: preview.message }
    }
    return { ok: true, destination, serializedEnvelope: stored as string, metadata: preview.metadata }
  }

  /** Return the stored, validated encrypted envelope. Throws when the vault is empty. */
  exportVault(): VaultEnvelope {
    return parseVaultEnvelope(this.readRequired('exportVault'))
  }

  /**
   * Replace the stored envelope with a validated encrypted envelope and lock.
   * Size and format bounds are enforced before anything is written.
   */
  importVault(envelopeOrJson: VaultEnvelope | string): void {
    const envelope =
      typeof envelopeOrJson === 'string'
        ? parseVaultEnvelope(envelopeOrJson)
        : parseVaultEnvelope(JSON.stringify(envelopeOrJson))
    this.write(VAULT_STORAGE_KEY, JSON.stringify(envelope), 'importVault')
    this.lockLocally()
  }

  async rehearseRecovery(
    options?: VaultRecoveryRehearsalOptions
  ): Promise<VaultRecoveryRehearsalResult> {
    return rehearseVaultRecovery(options)
  }

  /**
   * Exports the currently stored encrypted vault envelope as a canonical JSON string,
   * or `null` if no vault is stored.
   */
  exportEnvelope(): string | null {
    const stored = this.read(VAULT_STORAGE_KEY, 'exportEnvelope')
    if (!stored) return null
    return JSON.stringify(parseVaultEnvelope(stored))
  }

  /**
   * Imports a serialized encrypted vault envelope after enforcing size and format bounds
   * before ciphertext decoding or PBKDF2 key derivation.
   *
   * On any validation, size, or decryption failure, the existing encrypted vault in
   * storage and the current in-memory vault state are preserved unchanged.
   */
  async importEnvelope(serializedEnvelope: string, password: string): Promise<boolean> {
    const envelope = parseVaultEnvelope(serializedEnvelope)
    const canonical = JSON.stringify(envelope)
    let decrypted: { key: CryptoKey; seeds: SeedPair }
    try {
      decrypted = await decryptEnvelopeIsolated(envelope, password)
    } catch (err) {
      if (err instanceof VaultDecryptionError) return false
      throw err
    }

    this.write(VAULT_STORAGE_KEY, canonical, 'importEnvelope')
    this.currentEnvelopeRaw = canonical
    this.clearPreservedWork()
    this.memoryKey = decrypted.key
    this.seeds = decrypted.seeds
    this.resetTimeout()
    return true
  }

  async unlock(password: string): Promise<boolean> {
    const stored = this.readRequired('unlock')
    const envelope = parseStoredEnvelope(stored, 'unlock')

    if (envelope.v < VAULT_VERSION) {
      try {
        await this.migrate(password)
      } catch (err) {
        if (err instanceof VaultDecryptionError) {
          return false
        }
        throw err
      }
    }

    const currentRaw = this.readRequired('unlock')
    const currentEnvelope = parseStoredEnvelope(currentRaw, 'unlock')

    try {
      const decrypted = await decryptEnvelopeIsolated(currentEnvelope, password)
      this.currentEnvelopeRaw = currentRaw
      this.clearPreservedWork()
      this.memoryKey = decrypted.key
      this.seeds = decrypted.seeds
      this.resetTimeout()
      this.notifyListeners({ type: 'unlocked' })
      return true
    } catch (err) {
      if (err instanceof VaultDecryptionError) {
        return false
      }
      throw err
    }
  }

  /** Lock this vault and tell other tabs to lock theirs. */
  lock(): void {
    this.lockLocally()
    if (!this.participatesCrossTab()) return
    try {
      getVaultLockChannel()?.postMessage(VAULT_LOCK_MESSAGE)
    } catch {
      // Broadcast is best-effort; the local lock already happened.
    }
  }

  private lockLocally(): void {
    // Locking always discards quarantined stale-view seeds as well.
    this.clearPreservedWork()
    this.memoryKey = null
    zeroSeeds(this.seeds)
    this.seeds = null
    this.clearTimeout()
    this.notifyListeners({ type: 'locked' })
  }

  async recover(action: 'reload', options?: RecoveryOptions): Promise<boolean>
  async recover(action: 'overwrite', options: { password: string }): Promise<void>
  async recover(action: 'discard'): Promise<void>
  async recover(action: RecoveryAction, options?: RecoveryOptions): Promise<boolean | void> {
    if (action === 'discard') {
      // Local only: resolving this tab's stale view must not lock the tab that wrote the vault.
      this.lockLocally()
      this.notifyListeners({ type: 'recovered', action: 'discard' })
      return
    }

    if (action === 'reload') {
      this.lockLocally()

      // unlock() re-reads the stored envelope through the strict parse/validation path.
      let unlocked = false
      if (options?.password) {
        unlocked = await this.unlock(options.password)
      }

      this.notifyListeners({ type: 'recovered', action: 'reload' })
      return unlocked
    }

    if (action === 'overwrite') {
      if (!this.preservedWork?.seeds) {
        throw new Error('No preserved active work available to overwrite vault')
      }
      if (!options?.password) {
        throw new Error('Password required to overwrite vault envelope')
      }

      const seedsToPreserve: SeedPair = {
        credentialSeed: this.preservedWork.seeds.credentialSeed,
        nullifierSeed: this.preservedWork.seeds.nullifierSeed,
      }

      await this.setup(options.password, seedsToPreserve)
      this.notifyListeners({ type: 'recovered', action: 'overwrite' })
      return
    }

    throw new Error(`Unsupported recovery action: ${String(action)}`)
  }

  async handleRecoveryAction(action: RecoveryAction, options?: RecoveryOptions): Promise<boolean> {
    if (action === 'reload') {
      return await this.recover('reload', options)
    }
    if (action === 'overwrite') {
      if (!options?.password) {
        throw new Error('Password required to overwrite vault envelope')
      }
      await this.recover('overwrite', { password: options.password })
      return true
    }
    if (action === 'discard') {
      await this.recover('discard')
      return true
    }
    throw new Error(`Unsupported recovery action: ${String(action)}`)
  }

  destroy(): void {
    this.lock()
    this.currentEnvelopeRaw = null
    this.remove(VAULT_STORAGE_KEY, 'destroy')
    this.remove(VAULT_BACKUP_STORAGE_KEY, 'destroy')
    this.unsubscribeStorage?.()
    this.unsubscribeStorage = null
  }

  /** Detach cross-tab listeners (storage events and the lock channel) and event subscribers. */
  dispose(): void {
    this.unsubscribeStorage?.()
    this.unsubscribeStorage = null
    if (this.lockChannelHandler) {
      getVaultLockChannel()?.removeEventListener('message', this.lockChannelHandler)
      this.lockChannelHandler = null
    }
    this.clearTimeout()
    this.listeners.clear()
  }

  private invalidateStaleView(reason: StaleReason): void {
    if (!this.seeds) return

    // Quarantine and preserve active work before zeroing the active session
    this.preservedWork = {
      seeds: {
        credentialSeed: this.seeds.credentialSeed,
        nullifierSeed: this.seeds.nullifierSeed,
      },
      capturedAt: Date.now(),
      staleReason: reason,
      customData: this.customActiveWork,
    }
    this.staleReason = reason

    // Quarantined plaintext seeds stay bounded by the same inactivity timeout as an
    // unlocked session: when it fires, lockLocally() wipes them.
    this.clearTimeout()
    if (this.inactivityTimeoutMs > 0) {
      this.timeoutId = setTimeout(() => {
        this.lockLocally()
      }, this.inactivityTimeoutMs)
    }

    zeroSeeds(this.seeds)
    this.seeds = null
    this.memoryKey = null

    this.notifyListeners({ type: 'stale', reason, preservedWork: this.preservedWork })
  }

  private clearPreservedWork(): void {
    if (this.preservedWork) {
      zeroSeeds(this.preservedWork.seeds)
      this.preservedWork = null
    }
    this.staleReason = null
  }

  private notifyListeners(event: VaultEvent): void {
    for (const listener of this.listeners) {
      try {
        listener(event)
      } catch {
        // A faulty subscriber must not block vault state transitions.
      }
    }
  }

  private resetTimeout(): void {
    this.clearTimeout()
    if (!this.isLocked() && this.inactivityTimeoutMs > 0) {
      this.timeoutId = setTimeout(() => {
        this.lock()
      }, this.inactivityTimeoutMs)
    }
  }

  private clearTimeout(): void {
    if (this.timeoutId !== null) {
      clearTimeout(this.timeoutId)
      this.timeoutId = null
    }
  }
}

export interface VaultRecoveryRehearsalOptions {
  /** Optional custom synthetic seeds to use for rehearsal. If omitted, random synthetic seeds are generated. */
  syntheticMaterial?: SeedPair
  /** Optional custom passphrase to use for rehearsal. If omitted, a strong synthetic passphrase is used. */
  passphrase?: string
  /** Optional custom isolated container to act as initial source. If omitted, an isolated container is created. */
  isolatedContainer?: VaultStorage
  /** Optional custom isolated container to act as recovery destination. If omitted, an isolated container is created. */
  targetContainer?: VaultStorage
  /** Whether to record completion in safe storage preferences. Defaults to true. */
  markCompleted?: boolean
  /** Storage container for UI preferences if marking completion. Defaults to browser localStorage if available. */
  preferencesStorage?: Storage
}

export interface VaultRecoveryRehearsalResult {
  success: boolean
  syntheticSeedsVerified: boolean
  isolatedExportVerified: boolean
  isolatedImportVerified: boolean
  originalCredentialsUntouched: boolean
  rehearsalCompleted: boolean
  exportedEnvelope: VaultEnvelope
  timestamp: number
}

function liveStorage(): Storage | undefined {
  return typeof window !== 'undefined' && window.localStorage ? window.localStorage : undefined
}

/**
 * Perform a one-time vault recovery rehearsal with synthetic material in an isolated
 * state container, verifying export and import without touching the user's active private credentials.
 */
export async function rehearseVaultRecovery(
  options?: VaultRecoveryRehearsalOptions
): Promise<VaultRecoveryRehearsalResult> {
  // Capture current state of the user's live storage to verify safety boundary
  const originalLiveStorage = liveStorage()?.getItem(VAULT_STORAGE_KEY) ?? null

  // Guarantee isolated local state containers - NEVER touch user's active private credentials
  const sourceContainer = options?.isolatedContainer ?? createIsolatedStateContainer()
  const targetContainer = options?.targetContainer ?? createIsolatedStateContainer()
  if (sourceContainer === browserLocalStorage || targetContainer === browserLocalStorage) {
    throw new Error('Recovery rehearsal requires isolated storage containers')
  }

  // Generate or use synthetic material
  const syntheticMaterial: SeedPair = options?.syntheticMaterial ?? {
    credentialSeed: `synth_cred_${bufToHex(crypto.getRandomValues(new Uint8Array(16)) as unknown as ArrayBuffer)}`,
    nullifierSeed: `synth_null_${bufToHex(crypto.getRandomValues(new Uint8Array(16)) as unknown as ArrayBuffer)}`,
  }

  const rehearsalPassphrase = options?.passphrase ?? 'SyntheticRehearsal#Vault2026!'

  // 1. Setup the rehearsal vault in the isolated source container
  const sourceVault = new CredentialVault(DEFAULT_TIMEOUT_MS, sourceContainer)
  const destVault = new CredentialVault(DEFAULT_TIMEOUT_MS, targetContainer)
  try {
    await sourceVault.setup(rehearsalPassphrase, syntheticMaterial)

    // 2. Verify export through isolated local state container
    const exportedEnvelope = sourceVault.exportVault()
    const serializedExport = JSON.stringify(exportedEnvelope)

    // Fail-closed privacy check: synthetic seeds must never be present in plaintext in the exported envelope
    if (
      serializedExport.includes(syntheticMaterial.credentialSeed) ||
      serializedExport.includes(syntheticMaterial.nullifierSeed)
    ) {
      throw new Error('Recovery rehearsal failed: exported envelope contains unencrypted private witness material')
    }

    const isolatedExportVerified =
      exportedEnvelope.v === VAULT_VERSION && !!exportedEnvelope.salt && !!exportedEnvelope.iv && !!exportedEnvelope.ct

    // 3. Verify import through isolated target state container
    destVault.importVault(exportedEnvelope)
    const isolatedImportVerified = destVault.hasVault() && destVault.isLocked()

    // 4. Unlock with rehearsal passphrase and verify recovered seeds
    const unlocked = await destVault.unlock(rehearsalPassphrase)
    if (!unlocked) {
      throw new Error('Recovery rehearsal failed: unable to unlock imported vault with rehearsal passphrase')
    }

    const recoveredSeeds = destVault.getSeeds()
    const syntheticSeedsVerified =
      !!recoveredSeeds &&
      recoveredSeeds.credentialSeed === syntheticMaterial.credentialSeed &&
      recoveredSeeds.nullifierSeed === syntheticMaterial.nullifierSeed

    if (!syntheticSeedsVerified) {
      throw new Error('Recovery rehearsal failed: recovered seeds do not match synthetic material')
    }

    // 6. Verify the user's actual credentials were completely untouched
    const finalLiveStorage = liveStorage()?.getItem(VAULT_STORAGE_KEY) ?? null
    const originalCredentialsUntouched = originalLiveStorage === finalLiveStorage
    if (!originalCredentialsUntouched) {
      throw new Error('Safety boundary violated: live credentials storage was modified during recovery rehearsal')
    }

    // 7. Mark rehearsal completed in safe UI preferences if enabled
    let rehearsalCompleted = false
    if (options?.markCompleted ?? true) {
      const prefStorage = options?.preferencesStorage ?? liveStorage()
      if (prefStorage) {
        const safe = createSafeStorage(prefStorage)
        safe.setUiPreferences({ ...safe.getUiPreferences(), vaultRecoveryRehearsed: true })
      }
      rehearsalCompleted = true
    }

    return {
      success: true,
      syntheticSeedsVerified,
      isolatedExportVerified,
      isolatedImportVerified,
      originalCredentialsUntouched,
      rehearsalCompleted,
      exportedEnvelope,
      timestamp: Date.now(),
    }
  } finally {
    // 5. Clean up rehearsal state in memory and isolated storage, on success or failure
    sourceVault.destroy()
    destVault.destroy()
  }
}

export function hasVaultRecoveryRehearsed(preferencesStorage?: Storage): boolean {
  const prefStorage = preferencesStorage ?? liveStorage()
  if (!prefStorage) return false
  return createSafeStorage(prefStorage).getUiPreferences().vaultRecoveryRehearsed === true
}

export function resetVaultRecoveryRehearsal(preferencesStorage?: Storage): void {
  const prefStorage = preferencesStorage ?? liveStorage()
  if (!prefStorage) return
  const safe = createSafeStorage(prefStorage)
  safe.setUiPreferences({ ...safe.getUiPreferences(), vaultRecoveryRehearsed: false })
}
