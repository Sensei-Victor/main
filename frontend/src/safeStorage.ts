type StorageName = 'localStorage' | 'sessionStorage'

export type VaultErrorCode =
  | 'VAULT_EMPTY'
  | 'VAULT_CORRUPTED'
  | 'VAULT_UNSUPPORTED_VERSION'
  | 'VAULT_ENCRYPTION_FAILED'
  | 'VAULT_DECRYPTION_FAILED'
  | 'VAULT_STORAGE_READ_FAILED'
  | 'VAULT_STORAGE_WRITE_FAILED'
  | 'VAULT_STORAGE_REMOVE_FAILED'
  | 'STORAGE_UNAVAILABLE'
  | 'STORAGE_QUOTA_EXCEEDED'
  | 'UNKNOWN_ERROR'

export interface RedactedErrorCause {
  name: string
  code: VaultErrorCode
  redacted: true
  cause?: RedactedErrorCause
}

export interface SerializedVaultError {
  name: string
  code: VaultErrorCode
  operation: string
  redacted: true
  message: string
  cause?: RedactedErrorCause
}

const KNOWN_ERROR_CODES = new Set<VaultErrorCode>([
  'VAULT_EMPTY',
  'VAULT_CORRUPTED',
  'VAULT_UNSUPPORTED_VERSION',
  'VAULT_ENCRYPTION_FAILED',
  'VAULT_DECRYPTION_FAILED',
  'VAULT_STORAGE_READ_FAILED',
  'VAULT_STORAGE_WRITE_FAILED',
  'VAULT_STORAGE_REMOVE_FAILED',
  'STORAGE_UNAVAILABLE',
  'STORAGE_QUOTA_EXCEEDED',
  'UNKNOWN_ERROR',
])

const MAX_CAUSE_DEPTH = 4

export function classifyErrorCode(error: unknown, fallback: VaultErrorCode = 'UNKNOWN_ERROR'): VaultErrorCode {
  if (error && typeof error === 'object') {
    const candidate = error as { code?: unknown; name?: unknown }
    if (typeof candidate.code === 'string' && KNOWN_ERROR_CODES.has(candidate.code as VaultErrorCode)) {
      return candidate.code as VaultErrorCode
    }
    if (candidate.name === 'QuotaExceededError') return 'STORAGE_QUOTA_EXCEEDED'
    if (candidate.name === 'SecurityError') return 'STORAGE_UNAVAILABLE'
    if (candidate.name === 'OperationError') return 'VAULT_DECRYPTION_FAILED'
  }
  return fallback
}

export function redactErrorCause(
  cause: unknown,
  fallbackCode: VaultErrorCode = 'UNKNOWN_ERROR',
  depth = 0
): RedactedErrorCause | undefined {
  if (cause === undefined || cause === null || depth >= MAX_CAUSE_DEPTH) {
    return undefined
  }

  const name =
    cause instanceof Error
      ? cause.name || 'Error'
      : typeof cause === 'object' && typeof (cause as { name?: unknown }).name === 'string'
        ? ((cause as { name: string }).name || 'Error')
        : typeof cause

  const nestedRaw =
    typeof cause === 'object' && 'cause' in cause ? (cause as { cause?: unknown }).cause : undefined

  const redactedCause: RedactedErrorCause = {
    name,
    code: classifyErrorCode(cause, fallbackCode),
    redacted: true,
  }

  const nested = redactErrorCause(nestedRaw, fallbackCode, depth + 1)
  if (nested) {
    redactedCause.cause = nested
  }

  return redactedCause
}

export class VaultStorageError extends Error {
  readonly code: VaultErrorCode
  readonly operation: string
  readonly redacted = true as const
  override readonly cause?: RedactedErrorCause

  constructor(
    code: VaultErrorCode,
    operation: string,
    options?: { message?: string; cause?: unknown }
  ) {
    super(options?.message ?? `Vault storage operation "${operation}" failed (${code})`)
    this.name = 'VaultStorageError'
    this.code = code
    this.operation = operation
    this.cause = redactErrorCause(options?.cause, code)
  }

  toJSON(): SerializedVaultError {
    return {
      name: this.name,
      code: this.code,
      operation: this.operation,
      redacted: this.redacted,
      message: this.message,
      ...(this.cause ? { cause: this.cause } : {}),
    }
  }
}

export type SafeStorageLike = {
  setItem(key: string, value: string): void
  getItem(key: string): string | null
  removeItem(key: string): void
}

export type PersistedUiPreferences = {
  currentView?: 'landing' | 'studio' | 'verify'
  selectedTier?: 'silent' | 'source' | 'seal'
  vaultRecoveryRehearsed?: boolean
}

export const STORAGE_KEY = 'harpocrates:ui-preferences'
export const VAULT_STORAGE_KEY = 'harpocrates:credential-vault'
const VIEWS = new Set(['landing', 'studio', 'verify'])
const TIERS = new Set(['silent', 'source', 'seal'])

export interface CrossTabStorageChangeEvent {
  key: string | null
  oldValue: string | null
  newValue: string | null
  storageArea: Storage | null
}

export type CrossTabStorageListener = (change: CrossTabStorageChangeEvent) => void

/**
 * Register a cross-tab storage change listener.
 * In web browsers, window fires a 'storage' event when another tab or window
 * modifies localStorage.
 *
 * Handles both key-specific events and storage-wide clear events (where event.key is null).
 * Returns an unregister cleanup function.
 */
export function addCrossTabStorageListener(
  targetKey: string,
  listener: CrossTabStorageListener,
): () => void {
  if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') {
    return () => {}
  }

  const handler = (event: StorageEvent) => {
    // If event.storageArea is present, ensure it targets localStorage
    if (event.storageArea && event.storageArea !== window.localStorage) {
      return
    }

    // Match exact key or storage-wide clear event (where key is null)
    if (event.key === targetKey || event.key === null) {
      listener({
        key: event.key,
        oldValue: event.oldValue,
        newValue: event.newValue,
        storageArea: event.storageArea,
      })
    }
  }

  window.addEventListener('storage', handler)
  return () => {
    window.removeEventListener('storage', handler)
  }
}

/**
 * The only application data permitted in browser storage is:
 * - currentView: the active public navigation view
 * - selectedTier: the active public identity-tier selection
 * - vaultRecoveryRehearsed: whether the one-time vault recovery rehearsal has completed
 *
 * Vault backup export destinations and encrypted backup payloads are never persisted
 * in `safeStorage`; destinations must be explicitly selected by the user per export.
 *
 * Everything else is excluded by construction. In particular, seeds, proof
 * witnesses, generated proofs, and raw private inputs must remain in memory.
 * 
 * Note: Credential seeds may be stored locally ONLY in the encrypted VaultEnvelope
 * managed by `CredentialVault`, which provides explicit lock/unlock semantics,
 * publishes its supported format parameters via `VAULT_FORMAT_COMPATIBILITY`, and
 * performs staged format migration (preserving the previous encrypted envelope in
 * `harpocrates:credential-vault:backup` until the replacement envelope verifies).
 */
function sanitizePreferences(value: unknown): PersistedUiPreferences {
  if (!value || typeof value !== 'object') return {}

  const candidate = value as Record<string, unknown>
  const safe: PersistedUiPreferences = {}

  if (typeof candidate.currentView === 'string' && VIEWS.has(candidate.currentView)) {
    safe.currentView = candidate.currentView as PersistedUiPreferences['currentView']
  }
  if (typeof candidate.selectedTier === 'string' && TIERS.has(candidate.selectedTier)) {
    safe.selectedTier = candidate.selectedTier as PersistedUiPreferences['selectedTier']
  }
  if (typeof candidate.vaultRecoveryRehearsed === 'boolean') {
    safe.vaultRecoveryRehearsed = candidate.vaultRecoveryRehearsed
  }

  return safe
}

function browserStorage(name: StorageName): Storage {
  return window[name]
}

/**
 * In-memory storage container conforming to the standard Web Storage interface.
 * Used for isolated testing and synthetic vault recovery rehearsals without touching
 * the browser's live persistence or active private credentials.
 */
export function createIsolatedStateContainer(): Storage {
  const store = new Map<string, string>()

  return {
    get length(): number {
      return store.size
    },
    clear(): void {
      store.clear()
    },
    getItem(key: string): string | null {
      return store.has(key) ? store.get(key)! : null
    },
    key(index: number): string | null {
      return Array.from(store.keys())[index] ?? null
    },
    removeItem(key: string): void {
      store.delete(key)
    },
    setItem(key: string, value: string): void {
      store.set(key, String(value))
    },
  }
}

export type StorageTarget = StorageName | Storage

export function createSafeStorage(target: StorageTarget) {
  const getStorage = (): Storage => (typeof target === 'string' ? browserStorage(target) : target)
  return {
    setItem(key: string, value: string) {
      try {
        getStorage().setItem(key, value)
      } catch (err) {
        const code = classifyErrorCode(err, 'VAULT_STORAGE_WRITE_FAILED')
        throw new VaultStorageError(code, 'setItem', { cause: err })
      }
    },

    getItem(key: string): string | null {
      try {
        return getStorage().getItem(key)
      } catch (err) {
        const code = classifyErrorCode(err, 'VAULT_STORAGE_READ_FAILED')
        throw new VaultStorageError(code, 'getItem', { cause: err })
      }
    },

    removeItem(key: string) {
      try {
        getStorage().removeItem(key)
      } catch (err) {
        const code = classifyErrorCode(err, 'VAULT_STORAGE_REMOVE_FAILED')
        throw new VaultStorageError(code, 'removeItem', { cause: err })
      }
    },

    setUiPreferences(value: PersistedUiPreferences) {
      const safe = sanitizePreferences(value)
      try {
        getStorage().setItem(STORAGE_KEY, JSON.stringify(safe))
      } catch (err) {
        const code = classifyErrorCode(err, 'VAULT_STORAGE_WRITE_FAILED')
        throw new VaultStorageError(code, 'setUiPreferences', { cause: err })
      }
    },

    getUiPreferences(): PersistedUiPreferences {
      let stored: string | null
      try {
        stored = getStorage().getItem(STORAGE_KEY)
      } catch (err) {
        const code = classifyErrorCode(err, 'VAULT_STORAGE_READ_FAILED')
        throw new VaultStorageError(code, 'getUiPreferences', { cause: err })
      }
      if (!stored) return {}

      try {
        return sanitizePreferences(JSON.parse(stored))
      } catch {
        return {}
      }
    },

    clearUiPreferences() {
      try {
        getStorage().removeItem(STORAGE_KEY)
      } catch (err) {
        const code = classifyErrorCode(err, 'VAULT_STORAGE_REMOVE_FAILED')
        throw new VaultStorageError(code, 'clearUiPreferences', { cause: err })
      }
    },

    onKeyChange(key: string, listener: CrossTabStorageListener): () => void {
      // Cross-tab storage events only exist for the live localStorage; isolated and
      // sessionStorage targets never participate.
      if (target !== 'localStorage') return () => {}
      return addCrossTabStorageListener(key, listener)
    },
  }
}

export function createIsolatedSafeStorage(container: Storage = createIsolatedStateContainer()) {
  return createSafeStorage(container)
}

export const safeLocalStorage = createSafeStorage('localStorage')
export const safeSessionStorage = createSafeStorage('sessionStorage')
