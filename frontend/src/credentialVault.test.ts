import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import {
  CredentialVault,
  MAX_VAULT_CIPHERTEXT_BYTES,
  MAX_VAULT_ENVELOPE_BYTES,
  VAULT_BACKUP_STORAGE_KEY,
  VAULT_FORMAT_COMPATIBILITY,
  VAULT_LOCK_CHANNEL_NAME,
  VAULT_STORAGE_KEY,
  VAULT_VERSION,
  VAULT_VERSION_V1,
  VaultEnvelopeSizeError,
  VaultMigrationError,
  VaultStorageError,
  VaultValidationError,
  buildVaultBackupPreview,
  getVaultFormatCompatibility,
  hasVaultRecoveryRehearsed,
  parseVaultEnvelope,
  rehearseVaultRecovery,
  resetVaultRecoveryRehearsal,
  validateVaultEnvelope,
  type VaultEnvelope,
  type VaultEvent,
  type VaultExportDestination,
} from './credentialVault'
import { createIsolatedStateContainer, type SafeStorageLike } from './safeStorage'

function bufToHex(buffer: ArrayBuffer): string {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

async function createLegacyV1Envelope(
  password: string,
  payload: Record<string, unknown>
): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const enc = new TextEncoder()
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits', 'deriveKey']
  )
  const key = await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as unknown as ArrayBuffer,
      iterations: 600000,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as unknown as ArrayBuffer },
    key,
    enc.encode(JSON.stringify(payload))
  )
  return JSON.stringify({
    v: VAULT_VERSION_V1,
    salt: bufToHex(salt as unknown as ArrayBuffer),
    iv: bufToHex(iv as unknown as ArrayBuffer),
    ct: bufToHex(ct),
  })
}

describe('CredentialVault', () => {
  let vault: CredentialVault

  beforeEach(() => {
    window.localStorage.clear()
    vi.useFakeTimers()
    vault = new CredentialVault()
  })

  afterEach(() => {
    vault.dispose()
    vi.restoreAllMocks()
    window.localStorage.clear()
  })

  it('should initially be locked and empty', () => {
    expect(vault.isLocked()).toBe(true)
    expect(vault.getSeeds()).toBeNull()
    expect(vault.hasVault()).toBe(false)
    expect(vault.getStatus()).toBe('locked')
    expect(vault.isStale()).toBe(false)
  })

  it('should setup, unlock, and return seeds', async () => {
    const seeds = { credentialSeed: 'cred123', nullifierSeed: 'null456' }
    await vault.setup('myPassword123!', seeds)

    expect(vault.isLocked()).toBe(false)
    expect(vault.hasVault()).toBe(true)
    expect(vault.getSeeds()).toEqual(seeds)
    expect(vault.getStatus()).toBe('unlocked')
  })

  it('should lock the vault on demand', async () => {
    const seeds = { credentialSeed: 'cred123', nullifierSeed: 'null456' }
    await vault.setup('pass', seeds)
    expect(vault.isLocked()).toBe(false)

    vault.lock()
    expect(vault.isLocked()).toBe(true)
    expect(vault.getSeeds()).toBeNull()
    expect(vault.getStatus()).toBe('locked')
  })

  it('should lock automatically after inactivity timeout', async () => {
    const seeds = { credentialSeed: 'test', nullifierSeed: 'test2' }
    // 1 minute timeout for test
    const fastVault = new CredentialVault(60 * 1000)
    await fastVault.setup('pass', seeds)

    expect(fastVault.isLocked()).toBe(false)

    vi.advanceTimersByTime(30 * 1000)
    expect(fastVault.isLocked()).toBe(false) // 30s elapsed

    // Reset timeout by fetching seeds
    fastVault.getSeeds()

    vi.advanceTimersByTime(45 * 1000)
    expect(fastVault.isLocked()).toBe(false) // 45s elapsed since reset

    vi.advanceTimersByTime(20 * 1000)
    expect(fastVault.isLocked()).toBe(true) // 65s elapsed since reset, should lock
    fastVault.dispose()
  })

  it('should restore from localStorage correctly with valid password', async () => {
    const seeds = { credentialSeed: 'a', nullifierSeed: 'b' }
    await vault.setup('secret', seeds)
    
    // Simulate page reload
    const restoredVault = new CredentialVault()
    expect(restoredVault.hasVault()).toBe(true)
    expect(restoredVault.isLocked()).toBe(true)

    const success = await restoredVault.unlock('secret')
    expect(success).toBe(true)
    expect(restoredVault.isLocked()).toBe(false)
    expect(restoredVault.getSeeds()).toEqual(seeds)
    restoredVault.dispose()
  })

  it('should fail to unlock with invalid password', async () => {
    const seeds = { credentialSeed: 'a', nullifierSeed: 'b' }
    await vault.setup('secret', seeds)
    
    const restoredVault = new CredentialVault()
    const success = await restoredVault.unlock('wrong')
    
    expect(success).toBe(false)
    expect(restoredVault.isLocked()).toBe(true)
    restoredVault.dispose()
  })

  it('should completely destroy vault data', async () => {
    const seeds = { credentialSeed: 'a', nullifierSeed: 'b' }
    await vault.setup('secret', seeds)
    expect(vault.hasVault()).toBe(true)

    vault.destroy()
    expect(vault.hasVault()).toBe(false)
    expect(vault.isLocked()).toBe(true)
    expect(window.localStorage.getItem(VAULT_STORAGE_KEY)).toBeNull()
  })

  it('should detect unsupported vault versions', async () => {
    const seeds = { credentialSeed: 'a', nullifierSeed: 'b' }
    await vault.setup('secret', seeds)
    
    // Mutate version in localStorage
    const stored = JSON.parse(window.localStorage.getItem(VAULT_STORAGE_KEY)!)
    stored.v = 999
    window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(stored))

    const restoredVault = new CredentialVault()
    await expect(restoredVault.unlock('secret')).rejects.toThrow('Unsupported vault version: 999')
    restoredVault.dispose()
  })

  it('should detect completely corrupted envelopes', async () => {
    window.localStorage.setItem(VAULT_STORAGE_KEY, 'this is not valid json')
    const restoredVault = new CredentialVault()
    await expect(restoredVault.unlock('secret')).rejects.toThrow('Vault corrupted: unable to parse envelope')
    restoredVault.dispose()
  })

  describe('cross-tab change detection and active work recovery', () => {
    it('invalidates an unlocked view when another tab updates the envelope', async () => {
      const seedsA = { credentialSeed: 'seedA-cred', nullifierSeed: 'seedA-null' }
      await vault.setup('passwordA', seedsA)
      expect(vault.isLocked()).toBe(false)
      expect(vault.isStale()).toBe(false)

      const events: VaultEvent[] = []
      vault.subscribe((e) => events.push(e))

      // Another tab writes a newly updated envelope
      const otherTabVault = new CredentialVault()
      const seedsB = { credentialSeed: 'seedB-cred', nullifierSeed: 'seedB-null' }
      await otherTabVault.setup('passwordB', seedsB)
      otherTabVault.dispose()

      // Simulate the browser cross-tab StorageEvent
      const newStoredEnvelope = window.localStorage.getItem(VAULT_STORAGE_KEY)
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: newStoredEnvelope,
          storageArea: window.localStorage,
        })
      )

      // Unlocked view must now be invalidated
      expect(vault.isStale()).toBe(true)
      expect(vault.isLocked()).toBe(true)
      expect(vault.getStatus()).toBe('stale')
      expect(vault.getStaleReason()).toBe('envelope-updated')

      // Normal seed access fails-closed to prevent using stale witness material
      expect(vault.getSeeds()).toBeNull()

      // Active work is preserved in quarantine
      expect(vault.hasPreservedWork()).toBe(true)
      const preserved = vault.getPreservedWork()
      expect(preserved).not.toBeNull()
      expect(preserved?.seeds).toEqual(seedsA)
      expect(preserved?.staleReason).toBe('envelope-updated')

      // Event listener was notified
      expect(events).toHaveLength(1)
      expect(events[0].type).toBe('stale')
    })

    it('preserves custom active work registered before invalidation', async () => {
      const seeds = { credentialSeed: 'my-seed', nullifierSeed: 'my-nullifier' }
      await vault.setup('pass1', seeds)

      // User registers in-progress draft statement and metadata
      vault.setActiveWork({
        statementDraft: 'Proof of citizenship witness draft #42',
        tier: 'silent',
      })
      expect(vault.getActiveWork()).toEqual({
        statementDraft: 'Proof of citizenship witness draft #42',
        tier: 'silent',
      })

      // Cross-tab modification occurs
      window.localStorage.setItem(
        VAULT_STORAGE_KEY,
        JSON.stringify({ v: 1, salt: '11', iv: '22', ct: '33' })
      )
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: window.localStorage.getItem(VAULT_STORAGE_KEY),
          storageArea: window.localStorage,
        })
      )

      expect(vault.isStale()).toBe(true)
      const preserved = vault.getPreservedWork()
      expect(preserved?.customData).toEqual({
        statementDraft: 'Proof of citizenship witness draft #42',
        tier: 'silent',
      })
      expect(preserved?.seeds).toEqual(seeds)
    })

    it('recovers via "discard": cleans up preserved work and locks vault', async () => {
      const seeds = { credentialSeed: 'cred', nullifierSeed: 'null' }
      await vault.setup('pass', seeds)

      // Cross-tab modification
      window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify({ v: 1, salt: 'aa', iv: 'bb', ct: 'cc' }))
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: window.localStorage.getItem(VAULT_STORAGE_KEY),
          storageArea: window.localStorage,
        })
      )
      expect(vault.isStale()).toBe(true)

      // User chooses recovery action 'discard'
      await vault.recover('discard')

      expect(vault.isStale()).toBe(false)
      expect(vault.isLocked()).toBe(true)
      expect(vault.getStatus()).toBe('locked')
      expect(vault.hasPreservedWork()).toBe(false)
      expect(vault.getPreservedWork()).toBeNull()
      expect(vault.getSeeds()).toBeNull()
    })

    it('recovers via "overwrite": re-encrypts preserved work and restores unlocked state', async () => {
      const seedsA = { credentialSeed: 'seedA-keep-me', nullifierSeed: 'seedA-nullifier' }
      await vault.setup('originalPass', seedsA)

      // External tab wrote seedsB
      const otherVault = new CredentialVault()
      const seedsB = { credentialSeed: 'seedB-remote', nullifierSeed: 'seedB-nullifier' }
      await otherVault.setup('remotePass', seedsB)
      otherVault.dispose()

      // Dispatch cross-tab storage update
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: window.localStorage.getItem(VAULT_STORAGE_KEY),
          storageArea: window.localStorage,
        })
      )
      expect(vault.isStale()).toBe(true)

      // User chooses to keep local active work and overwrite remote vault
      await vault.recover('overwrite', { password: 'newLocalPass123!' })

      expect(vault.isStale()).toBe(false)
      expect(vault.isLocked()).toBe(false)
      expect(vault.getStatus()).toBe('unlocked')
      expect(vault.hasPreservedWork()).toBe(false)
      expect(vault.getSeeds()).toEqual(seedsA)

      // Verify stored vault now decrypts with newLocalPass123! to seedsA
      const verifyVault = new CredentialVault()
      const unlocked = await verifyVault.unlock('newLocalPass123!')
      expect(unlocked).toBe(true)
      expect(verifyVault.getSeeds()).toEqual(seedsA)
      verifyVault.dispose()
    }, 25000)

    it('recovers via "reload": unlocks new envelope when password is provided', async () => {
      const seedsA = { credentialSeed: 'seedA', nullifierSeed: 'nullA' }
      await vault.setup('passA', seedsA)

      // Another tab sets up passB and seedsB
      const otherVault = new CredentialVault()
      const seedsB = { credentialSeed: 'seedB', nullifierSeed: 'nullB' }
      await otherVault.setup('passB', seedsB)
      otherVault.dispose()

      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: window.localStorage.getItem(VAULT_STORAGE_KEY),
          storageArea: window.localStorage,
        })
      )
      expect(vault.isStale()).toBe(true)

      // User chooses 'reload' and inputs the new password
      const success = await vault.recover('reload', { password: 'passB' })
      expect(success).toBe(true)
      expect(vault.isStale()).toBe(false)
      expect(vault.isLocked()).toBe(false)
      expect(vault.getStatus()).toBe('unlocked')
      expect(vault.getSeeds()).toEqual(seedsB)
      expect(vault.hasPreservedWork()).toBe(false)
    }, 25000)

    it('recovers via "reload" without password: resets to clean locked state', async () => {
      const seedsA = { credentialSeed: 'seedA', nullifierSeed: 'nullA' }
      await vault.setup('passA', seedsA)

      // Cross-tab change
      window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify({ v: 1, salt: 'aa', iv: 'bb', ct: 'cc' }))
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: window.localStorage.getItem(VAULT_STORAGE_KEY),
          storageArea: window.localStorage,
        })
      )

      const success = await vault.recover('reload')
      expect(success).toBe(false) // Not unlocked, but cleanly locked
      expect(vault.isStale()).toBe(false)
      expect(vault.isLocked()).toBe(true)
      expect(vault.getStatus()).toBe('locked')
      expect(vault.hasPreservedWork()).toBe(false)
    })

    it('fails closed when "overwrite" is invoked without a password', async () => {
      const seeds = { credentialSeed: 's1', nullifierSeed: 's2' }
      await vault.setup('pass', seeds)

      window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify({ v: 1, salt: 'aa', iv: 'bb', ct: 'cc' }))
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: window.localStorage.getItem(VAULT_STORAGE_KEY),
          storageArea: window.localStorage,
        })
      )

      await expect(vault.recover('overwrite', { password: '' })).rejects.toThrow(
        'Password required to overwrite vault envelope'
      )

      // Preserved work is still protected and not lost
      expect(vault.isStale()).toBe(true)
      expect(vault.hasPreservedWork()).toBe(true)
      expect(vault.getPreservedWork()?.seeds).toEqual(seeds)
    })

    it('fails closed when "overwrite" is called when no preserved work exists', async () => {
      expect(vault.isStale()).toBe(false)
      await expect(vault.recover('overwrite', { password: 'pw' })).rejects.toThrow(
        'No preserved active work available to overwrite vault'
      )
    })

    it('returns false when "reload" fails due to incorrect password', async () => {
      const seedsA = { credentialSeed: 'seedA', nullifierSeed: 'nullA' }
      await vault.setup('passA', seedsA)

      // Another tab writes new vault
      const otherVault = new CredentialVault()
      await otherVault.setup('passB', { credentialSeed: 'seedB', nullifierSeed: 'nullB' })
      otherVault.dispose()

      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: window.localStorage.getItem(VAULT_STORAGE_KEY),
          storageArea: window.localStorage,
        })
      )

      const success = await vault.recover('reload', { password: 'wrongPassword' })
      expect(success).toBe(false)
      expect(vault.isLocked()).toBe(true)
      expect(vault.isStale()).toBe(false)
    })

    it('detects cross-tab vault deletion/destruction (newValue is null)', async () => {
      const seeds = { credentialSeed: 'c1', nullifierSeed: 'n1' }
      await vault.setup('pass', seeds)

      // Another tab deletes the vault
      window.localStorage.removeItem(VAULT_STORAGE_KEY)
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          oldValue: 'old',
          newValue: null,
          storageArea: window.localStorage,
        })
      )

      expect(vault.isStale()).toBe(true)
      expect(vault.getStaleReason()).toBe('envelope-removed')
      expect(vault.hasVault()).toBe(false)
      expect(vault.getPreservedWork()?.seeds).toEqual(seeds)

      // Active work can be resurrected into a new vault
      await vault.recover('overwrite', { password: 'resurrectPass' })
      expect(vault.hasVault()).toBe(true)
      expect(vault.isLocked()).toBe(false)
      expect(vault.getSeeds()).toEqual(seeds)
    })

    it('detects storage-wide clear (event.key is null)', async () => {
      const seeds = { credentialSeed: 'c1', nullifierSeed: 'n1' }
      await vault.setup('pass', seeds)

      window.localStorage.clear()
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: null,
          oldValue: null,
          newValue: null,
          storageArea: window.localStorage,
        })
      )

      expect(vault.isStale()).toBe(true)
      expect(vault.getStaleReason()).toBe('envelope-removed')
      expect(vault.getPreservedWork()?.seeds).toEqual(seeds)
    })

    it('detects corrupted or unsupported envelope written by another tab', async () => {
      const seeds = { credentialSeed: 'c1', nullifierSeed: 'n1' }
      await vault.setup('pass', seeds)

      window.localStorage.setItem(VAULT_STORAGE_KEY, 'corrupted-payload')
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: 'corrupted-payload',
          storageArea: window.localStorage,
        })
      )

      expect(vault.isStale()).toBe(true)
      expect(vault.getStaleReason()).toBe('envelope-corrupted')
    })

    it('does not invalidate when the stored envelope is identical', async () => {
      const seeds = { credentialSeed: 'c1', nullifierSeed: 'n1' }
      await vault.setup('pass', seeds)

      const currentStored = window.localStorage.getItem(VAULT_STORAGE_KEY)
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: currentStored,
          storageArea: window.localStorage,
        })
      )

      expect(vault.isStale()).toBe(false)
      expect(vault.isLocked()).toBe(false)
      expect(vault.getSeeds()).toEqual(seeds)
    })

    it('does not become stale if vault was already locked when storage changed', async () => {
      expect(vault.isLocked()).toBe(true)

      window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify({ v: 1, salt: 'aa', iv: 'bb', ct: 'cc' }))
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: window.localStorage.getItem(VAULT_STORAGE_KEY),
          storageArea: window.localStorage,
        })
      )

      expect(vault.isStale()).toBe(false)
      expect(vault.isLocked()).toBe(true)
      expect(vault.hasPreservedWork()).toBe(false)
    })

    it('keeps quarantined work for recovery but wipes it after the inactivity timeout', async () => {
      const fastVault = new CredentialVault(10 * 1000) // 10s timeout
      await fastVault.setup('pass', { credentialSeed: 'cred', nullifierSeed: 'null' })

      // Trigger staleness
      window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify({ v: 1, salt: 'aa', iv: 'bb', ct: 'cc' }))
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: VAULT_STORAGE_KEY,
          newValue: window.localStorage.getItem(VAULT_STORAGE_KEY),
          storageArea: window.localStorage,
        })
      )

      expect(fastVault.isStale()).toBe(true)
      expect(fastVault.hasPreservedWork()).toBe(true)

      // Still recoverable before the inactivity limit
      vi.advanceTimersByTime(9 * 1000)
      expect(fastVault.getPreservedWork()?.seeds.credentialSeed).toBe('cred')

      // Plaintext seeds in quarantine are bounded by the same auto-lock as a live session
      vi.advanceTimersByTime(2 * 1000)
      expect(fastVault.hasPreservedWork()).toBe(false)

      fastVault.dispose()
    })

    it('unified handleRecoveryAction executes all actions appropriately', async () => {
      const seeds = { credentialSeed: 'cred', nullifierSeed: 'null' }
      await vault.setup('pass', seeds)

      // Invalidate
      window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify({ v: 1, salt: 'aa', iv: 'bb', ct: 'cc' }))
      vault.checkStaleness()
      expect(vault.isStale()).toBe(true)

      // Overwrite via handleRecoveryAction
      const success = await vault.handleRecoveryAction('overwrite', { password: 'newPassword' })
      expect(success).toBe(true)
      expect(vault.isStale()).toBe(false)
      expect(vault.getSeeds()).toEqual(seeds)
    })

    it('recovery actions lock only locally and never broadcast a cross-tab lock', async () => {
      await vault.setup('pass', { credentialSeed: 'c', nullifierSeed: 'n' })
      window.localStorage.removeItem(VAULT_STORAGE_KEY)
      expect(vault.isStale()).toBe(true)

      const listener = new BroadcastChannel(VAULT_LOCK_CHANNEL_NAME)
      const messages: unknown[] = []
      listener.onmessage = (event) => messages.push(event.data)
      try {
        await vault.recover('discard')
        await vi.advanceTimersByTimeAsync(50)
        expect(messages).toEqual([])
        expect(vault.getStatus()).toBe('locked')
      } finally {
        listener.close()
      }
    })

    it('a cross-tab lock broadcast discards quarantined preserved work', async () => {
      const seeds = { credentialSeed: 'c', nullifierSeed: 'n' }
      await vault.setup('pass', seeds)
      window.localStorage.removeItem(VAULT_STORAGE_KEY)
      expect(vault.isStale()).toBe(true)
      expect(vault.getPreservedWork()?.seeds).toEqual(seeds)
      const preserved = vault.getPreservedWork()!

      const remote = new BroadcastChannel(VAULT_LOCK_CHANNEL_NAME)
      try {
        remote.postMessage('lock')
        await vi.waitFor(() => expect(vault.hasPreservedWork()).toBe(false))
        expect(preserved.seeds.credentialSeed).toBe('')
        expect(vault.getStatus()).toBe('locked')
      } finally {
        remote.close()
      }
    })

    it('vaults on injected storage never become stale', async () => {
      const container = createIsolatedStateContainer()
      const isolated = new CredentialVault({ storage: container })
      try {
        await isolated.setup('pass', { credentialSeed: 'c', nullifierSeed: 'n' })
        container.removeItem(VAULT_STORAGE_KEY)
        window.dispatchEvent(
          new StorageEvent('storage', { key: VAULT_STORAGE_KEY, newValue: null, storageArea: window.localStorage })
        )
        expect(isolated.isStale()).toBe(false)
        expect(isolated.isLocked()).toBe(false)
      } finally {
        isolated.dispose()
      }
    })
  })

  it('should expose a frozen machine-readable vault format compatibility descriptor', () => {
    const descriptor = getVaultFormatCompatibility()
    expect(descriptor).toBe(VAULT_FORMAT_COMPATIBILITY)
    expect(Object.isFrozen(descriptor)).toBe(true)
    expect(Object.isFrozen(descriptor.supportedEnvelopeVersions)).toBe(true)
    expect(Object.isFrozen(descriptor.supportedKdfVersions)).toBe(true)
    expect(Object.isFrozen(descriptor.kdf)).toBe(true)
    expect(Object.isFrozen(descriptor.cipher)).toBe(true)

    expect(descriptor).toEqual({
      storageKey: 'harpocrates:credential-vault',
      backupStorageKey: 'harpocrates:credential-vault:backup',
      currentEnvelopeVersion: 2,
      supportedEnvelopeVersions: [1, 2],
      currentKdfVersion: 'pbkdf2-sha256-v1',
      supportedKdfVersions: ['pbkdf2-sha256-v1'],
      kdf: {
        id: 'pbkdf2-sha256-v1',
        algorithm: 'PBKDF2',
        hash: 'SHA-256',
        iterations: 600000,
        saltBytes: 16,
      },
      cipher: {
        algorithm: 'AES-GCM',
        keyLengthBits: 256,
        ivBytes: 12,
      },
      encoding: 'hex',
    })
  })

  it('should reject non-object envelopes and invalid required hex parameters consistently', async () => {
    expect(() => validateVaultEnvelope(null)).toThrow('Vault corrupted: envelope must be an object')
    expect(() => validateVaultEnvelope([])).toThrow('Vault corrupted: envelope must be an object')

    const validSalt = 'aa'.repeat(16)
    const validIv = 'bb'.repeat(12)
    const validCt = 'cc'.repeat(32)

    expect(validateVaultEnvelope({ v: 1, salt: validSalt, iv: validIv, ct: validCt })).toEqual({
      v: 1,
      salt: validSalt,
      iv: validIv,
      ct: validCt,
    })

    // Wrong salt length
    expect(() => validateVaultEnvelope({ v: 1, salt: 'aabb', iv: validIv, ct: validCt })).toThrow(
      'Unsupported vault parameter: salt must be 16 bytes (32 hex chars)'
    )
    // Non-hex iv
    expect(() => validateVaultEnvelope({ v: 1, salt: validSalt, iv: 'zz'.repeat(12), ct: validCt })).toThrow(
      'Unsupported vault parameter: iv must be a non-empty hex string'
    )
    // Empty or odd-length ct
    expect(() => validateVaultEnvelope({ v: 1, salt: validSalt, iv: validIv, ct: '' })).toThrow(
      'Unsupported vault parameter: ct must be a non-empty hex string'
    )
    expect(() => validateVaultEnvelope({ v: 1, salt: validSalt, iv: validIv, ct: 'abc' })).toThrow(
      'Unsupported vault parameter: ct must be a non-empty hex string'
    )

    // Unlock also rejects mutated required parameters
    window.localStorage.setItem(
      VAULT_FORMAT_COMPATIBILITY.storageKey,
      JSON.stringify({ v: 1, salt: 'deadbeef', iv: validIv, ct: validCt })
    )
    const restoredVault = new CredentialVault()
    await expect(restoredVault.unlock('secret')).rejects.toThrow(
      'Unsupported vault parameter: salt must be 16 bytes (32 hex chars)'
    )
  })

  it('should reject unsupported KDF or cipher parameter overrides consistently', async () => {
    const base = {
      v: 1,
      salt: 'aa'.repeat(16),
      iv: 'bb'.repeat(12),
      ct: 'cc'.repeat(32),
    }

    expect(() => validateVaultEnvelope({ ...base, kdf: 'argon2id-v1' })).toThrow(
      'Unsupported vault parameter: kdf "argon2id-v1"'
    )
    expect(() => validateVaultEnvelope({ ...base, cipher: 'AES-CBC' })).toThrow(
      'Unsupported vault parameter: cipher "AES-CBC"'
    )
    expect(() => validateVaultEnvelope({ ...base, iterations: 1000 })).toThrow(
      'Unsupported vault parameter: iterations "1000"'
    )
    expect(() => validateVaultEnvelope({ ...base, hash: 'SHA-512' })).toThrow(
      'Unsupported vault parameter: hash "SHA-512"'
    )
    expect(() => validateVaultEnvelope({ ...base, keyLengthBits: 128 })).toThrow(
      'Unsupported vault parameter: keyLengthBits "128"'
    )

    // Matching explicit parameters are accepted
    expect(
      validateVaultEnvelope({
        ...base,
        kdf: 'pbkdf2-sha256-v1',
        cipher: 'AES-GCM',
        iterations: 600000,
        hash: 'SHA-256',
        keyLengthBits: 256,
      })
    ).toMatchObject(base)
  })

  it('should reject v2 envelopes with weakened or unknown KDF parameters', () => {
    const v2 = {
      v: 2,
      kdf: 'PBKDF2-SHA256',
      iterations: 600000,
      cipher: 'AES-GCM-256',
      salt: 'aa'.repeat(16),
      iv: 'bb'.repeat(12),
      ct: 'cc'.repeat(32),
    }
    expect(validateVaultEnvelope(v2)).toEqual(v2)
    expect(() => validateVaultEnvelope({ ...v2, iterations: 1 })).toThrow('Unsupported vault parameter: iterations "1"')
    expect(() => validateVaultEnvelope({ ...v2, kdf: 'scrypt' })).toThrow('Unsupported vault parameter: kdf "scrypt"')
    expect(() => validateVaultEnvelope({ ...v2, cipher: 'AES-CBC' })).toThrow('Unsupported vault parameter: cipher "AES-CBC"')
  })

    it('should apply version, override, size and encoding checks in fail-closed order', () => {
    const salt = 'aa'.repeat(16)
    const iv = 'bb'.repeat(12)
    const oversizedCt = 'cc'.repeat(MAX_VAULT_CIPHERTEXT_BYTES + 1)

    expect(() =>
      validateVaultEnvelope({ v: 99, kdf: 'argon2id-v1', salt, iv, ct: oversizedCt }),
    ).toThrow('Unsupported vault version: 99')

    expect(() =>
      validateVaultEnvelope({ v: 2, kdf: 'argon2id-v1', salt, iv, ct: oversizedCt }),
    ).toThrow('Unsupported vault parameter: kdf "argon2id-v1"')

    expect(() => validateVaultEnvelope({ v: 1, salt: 'zz', iv, ct: oversizedCt })).toThrow(
      VaultEnvelopeSizeError,
    )
    expect(() => validateVaultEnvelope({ v: 1, salt: 'zz', iv, ct: oversizedCt })).toThrow(
      `Vault ciphertext exceeds maximum size of ${MAX_VAULT_CIPHERTEXT_BYTES} bytes (got ${MAX_VAULT_CIPHERTEXT_BYTES + 1} bytes)`,
    )

    expect(() =>
      validateVaultEnvelope({ v: 1, salt: 'zz', iv, ct: 'cc'.repeat(32) }),
    ).toThrow('Unsupported vault parameter: salt must be a non-empty hex string')
  })

  it('should lock when another tab broadcasts a vault lock and broadcast its own lock', async () => {
    const vault = new CredentialVault()
    await vault.setup('broadcast-pass', { credentialSeed: 'c-seed', nullifierSeed: 'n-seed' })
    expect(vault.isLocked()).toBe(false)

    const otherTab = new BroadcastChannel(VAULT_LOCK_CHANNEL_NAME)
    try {
      const remote = new BroadcastChannel(VAULT_LOCK_CHANNEL_NAME)
      remote.postMessage('ignored')
      remote.postMessage('lock')
      await vi.waitFor(() => expect(vault.isLocked()).toBe(true))
      remote.close()

      await vault.unlock('broadcast-pass')
      expect(vault.isLocked()).toBe(false)
      const lockSeen = new Promise((resolve) => {
        otherTab.onmessage = (event) => resolve(event.data)
      })
      vault.lock()
      await expect(lockSeen).resolves.toBe('lock')
    } finally {
      otherTab.close()
    }
  })

  it('should redact private vault values from setup encryption and storage errors', async () => {
    const seeds = { credentialSeed: 'cred-secret-xyz', nullifierSeed: 'null-secret-abc' }
    const nestedCause = new Error('inner crypto failure with mySecretPass! and cred-secret-xyz')
    const encryptErr = Object.assign(new Error('encrypt failed for null-secret-abc'), {
      name: 'OperationError',
      cause: nestedCause,
    })

    vi.spyOn(crypto.subtle, 'encrypt').mockRejectedValueOnce(encryptErr)

    let caught: unknown
    try {
      await vault.setup('mySecretPass!', seeds)
    } catch (err) {
      caught = err
    }

    expect(caught).toBeInstanceOf(VaultStorageError)
    const serialized = JSON.stringify(caught)
    expect(serialized).not.toContain('mySecretPass!')
    expect(serialized).not.toContain('cred-secret-xyz')
    expect(serialized).not.toContain('null-secret-abc')

    const parsed = JSON.parse(serialized)
    expect(parsed.code).toBe('VAULT_ENCRYPTION_FAILED')
    expect(parsed.operation).toBe('setup')
    expect(parsed.redacted).toBe(true)
    expect(parsed.cause).toEqual({
      name: 'OperationError',
      code: 'VAULT_DECRYPTION_FAILED',
      redacted: true,
      cause: {
        name: 'Error',
        code: 'VAULT_ENCRYPTION_FAILED',
        redacted: true,
      },
    })
  })

  it('should redact nested storage errors during unlock', async () => {
    const securityErr = Object.assign(new Error('SecurityError: blocked reading cred-secret-xyz'), {
      name: 'SecurityError',
    })
    vi.spyOn(window.localStorage, 'getItem').mockImplementationOnce(() => {
      throw securityErr
    })

    let caught: unknown
    try {
      await vault.unlock('mySecretPass!')
    } catch (err) {
      caught = err
    }

    expect(caught).toBeInstanceOf(VaultStorageError)
    const serialized = JSON.stringify(caught)
    expect(serialized).not.toContain('cred-secret-xyz')
    expect(serialized).not.toContain('mySecretPass!')
    expect(JSON.parse(serialized)).toMatchObject({
      name: 'VaultStorageError',
      code: 'STORAGE_UNAVAILABLE',
      operation: 'unlock',
      redacted: true,
      cause: {
        name: 'SecurityError',
        code: 'STORAGE_UNAVAILABLE',
        redacted: true,
      },
    })
  })

  it('should export and import a valid vault envelope', async () => {
    const seeds = { credentialSeed: 'export-cred', nullifierSeed: 'export-null' }
    await vault.setup('passphrase-1', seeds)

    const exported = vault.exportEnvelope()
    expect(exported).not.toBeNull()

    window.localStorage.clear()
    const targetVault = new CredentialVault()
    expect(targetVault.hasVault()).toBe(false)

    const imported = await targetVault.importEnvelope(exported!, 'passphrase-1')
    expect(imported).toBe(true)
    expect(targetVault.isLocked()).toBe(false)
    expect(targetVault.hasVault()).toBe(true)
    expect(targetVault.getSeeds()).toEqual(seeds)
  })

  it('should accept an imported envelope at the exact MAX_VAULT_ENVELOPE_BYTES boundary', async () => {
    const seeds = { credentialSeed: 'boundary-cred', nullifierSeed: 'boundary-null' }
    await vault.setup('boundary-pass', seeds)
    const exported = vault.exportEnvelope()!

    const padLength = MAX_VAULT_ENVELOPE_BYTES - new TextEncoder().encode(exported).byteLength
    expect(padLength).toBeGreaterThan(0)
    const exactBoundaryEnvelope = `${exported}${' '.repeat(padLength)}`
    expect(new TextEncoder().encode(exactBoundaryEnvelope).byteLength).toBe(MAX_VAULT_ENVELOPE_BYTES)

    window.localStorage.clear()
    const targetVault = new CredentialVault()
    const imported = await targetVault.importEnvelope(exactBoundaryEnvelope, 'boundary-pass')
    expect(imported).toBe(true)
    expect(targetVault.getSeeds()).toEqual(seeds)
  })

  it('should reject oversized imported envelope before key derivation and preserve existing vault', async () => {
    const existingSeeds = { credentialSeed: 'keep-cred', nullifierSeed: 'keep-null' }
    await vault.setup('existing-pass', existingSeeds)
    const existingStored = window.localStorage.getItem('harpocrates:credential-vault')!

    const importKeySpy = vi.spyOn(crypto.subtle, 'importKey')
    const deriveKeySpy = vi.spyOn(crypto.subtle, 'deriveKey')

    const oversized = `${existingStored}${' '.repeat(MAX_VAULT_ENVELOPE_BYTES - existingStored.length + 1)}`
    expect(new TextEncoder().encode(oversized).byteLength).toBe(MAX_VAULT_ENVELOPE_BYTES + 1)

    await expect(vault.importEnvelope(oversized, 'any-pass')).rejects.toBeInstanceOf(VaultEnvelopeSizeError)
    expect(importKeySpy).not.toHaveBeenCalled()
    expect(deriveKeySpy).not.toHaveBeenCalled()

    // Existing encrypted vault and in-memory state are preserved
    expect(window.localStorage.getItem('harpocrates:credential-vault')).toBe(existingStored)
    expect(vault.isLocked()).toBe(false)
    expect(vault.getSeeds()).toEqual(existingSeeds)

    const freshVault = new CredentialVault()
    await expect(freshVault.unlock('existing-pass')).resolves.toBe(true)
    expect(freshVault.getSeeds()).toEqual(existingSeeds)
  })

  it('should reject multi-byte UTF-8 envelope exceeding MAX_VAULT_ENVELOPE_BYTES before key derivation', async () => {
    const existingSeeds = { credentialSeed: 'utf8-cred', nullifierSeed: 'utf8-null' }
    await vault.setup('utf8-pass', existingSeeds)
    const existingStored = window.localStorage.getItem('harpocrates:credential-vault')!

    const importKeySpy = vi.spyOn(crypto.subtle, 'importKey')
    const deriveKeySpy = vi.spyOn(crypto.subtle, 'deriveKey')

    // Each 'é' is 1 UTF-16 code unit but 2 UTF-8 bytes, so .length <= max while UTF-8 bytes > max
    const multiByteOversized = 'é'.repeat(Math.floor(MAX_VAULT_ENVELOPE_BYTES / 2) + 1)
    expect(multiByteOversized.length).toBeLessThanOrEqual(MAX_VAULT_ENVELOPE_BYTES)
    expect(new TextEncoder().encode(multiByteOversized).byteLength).toBeGreaterThan(MAX_VAULT_ENVELOPE_BYTES)

    await expect(vault.importEnvelope(multiByteOversized, 'any-pass')).rejects.toBeInstanceOf(VaultEnvelopeSizeError)
    expect(importKeySpy).not.toHaveBeenCalled()
    expect(deriveKeySpy).not.toHaveBeenCalled()
    expect(window.localStorage.getItem('harpocrates:credential-vault')).toBe(existingStored)
  })

  it('should enforce MAX_VAULT_CIPHERTEXT_BYTES boundary before decoding ciphertext or deriving keys', async () => {
    const existingSeeds = { credentialSeed: 'ct-cred', nullifierSeed: 'ct-null' }
    await vault.setup('ct-pass', existingSeeds)
    const existingStored = window.localStorage.getItem('harpocrates:credential-vault')!

    const validSalt = 'aa'.repeat(16)
    const validIv = 'bb'.repeat(12)

    // Exact ciphertext byte limit passes parseVaultEnvelope
    const exactCtEnvelope = JSON.stringify({
      v: 1,
      salt: validSalt,
      iv: validIv,
      ct: 'cc'.repeat(MAX_VAULT_CIPHERTEXT_BYTES),
    })
    expect(parseVaultEnvelope(exactCtEnvelope).ct.length).toBe(MAX_VAULT_CIPHERTEXT_BYTES * 2)

    // One byte over ciphertext limit is rejected before PBKDF2 even when outer JSON < MAX_VAULT_ENVELOPE_BYTES
    const oversizedCtEnvelope = JSON.stringify({
      v: 1,
      salt: validSalt,
      iv: validIv,
      ct: 'cc'.repeat(MAX_VAULT_CIPHERTEXT_BYTES + 1),
    })
    expect(new TextEncoder().encode(oversizedCtEnvelope).byteLength).toBeLessThan(MAX_VAULT_ENVELOPE_BYTES)

    const importKeySpy = vi.spyOn(crypto.subtle, 'importKey')
    const deriveKeySpy = vi.spyOn(crypto.subtle, 'deriveKey')

    await expect(vault.importEnvelope(oversizedCtEnvelope, 'any-pass')).rejects.toBeInstanceOf(
      VaultEnvelopeSizeError
    )
    expect(importKeySpy).not.toHaveBeenCalled()
    expect(deriveKeySpy).not.toHaveBeenCalled()
    expect(window.localStorage.getItem('harpocrates:credential-vault')).toBe(existingStored)
  })

  it('should preserve existing encrypted vault when import fails with wrong password or malformed input', async () => {
    const existingSeeds = { credentialSeed: 'orig-cred', nullifierSeed: 'orig-null' }
    await vault.setup('orig-pass', existingSeeds)
    const existingStored = window.localStorage.getItem('harpocrates:credential-vault')!

    // Prepare a second valid envelope in an isolated vault
    const otherSeeds = { credentialSeed: 'other-cred', nullifierSeed: 'other-null' }
    const tempVault = new CredentialVault()
    await tempVault.setup('other-pass', otherSeeds)
    const otherEnvelope = tempVault.exportEnvelope()!

    // Restore original encrypted vault into localStorage
    window.localStorage.setItem('harpocrates:credential-vault', existingStored)

    // Wrong password on valid-sized envelope returns false and preserves original vault
    await expect(vault.importEnvelope(otherEnvelope, 'wrong-pass')).resolves.toBe(false)
    expect(window.localStorage.getItem('harpocrates:credential-vault')).toBe(existingStored)
    expect(vault.getSeeds()).toEqual(existingSeeds)

    // Malformed hex encoding throws before key derivation and preserves original vault
    const deriveKeySpy = vi.spyOn(crypto.subtle, 'deriveKey')
    const badHexEnvelope = JSON.stringify({
      v: 1,
      salt: 'zz'.repeat(16),
      iv: 'bb'.repeat(12),
      ct: 'cc'.repeat(32),
    })
    await expect(vault.importEnvelope(badHexEnvelope, 'orig-pass')).rejects.toThrow(
      'Unsupported vault parameter: salt'
    )
    expect(deriveKeySpy).not.toHaveBeenCalled()
    expect(window.localStorage.getItem('harpocrates:credential-vault')).toBe(existingStored)
  })

  it('should reject oversized stored vault envelope during unlock before key derivation', async () => {
    const oversizedStored = JSON.stringify({
      v: 1,
      salt: 'aa'.repeat(16),
      iv: 'bb'.repeat(12),
      ct: 'cc'.repeat(MAX_VAULT_ENVELOPE_BYTES),
    })
    window.localStorage.setItem('harpocrates:credential-vault', oversizedStored)

    const importKeySpy = vi.spyOn(crypto.subtle, 'importKey')
    const deriveKeySpy = vi.spyOn(crypto.subtle, 'deriveKey')

    const restoredVault = new CredentialVault()
    await expect(restoredVault.unlock('secret')).rejects.toBeInstanceOf(VaultEnvelopeSizeError)
    expect(importKeySpy).not.toHaveBeenCalled()
    expect(deriveKeySpy).not.toHaveBeenCalled()
    expect(window.localStorage.getItem('harpocrates:credential-vault')).toBe(oversizedStored)
  })

  describe('staged format migration (v1 -> v2)', () => {
    it('decrypts and validates in isolated memory, verifies v2, and replaces v1 storage', async () => {
      const seeds = { credentialSeed: 'legacy-cred-1', nullifierSeed: 'legacy-null-2' }
      const legacyRaw = await createLegacyV1Envelope('migration-pass', seeds)
      window.localStorage.setItem(VAULT_STORAGE_KEY, legacyRaw)

      const migrator = new CredentialVault()
      expect(migrator.getVaultVersion()).toBe(VAULT_VERSION_V1)
      expect(migrator.needsMigration()).toBe(true)

      const result = await migrator.migrate('migration-pass')
      expect(result).toEqual({
        migrated: true,
        fromVersion: VAULT_VERSION_V1,
        toVersion: VAULT_VERSION,
      })

      // Migration operates in isolated memory and leaves the vault locked.
      expect(migrator.isLocked()).toBe(true)
      expect(migrator.getSeeds()).toBeNull()
      expect(migrator.hasBackup()).toBe(false)
      expect(migrator.getVaultVersion()).toBe(VAULT_VERSION)
      expect(migrator.needsMigration()).toBe(false)

      const storedAfter = JSON.parse(window.localStorage.getItem(VAULT_STORAGE_KEY)!)
      expect(storedAfter.v).toBe(VAULT_VERSION)
      expect(storedAfter.kdf).toBe('PBKDF2-SHA256')
      expect(storedAfter.cipher).toBe('AES-GCM-256')

      // Unlocking the migrated v2 vault returns the exact original seeds.
      expect(await migrator.unlock('migration-pass')).toBe(true)
      expect(migrator.getSeeds()).toEqual(seeds)

      // Subsequent migrate() call is a no-op.
      const second = await migrator.migrate('migration-pass')
      expect(second).toEqual({
        migrated: false,
        fromVersion: VAULT_VERSION,
        toVersion: VAULT_VERSION,
      })
    }, 20000)

    it('automatically stages migration during unlock of a legacy v1 vault', async () => {
      const seeds = { credentialSeed: 'auto-cred', nullifierSeed: 'auto-null' }
      const legacyRaw = await createLegacyV1Envelope('auto-pass', seeds)
      window.localStorage.setItem(VAULT_STORAGE_KEY, legacyRaw)

      const restored = new CredentialVault()
      expect(await restored.unlock('auto-pass')).toBe(true)
      expect(restored.getSeeds()).toEqual(seeds)
      expect(restored.getVaultVersion()).toBe(VAULT_VERSION)
      expect(restored.hasBackup()).toBe(false)
    }, 20000)

    it('preserves the previous v1 envelope when unlocking with the wrong password', async () => {
      const seeds = { credentialSeed: 'keep-cred', nullifierSeed: 'keep-null' }
      const legacyRaw = await createLegacyV1Envelope('right-pass', seeds)
      window.localStorage.setItem(VAULT_STORAGE_KEY, legacyRaw)

      const restored = new CredentialVault()
      expect(await restored.unlock('wrong-pass')).toBe(false)
      expect(restored.isLocked()).toBe(true)
      expect(window.localStorage.getItem(VAULT_STORAGE_KEY)).toBe(legacyRaw)
      expect(window.localStorage.getItem(VAULT_BACKUP_STORAGE_KEY)).toBeNull()
    })

    it('fails closed and preserves v1 storage when decrypted payload fails validation', async () => {
      const legacyRaw = await createLegacyV1Envelope('valid-pass', {
        credentialSeed: '',
        nullifierSeed: 'only-one-seed',
      })
      window.localStorage.setItem(VAULT_STORAGE_KEY, legacyRaw)

      const migrator = new CredentialVault()
      await expect(migrator.migrate('valid-pass')).rejects.toThrow(VaultValidationError)
      expect(migrator.isLocked()).toBe(true)
      expect(window.localStorage.getItem(VAULT_STORAGE_KEY)).toBe(legacyRaw)
      expect(window.localStorage.getItem(VAULT_BACKUP_STORAGE_KEY)).toBeNull()
    })

    it('preserves the previous v1 envelope when staged v2 verification fails', async () => {
      const seeds = { credentialSeed: 'verify-cred', nullifierSeed: 'verify-null' }
      const legacyRaw = await createLegacyV1Envelope('verify-pass', seeds)
      window.localStorage.setItem(VAULT_STORAGE_KEY, legacyRaw)

      const migrator = new CredentialVault()
      await expect(
        migrator.migrate('verify-pass', {
          verifyEnvelope: async () => {
            throw new VaultMigrationError('Simulated verification failure')
          },
        })
      ).rejects.toThrow('Simulated verification failure')

      expect(migrator.isLocked()).toBe(true)
      expect(window.localStorage.getItem(VAULT_STORAGE_KEY)).toBe(legacyRaw)
      expect(window.localStorage.getItem(VAULT_BACKUP_STORAGE_KEY)).toBeNull()
    })

    it('preserves the previous encrypted envelope if replacing primary storage fails', async () => {
      const seeds = { credentialSeed: 'disk-cred', nullifierSeed: 'disk-null' }
      const legacyRaw = await createLegacyV1Envelope('disk-pass', seeds)

      const backing = new Map<string, string>([[VAULT_STORAGE_KEY, legacyRaw]])
      let failPrimaryWrite = true
      const flakyStorage: SafeStorageLike = {
        getItem: (key) => backing.get(key) ?? null,
        setItem: (key, value) => {
          if (key === VAULT_STORAGE_KEY && failPrimaryWrite) {
            failPrimaryWrite = false
            throw new Error('QuotaExceededError')
          }
          backing.set(key, value)
        },
        removeItem: (key) => {
          backing.delete(key)
        },
      }

      const migrator = new CredentialVault({ storage: flakyStorage })
      await expect(migrator.migrate('disk-pass')).rejects.toThrow(VaultMigrationError)
      expect(migrator.isLocked()).toBe(true)
      expect(backing.get(VAULT_STORAGE_KEY)).toBe(legacyRaw)
      expect(backing.get(VAULT_BACKUP_STORAGE_KEY)).toBe(legacyRaw)
    }, 20000)
  })

  it('should validate envelope structure and reject invalid parameters', () => {
    expect(() => validateVaultEnvelope(null)).toThrow('Vault corrupted: envelope must be an object')
    expect(() => validateVaultEnvelope([])).toThrow('Vault corrupted: envelope must be an object')
    expect(() => validateVaultEnvelope({ v: 3, salt: 'aa', iv: 'bb', ct: 'cc' })).toThrow('Unsupported vault version: 3')
    expect(() => validateVaultEnvelope({ v: 1, salt: 'odd', iv: 'bb', ct: 'cc' })).toThrow('salt must be a non-empty hex string')
    expect(() => validateVaultEnvelope({ v: 1, salt: 'aa'.repeat(16), iv: '', ct: 'cc' })).toThrow('iv must be a non-empty hex string')
    expect(() =>
      validateVaultEnvelope({ v: 1, salt: 'aa'.repeat(16), iv: 'bb'.repeat(12), ct: 'not-hex!' })
    ).toThrow('ct must be a non-empty hex string')

    const valid: VaultEnvelope = { v: 1, salt: 'aa'.repeat(16), iv: 'bb'.repeat(12), ct: 'cc'.repeat(32) }
    expect(validateVaultEnvelope(valid)).toEqual(valid)
  })

  it('should export and import vault through isolated containers', async () => {
    const isolatedContainer = createIsolatedStateContainer()
    const isolatedVault = new CredentialVault({ storage: isolatedContainer })

    // Exporting an empty vault throws
    expect(() => isolatedVault.exportVault()).toThrow('Vault is empty')

    const seeds = { credentialSeed: 'isolated-cred', nullifierSeed: 'isolated-null' }
    await isolatedVault.setup('testPass123!', seeds)

    const envelope = isolatedVault.exportVault()
    expect(envelope.v).toBe(VAULT_VERSION)
    expect(envelope.salt).toBeDefined()
    expect(envelope.iv).toBeDefined()
    expect(envelope.ct).toBeDefined()

    // Import into a target container
    const targetContainer = createIsolatedStateContainer()
    const targetVault = new CredentialVault({ storage: targetContainer })
    expect(targetVault.hasVault()).toBe(false)

    targetVault.importVault(envelope)
    expect(targetVault.hasVault()).toBe(true)
    expect(targetVault.isLocked()).toBe(true)

    // Unlocking target vault restores identical seeds
    const unlocked = await targetVault.unlock('testPass123!')
    expect(unlocked).toBe(true)
    expect(targetVault.getSeeds()).toEqual(seeds)

    // Window localStorage was not touched
    expect(window.localStorage.getItem('harpocrates:credential-vault')).toBeNull()
  })

  it('should reject importing malformed or corrupted envelopes', async () => {
    const isolatedContainer = createIsolatedStateContainer()
    const isolatedVault = new CredentialVault({ storage: isolatedContainer })

    expect(() => isolatedVault.importVault('invalid-json')).toThrow('Vault corrupted: unable to parse envelope')
    expect(() => isolatedVault.importVault({ v: 1, salt: 'invalid', iv: 'aa', ct: 'bb' } as unknown as VaultEnvelope))
      .toThrow('Unsupported vault parameter: salt must be a non-empty hex string')
  })
})

describe('Vault Recovery Rehearsal with Synthetic Material', () => {
  it('does not broadcast a cross-tab lock from isolated rehearsal vaults', async () => {
    const listener = new BroadcastChannel(VAULT_LOCK_CHANNEL_NAME)
    const messages: unknown[] = []
    listener.onmessage = (event) => messages.push(event.data)
    try {
      await rehearseVaultRecovery({ markCompleted: false })
      await new Promise((resolve) => setTimeout(resolve, 50))
      expect(messages).toEqual([])
    } finally {
      listener.close()
    }
  })

  beforeEach(() => {
    window.localStorage.clear()
    vi.useRealTimers()
  })

  afterEach(() => {
    window.localStorage.clear()
  })

  it('should execute a successful one-time vault recovery rehearsal without touching live credentials', async () => {
    // 1. Arrange: Setup existing real private credentials in window.localStorage
    const realSeeds = { credentialSeed: 'real-production-secret-1', nullifierSeed: 'real-production-secret-2' }
    const realVault = new CredentialVault()
    await realVault.setup('realMasterPassword#1', realSeeds)
    const initialRealEnvelope = window.localStorage.getItem('harpocrates:credential-vault')
    expect(initialRealEnvelope).not.toBeNull()

    // Status is initially false
    expect(hasVaultRecoveryRehearsed()).toBe(false)

    // 2. Act: Perform recovery rehearsal with synthetic material
    const result = await rehearseVaultRecovery()

    // 3. Assert: Verify rehearsal results
    expect(result.success).toBe(true)
    expect(result.syntheticSeedsVerified).toBe(true)
    expect(result.isolatedExportVerified).toBe(true)
    expect(result.isolatedImportVerified).toBe(true)
    expect(result.originalCredentialsUntouched).toBe(true)
    expect(result.rehearsalCompleted).toBe(true)
    expect(result.exportedEnvelope.v).toBe(VAULT_VERSION)
    expect(result.timestamp).toBeGreaterThan(0)

    // 4. Assert: Plaintext privacy - synthetic material never exposed unencrypted
    const exportedJson = JSON.stringify(result.exportedEnvelope)
    expect(exportedJson).not.toContain('synth_cred_')
    expect(exportedJson).not.toContain('synth_null_')

    // 5. Assert: Active user's real private credentials remain strictly unchanged and functional
    const postRehearsalEnvelope = window.localStorage.getItem('harpocrates:credential-vault')
    expect(postRehearsalEnvelope).toBe(initialRealEnvelope)

    // User can still unlock their real vault with their real password
    const restoredRealVault = new CredentialVault()
    const unlockedReal = await restoredRealVault.unlock('realMasterPassword#1')
    expect(unlockedReal).toBe(true)
    expect(restoredRealVault.getSeeds()).toEqual(realSeeds)

    // 6. Assert: One-time status is tracked in safe UI preferences
    expect(hasVaultRecoveryRehearsed()).toBe(true)

    // Resetting works
    resetVaultRecoveryRehearsal()
    expect(hasVaultRecoveryRehearsed()).toBe(false)
  }, 30000)

  it('should support instance method rehearseRecovery with custom synthetic material', async () => {
    const vaultInstance = new CredentialVault()
    const customSynthetic = {
      credentialSeed: 'synth_custom_credential_material_123',
      nullifierSeed: 'synth_custom_nullifier_material_456',
    }

    const result = await vaultInstance.rehearseRecovery({
      syntheticMaterial: customSynthetic,
      passphrase: 'RehearsalPassphrase#2026',
    })

    expect(result.success).toBe(true)
    expect(result.syntheticSeedsVerified).toBe(true)
    expect(result.isolatedExportVerified).toBe(true)
    expect(result.isolatedImportVerified).toBe(true)
    expect(result.originalCredentialsUntouched).toBe(true)
  }, 30000)

  it('should fail closed when recovery rehearsal passphrase does not match', async () => {
    const isolatedSource = createIsolatedStateContainer()
    const isolatedTarget = createIsolatedStateContainer()

    // Attempting rehearsal with an invalid unlock attempt
    const customSynthetic = {
      credentialSeed: 'synth_fail_cred_1',
      nullifierSeed: 'synth_fail_null_2',
    }

    // Set up source vault
    const sourceVault = new CredentialVault(15 * 60 * 1000, isolatedSource)
    await sourceVault.setup('correctPassphrase', customSynthetic)
    const exported = sourceVault.exportVault()

    // Import into target
    const destVault = new CredentialVault(15 * 60 * 1000, isolatedTarget)
    destVault.importVault(exported)

    // Attempt unlock with wrong passphrase
    const unlockSuccess = await destVault.unlock('wrongPassphrase')
    expect(unlockSuccess).toBe(false)
    expect(destVault.isLocked()).toBe(true)
    expect(destVault.getSeeds()).toBeNull()
  }, 30000)

  it('should fail closed if ciphertext in exported envelope is tampered', async () => {
    const isolatedSource = createIsolatedStateContainer()
    const isolatedTarget = createIsolatedStateContainer()

    const sourceVault = new CredentialVault(15 * 60 * 1000, isolatedSource)
    await sourceVault.setup('testPass', {
      credentialSeed: 'synth_1',
      nullifierSeed: 'synth_2',
    })

    const exported = sourceVault.exportVault()

    // Tamper ciphertext
    const tamperedCt = exported.ct.slice(0, -2) + (exported.ct.endsWith('00') ? 'ff' : '00')
    const tamperedEnvelope = { ...exported, ct: tamperedCt }

    const destVault = new CredentialVault(15 * 60 * 1000, isolatedTarget)
    destVault.importVault(tamperedEnvelope)

    // Decryption fails with invalid ciphertext
    const unlockSuccess = await destVault.unlock('testPass')
    expect(unlockSuccess).toBe(false)
    expect(destVault.isLocked()).toBe(true)
    expect(destVault.getSeeds()).toBeNull()
  }, 30000)

  describe('backup export preview and destination selection', () => {
    let vault: CredentialVault

    beforeEach(() => {
      window.localStorage.clear()
      vault = new CredentialVault()
    })

    afterEach(() => {
      vault.lock()
    })

    it('returns envelope version and nonsecret compatibility metadata even when locked', async () => {
      const seeds = {
        credentialSeed: 'synthetic-cred-seed-secret-01',
        nullifierSeed: 'synthetic-null-seed-secret-02',
      }
      await vault.setup('synthetic-passphrase-99!', seeds)
      vault.lock()

      const storedRaw = window.localStorage.getItem('harpocrates:credential-vault')!
      const storedEnvelope = JSON.parse(storedRaw) as { salt: string; iv: string; ct: string }

      const preview = vault.getBackupExportPreview()
      expect(preview.ok).toBe(true)
      if (!preview.ok) return

      expect(preview.requiresDestinationSelection).toBe(true)
      expect(preview.metadata).toMatchObject({
        envelopeVersion: VAULT_VERSION,
        compatible: true,
        kdf: 'PBKDF2-SHA256',
        kdfIterations: 600000,
        cipher: 'AES-256-GCM',
        saltBytes: 16,
        ivBytes: 12,
        containsSecretsInPreview: false,
      })
      expect(preview.metadata.ciphertextBytes).toBeGreaterThan(0)
      expect(preview.metadata.encryptedPayloadBytes).toBeGreaterThan(0)

      // Ensure no secret or raw cryptographic field values leak into preview metadata
      const serializedPreview = JSON.stringify(preview)
      expect(serializedPreview).not.toContain(seeds.credentialSeed)
      expect(serializedPreview).not.toContain(seeds.nullifierSeed)
      expect(serializedPreview).not.toContain('synthetic-passphrase-99!')
      expect(serializedPreview).not.toContain(storedEnvelope.salt)
      expect(serializedPreview).not.toContain(storedEnvelope.iv)
      expect(serializedPreview).not.toContain(storedEnvelope.ct)
    })

    it('fails closed when no vault exists, envelope is corrupted, or version is unsupported', () => {
      expect(vault.getBackupExportPreview()).toMatchObject({
        ok: false,
        code: 'NO_VAULT',
      })

      expect(buildVaultBackupPreview('not-json')).toMatchObject({
        ok: false,
        code: 'CORRUPTED_ENVELOPE',
      })

      expect(
        buildVaultBackupPreview(JSON.stringify({ v: 3, salt: 'aa', iv: 'bb', ct: 'cc' })),
      ).toMatchObject({
        ok: false,
        code: 'UNSUPPORTED_VERSION',
        envelopeVersion: 3,
      })

      expect(
        buildVaultBackupPreview(JSON.stringify({ v: 1, salt: 'not-hex!', iv: 'bb', ct: 'cc' })),
      ).toMatchObject({
        ok: false,
        code: 'INVALID_ENVELOPE_FIELDS',
        envelopeVersion: 1,
      })
    })

    it('requires explicit user selection of a valid encrypted export destination', async () => {
      const seeds = { credentialSeed: 'cred-export', nullifierSeed: 'null-export' }
      await vault.setup('export-passphrase', seeds)

      expect(vault.prepareEncryptedBackupExport(null)).toMatchObject({
        ok: false,
        code: 'DESTINATION_REQUIRED',
      })
      expect(vault.prepareEncryptedBackupExport(undefined)).toMatchObject({
        ok: false,
        code: 'DESTINATION_REQUIRED',
      })
      expect(
        vault.prepareEncryptedBackupExport('unknown-dest' as unknown as VaultExportDestination),
      ).toMatchObject({
        ok: false,
        code: 'INVALID_DESTINATION',
      })

      const result = vault.prepareEncryptedBackupExport('file-download')
      expect(result.ok).toBe(true)
      if (!result.ok) return

      expect(result.destination).toBe('file-download')
      expect(result.metadata.envelopeVersion).toBe(VAULT_VERSION)
      expect(result.serializedEnvelope).toBe(
        window.localStorage.getItem('harpocrates:credential-vault'),
      )
    })
  })
})
