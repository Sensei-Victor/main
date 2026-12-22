/**
 * Tests for the network mismatch detection utility.
 *
 * Covers the acceptance criteria:
 *  - Testnet passphrase matches contract passphrase → no mismatch (positive case)
 *  - Wallet on Mainnet while contract is on Testnet → blocked with guidance
 *  - Wallet returns empty string (locked / unsupported extension) → blocked with guidance
 *  - Wallet returns null or undefined → blocked with same guidance as empty string
 *  - Any future unknown passphrase is rendered as a labelled custom network with a bounded preview
 *  - assertNetworkMatch throws NetworkMismatchError on mismatch
 *  - assertNetworkMatch does not throw on match
 */

import { describe, it, expect } from 'vitest'
import {
  checkNetworkMatch,
  isKnownNetworkPassphrase,
  networkName,
  assertNetworkMatch,
  NetworkMismatchError,
  MAX_CUSTOM_PASSPHRASE_PREVIEW_LENGTH,
} from './networkGuard'

// Network passphrases used by the Stellar SDK.
const TESTNET = 'Test SDF Network ; September 2015'
const MAINNET = 'Public Global Stellar Network ; September 2015'
const FUTURENET = 'Test SDF Future Network ; October 2022'
const SANDBOX = 'Local Sandbox Stellar Network ; September 2022'
const STANDALONE = 'Standalone Network ; February 2017'
const UNKNOWN = 'My Private Network ; January 2024'

// ── networkName ────────────────────────────────────────────────────────────

describe('networkName', () => {
  it('returns "Testnet" for the testnet passphrase', () => {
    expect(networkName(TESTNET)).toBe('Testnet')
  })

  it('returns "Mainnet" for the public network passphrase', () => {
    expect(networkName(MAINNET)).toBe('Mainnet')
  })

  it('returns "Futurenet" for the futurenet passphrase', () => {
    expect(networkName(FUTURENET)).toBe('Futurenet')
  })

  it('returns "Sandbox" for the sandbox passphrase', () => {
    expect(networkName(SANDBOX)).toBe('Sandbox')
  })

  it('returns "Standalone" for the standalone passphrase', () => {
    expect(networkName(STANDALONE)).toBe('Standalone')
  })

  it('labels short unknown passphrases as a custom network', () => {
    expect(networkName(UNKNOWN)).toBe(`Custom network ("${UNKNOWN}")`)
  })

  it('bounds long unknown passphrases with an ellipsis preview', () => {
    const longPassphrase = 'Custom Enterprise Stellar Network ; ' + 'X'.repeat(80)
    const label = networkName(longPassphrase)

    expect(label.startsWith('Custom network ("')).toBe(true)
    expect(label.endsWith('…")')).toBe(true)
    expect(label).not.toContain(longPassphrase)

    const preview = label.slice('Custom network ("'.length, -'")'.length)
    expect(preview.length).toBeLessThanOrEqual(MAX_CUSTOM_PASSPHRASE_PREVIEW_LENGTH)
  })

  it('does not truncate an unknown passphrase at the exact preview length boundary', () => {
    const exactBoundary = 'A'.repeat(MAX_CUSTOM_PASSPHRASE_PREVIEW_LENGTH)
    expect(networkName(exactBoundary)).toBe(`Custom network ("${exactBoundary}")`)

    const overBoundary = 'A'.repeat(MAX_CUSTOM_PASSPHRASE_PREVIEW_LENGTH + 1)
    expect(networkName(overBoundary)).toBe(
      `Custom network ("${'A'.repeat(MAX_CUSTOM_PASSPHRASE_PREVIEW_LENGTH - 1)}…")`,
    )
  })

  it('normalizes control characters and repeated whitespace in unknown passphrases', () => {
    const noisy = 'Private\nNetwork\t\r  With\u0000Controls'
    expect(networkName(noisy)).toBe('Custom network ("Private Network With Controls")')
  })

  it('returns "Custom network" when an unknown passphrase is empty or control-only', () => {
    expect(networkName('')).toBe('Custom network')
    expect(networkName(' \t\n\r ')).toBe('Custom network')
  })
})

describe('isKnownNetworkPassphrase', () => {
  it('accepts all known Stellar network passphrases', () => {
    for (const passphrase of [TESTNET, MAINNET, FUTURENET, SANDBOX, STANDALONE]) {
      expect(isKnownNetworkPassphrase(passphrase)).toBe(true)
    }
  })

  it('rejects unknown passphrases and Object.prototype keys', () => {
    expect(isKnownNetworkPassphrase(UNKNOWN)).toBe(false)
    expect(isKnownNetworkPassphrase('')).toBe(false)
    expect(isKnownNetworkPassphrase('toString')).toBe(false)
  })
})

// ── checkNetworkMatch – positive (matching) cases ─────────────────────────

describe('checkNetworkMatch – matching passphrases', () => {
  it('returns ok:true when wallet and contract are both on Testnet', () => {
    const result = checkNetworkMatch(TESTNET, TESTNET)
    expect(result.ok).toBe(true)
  })

  it('returns ok:true when wallet and contract are both on Mainnet', () => {
    const result = checkNetworkMatch(MAINNET, MAINNET)
    expect(result.ok).toBe(true)
  })

  it('trims leading/trailing whitespace from the wallet passphrase before comparing', () => {
    const result = checkNetworkMatch(`  ${TESTNET}  `, TESTNET)
    expect(result.ok).toBe(true)
  })
})

// ── checkNetworkMatch – mismatch cases ────────────────────────────────────

describe('checkNetworkMatch – mismatched passphrases', () => {
  it('returns ok:false when wallet is on Mainnet but contract is on Testnet', () => {
    const result = checkNetworkMatch(MAINNET, TESTNET)
    expect(result.ok).toBe(false)
    if (result.ok) return // type-narrowing guard for TS

    expect(result.reason).toContain('Mainnet')
    expect(result.reason).toContain('Testnet')
    expect(result.remediation).toContain('Testnet')
  })

  it('includes a switch instruction in the remediation message', () => {
    const result = checkNetworkMatch(MAINNET, TESTNET)
    if (result.ok) throw new Error('expected mismatch')
    expect(result.remediation).toMatch(/switch|open freighter/i)
  })

  it('returns ok:false when wallet is on Futurenet but contract is on Testnet', () => {
    const result = checkNetworkMatch(FUTURENET, TESTNET)
    expect(result.ok).toBe(false)
    if (result.ok) return

    expect(result.reason).toContain('Futurenet')
    expect(result.reason).toContain('Testnet')
  })

  it('labels and bounds unknown wallet passphrases while keeping remediation unchanged', () => {
    const longUnknown = 'My Private Network ; ' + 'Z'.repeat(80)
    const result = checkNetworkMatch(longUnknown, TESTNET)
    expect(result.ok).toBe(false)
    if (result.ok) return

    expect(result.reason).toContain('Custom network ("')
    expect(result.reason).toContain('…")')
    expect(result.reason).not.toContain(longUnknown)
    expect(result.reason).toContain('Testnet')
    expect(result.remediation).toBe(
      'Open Freighter, switch to Testnet, then reconnect your wallet.',
    )
  })
})

// ── checkNetworkMatch – unsupported / unavailable cases ───────────────────

describe('checkNetworkMatch – unsupported wallet network', () => {
  it('returns ok:false when wallet passphrase is an empty string', () => {
    const result = checkNetworkMatch('', TESTNET)
    expect(result.ok).toBe(false)
  })

  it('includes an unlock/reconnect instruction when passphrase is empty', () => {
    const result = checkNetworkMatch('', TESTNET)
    if (result.ok) throw new Error('expected failure')
    // Should guide the user to unlock Freighter or reconnect.
    expect(result.remediation).toMatch(/unlock|reconnect/i)
  })

  it('returns ok:false when wallet passphrase is only whitespace', () => {
    const result = checkNetworkMatch('   ', TESTNET)
    expect(result.ok).toBe(false)
  })

  // ── null / undefined passphrase — regression for missing null guard ───────

  it('returns ok:false when wallet passphrase is null', () => {
    const result = checkNetworkMatch(null, TESTNET)
    expect(result.ok).toBe(false)
  })

  it('includes an unlock/reconnect instruction when passphrase is null', () => {
    const result = checkNetworkMatch(null, TESTNET)
    if (result.ok) throw new Error('expected failure')
    expect(result.remediation).toMatch(/unlock|reconnect/i)
  })

  it('returns ok:false when wallet passphrase is undefined', () => {
    const result = checkNetworkMatch(undefined, TESTNET)
    expect(result.ok).toBe(false)
  })

  it('includes an unlock/reconnect instruction when passphrase is undefined', () => {
    const result = checkNetworkMatch(undefined, TESTNET)
    if (result.ok) throw new Error('expected failure')
    expect(result.remediation).toMatch(/unlock|reconnect/i)
  })

  it('does not leak private context in the reason when passphrase is null', () => {
    const result = checkNetworkMatch(null, TESTNET)
    if (result.ok) throw new Error('expected failure')
    // Reason must not contain the contract passphrase raw value.
    expect(result.reason).not.toContain(TESTNET)
  })
})

// ── assertNetworkMatch ─────────────────────────────────────────────────────

describe('assertNetworkMatch', () => {
  it('does not throw when wallet and contract are on the same network', () => {
    expect(() => assertNetworkMatch(TESTNET, TESTNET)).not.toThrow()
  })

  it('throws NetworkMismatchError when wallet is on a different network', () => {
    expect(() => assertNetworkMatch(MAINNET, TESTNET)).toThrowError(NetworkMismatchError)
  })

  it('thrown error message contains the wallet network name', () => {
    let caught: unknown
    try {
      assertNetworkMatch(MAINNET, TESTNET)
    } catch (err) {
      caught = err
    }
    expect(caught).toBeInstanceOf(NetworkMismatchError)
    expect((caught as NetworkMismatchError).message).toContain('Mainnet')
  })

  it('thrown error includes a remediation string', () => {
    let caught: unknown
    try {
      assertNetworkMatch(MAINNET, TESTNET)
    } catch (err) {
      caught = err
    }
    const err = caught as NetworkMismatchError
    expect(err.remediation).toBeTruthy()
    expect(err.remediation).toMatch(/switch|open freighter/i)
  })

  it('throws when wallet passphrase is null', () => {
    expect(() => assertNetworkMatch(null, TESTNET)).toThrowError(NetworkMismatchError)
  })

  it('throws when wallet passphrase is undefined', () => {
    expect(() => assertNetworkMatch(undefined, TESTNET)).toThrowError(NetworkMismatchError)
  })

  it('throws when wallet passphrase is only whitespace', () => {
    expect(() => assertNetworkMatch('   ', TESTNET)).toThrowError(NetworkMismatchError)
  })

  it('error name is "NetworkMismatchError"', () => {
    let caught: unknown
    try {
      assertNetworkMatch(MAINNET, TESTNET)
    } catch (err) {
      caught = err
    }
    expect((caught as Error).name).toBe('NetworkMismatchError')
  })
})
