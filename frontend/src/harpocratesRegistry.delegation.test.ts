import { describe, expect, it } from 'vitest'
import { StrKey } from '@stellar/stellar-sdk'
import {
  argsForTier,
  buildRegisterProofOperation,
  methodForTier,
  normalizeRegisterProofInput,
} from './harpocratesRegistry'

const TEST_WALLET = StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 1))
const GRANTOR_ADDRESS = StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 2))
const TEST_CONTRACT = StrKey.encodeContract(Buffer.alloc(32, 3))

const base = {
  contractId: TEST_CONTRACT,
  publicKey: TEST_WALLET,
  videoHash: '1'.repeat(64),
  metadataHash: '2'.repeat(64),
  proofId: '3'.repeat(64),
}

describe('harpocratesRegistry – delegated transaction builders', () => {
  it('selects register_source for direct Tier 2 registration and register_source_delegated for delegated', () => {
    expect(methodForTier('source', false)).toBe('register_source')
    expect(methodForTier('source', true)).toBe('register_source_delegated')
  })

  it('selects register_seal for direct Tier 3 registration and register_seal_delegated for delegated', () => {
    expect(methodForTier('seal', false)).toBe('register_seal')
    expect(methodForTier('seal', true)).toBe('register_seal_delegated')
  })

  it('constructs correct arguments for delegated registration', () => {
    const input = normalizeRegisterProofInput({ ...base, grantor: GRANTOR_ADDRESS, tier: 'source' })
    expect(argsForTier(input)).toHaveLength(5)
  })

  it('constructs correct arguments for direct registration', () => {
    const input = normalizeRegisterProofInput({ ...base, tier: 'source' })
    expect(argsForTier(input)).toHaveLength(4)
  })

  it('builds a valid contract call operation for delegated registration', () => {
    const op = buildRegisterProofOperation(TEST_CONTRACT, { ...base, grantor: GRANTOR_ADDRESS, tier: 'source' })
    expect(op).toBeDefined()
  })

  it('rejects delegated Silent Witness, malformed and self-grantor inputs', () => {
    expect(() =>
      normalizeRegisterProofInput({ ...base, grantor: GRANTOR_ADDRESS, tier: 'silent' }),
    ).toThrow(/only available for Consistent Source and Public Seal/)
    expect(() =>
      normalizeRegisterProofInput({ ...base, grantor: 'not-an-address', tier: 'source' }),
    ).toThrow(/valid 56-character Stellar address/)
    expect(() =>
      normalizeRegisterProofInput({ ...base, grantor: TEST_WALLET, tier: 'seal' }),
    ).toThrow(/cannot be your own wallet/)
  })
})
