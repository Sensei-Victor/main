import { Networks, StrKey } from '@stellar/stellar-sdk'
import { describe, expect, it } from 'vitest'
import {
  accountExplorerUrl,
  contractExplorerUrl,
  networkFromPassphrase,
  transactionExplorerUrl,
} from './explorerLinks'

const VALID_TX_HASH = 'a'.repeat(64)
const VALID_CONTRACT_ID = StrKey.encodeContract(Buffer.alloc(32, 1))
const VALID_PUBLIC_KEY = StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 2))

describe('networkFromPassphrase', () => {
  it('maps the canonical public passphrase', () => {
    expect(networkFromPassphrase(Networks.PUBLIC)).toBe('public')
    expect(networkFromPassphrase('Public Global Stellar Network ; September 2015')).toBe('public')
  })

  it('maps the canonical testnet passphrase', () => {
    expect(networkFromPassphrase(Networks.TESTNET)).toBe('testnet')
    expect(networkFromPassphrase('Test SDF Network ; September 2015')).toBe('testnet')
  })

  it('returns null for the old incorrect passphrases', () => {
    expect(networkFromPassphrase('Public Global Stellar Network ; February 2016')).toBeNull()
    expect(networkFromPassphrase('Test Stellar Network ; September 2015')).toBeNull()
  })

  it('returns null for the Futurenet passphrase', () => {
    expect(networkFromPassphrase(Networks.FUTURENET)).toBeNull()
  })

  it('returns null for garbage strings', () => {
    expect(networkFromPassphrase('')).toBeNull()
    expect(networkFromPassphrase('standalone network')).toBeNull()
    expect(networkFromPassphrase('public')).toBeNull()
    expect(networkFromPassphrase('testnet')).toBeNull()
  })
})

describe('transactionExplorerUrl', () => {
  it('builds a URL for a valid 64-char hex transaction hash', () => {
    expect(transactionExplorerUrl('testnet', VALID_TX_HASH)).toBe(
      `https://stellar.expert/explorer/testnet/tx/${VALID_TX_HASH}`,
    )
    expect(transactionExplorerUrl('public', VALID_TX_HASH.toUpperCase())).toBe(
      `https://stellar.expert/explorer/public/tx/${VALID_TX_HASH.toUpperCase()}`,
    )
  })

  it('rejects invalid transaction hashes', () => {
    expect(() => transactionExplorerUrl('testnet', '')).toThrow(/transaction hash/i)
    expect(() => transactionExplorerUrl('testnet', 'a'.repeat(63))).toThrow(/transaction hash/i)
    expect(() => transactionExplorerUrl('testnet', 'a'.repeat(65))).toThrow(/transaction hash/i)
    expect(() => transactionExplorerUrl('testnet', 'g'.repeat(64))).toThrow(/transaction hash/i)
    expect(() => transactionExplorerUrl('testnet', `${VALID_TX_HASH}/../../evil`)).toThrow(
      /transaction hash/i,
    )
  })
})

describe('contractExplorerUrl', () => {
  it('builds a URL for a valid contract ID', () => {
    expect(contractExplorerUrl('public', VALID_CONTRACT_ID)).toBe(
      `https://stellar.expert/explorer/public/contract/${VALID_CONTRACT_ID}`,
    )
  })

  it('rejects invalid contract IDs', () => {
    expect(() => contractExplorerUrl('public', '')).toThrow(/contract ID/i)
    expect(() => contractExplorerUrl('public', VALID_PUBLIC_KEY)).toThrow(/contract ID/i)
    expect(() => contractExplorerUrl('public', 'CINVALID')).toThrow(/contract ID/i)
  })
})

describe('accountExplorerUrl', () => {
  it('builds a URL for a valid account public key', () => {
    expect(accountExplorerUrl('testnet', VALID_PUBLIC_KEY)).toBe(
      `https://stellar.expert/explorer/testnet/account/${VALID_PUBLIC_KEY}`,
    )
  })

  it('rejects invalid account public keys', () => {
    expect(() => accountExplorerUrl('testnet', '')).toThrow(/account public key/i)
    expect(() => accountExplorerUrl('testnet', VALID_CONTRACT_ID)).toThrow(/account public key/i)
    expect(() => accountExplorerUrl('testnet', 'GINVALID')).toThrow(/account public key/i)
  })
})
