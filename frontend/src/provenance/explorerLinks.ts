import { Networks, StrKey } from '@stellar/stellar-sdk'

export type StellarNetwork = 'testnet' | 'public'

const EXPLORER_BASE: Record<StellarNetwork, string> = {
  testnet: 'https://stellar.expert/explorer/testnet',
  public: 'https://stellar.expert/explorer/public',
}

const TX_HASH_RE = /^[0-9a-fA-F]{64}$/

/**
 * Map a network passphrase to the stellar.expert network segment.
 * Returns null for unrecognized passphrases (Futurenet, local standalone,
 * garbage) so callers can hide explorer links instead of linking to a
 * broken testnet explorer page.
 */
export function networkFromPassphrase(passphrase: string): StellarNetwork | null {
  if (passphrase === Networks.PUBLIC) return 'public'
  if (passphrase === Networks.TESTNET) return 'testnet'
  return null
}

/**
 * Build a stellar.expert URL for a transaction hash after validating that it is
 * a 64-character hexadecimal string.
 */
export function transactionExplorerUrl(network: StellarNetwork, txHash: string): string {
  if (!TX_HASH_RE.test(txHash)) {
    throw new Error('Invalid Stellar transaction hash: expected 64 hexadecimal characters')
  }
  return `${EXPLORER_BASE[network]}/tx/${txHash}`
}

/**
 * Build a stellar.expert URL for a Soroban contract ID after validating its
 * StrKey (`C...`) encoding.
 */
export function contractExplorerUrl(network: StellarNetwork, contractId: string): string {
  if (!StrKey.isValidContract(contractId)) {
    throw new Error('Invalid Stellar contract ID')
  }
  return `${EXPLORER_BASE[network]}/contract/${contractId}`
}

/**
 * Build a stellar.expert URL for an account public key after validating its
 * StrKey (`G...`) encoding.
 */
export function accountExplorerUrl(network: StellarNetwork, publicKey: string): string {
  if (!StrKey.isValidEd25519PublicKey(publicKey)) {
    throw new Error('Invalid Stellar account public key')
  }
  return `${EXPLORER_BASE[network]}/account/${publicKey}`
}
