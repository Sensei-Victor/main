import { getNetwork, requestAccess, WatchWalletChanges } from '@stellar/freighter-api'

export type {
  ChainProofRecord,
  DelegationRecord,
  IdentityTier,
  ProofHistoryEntry,
  ProofHistoryResult,
  RegisterProofInput,
  RegisterProofResult,
  TxState,
} from './stellarTypes'
export {
  describeTxState,
  DELEGATION_SCOPE_REGISTER_SOURCE,
  DELEGATION_SCOPE_REGISTER_SEAL,
  DELEGATION_SCOPE_ALL,
} from './stellarTypes'
export {
  correctProof,
  expireProof,
  getProofByVideoHash,
  getProofHistory,
  getProofHistoryAt,
  getProofHistoryCount,
  getOpenDisputeCount,
  getRegistrationPause,
  registerProofOnStellar,
  buildRegisterProofOperation,
  verifyProof,
  getVerifierState,
  isDelegationActive,
  getDelegation,
  CONTRACT_NETWORK_PASSPHRASE,
  VerifierStateError,
} from './harpocratesRegistry'
// Re-export for use by wallet hook and guard code.
export { WatchWalletChanges }
export { checkNetworkMatch } from './networkGuard'
export type {
  ContractVerificationStatus,
  TransactionStatus,
  TransactionVerification,
} from './transactionVerifier'
export {
  createServer,
  verifyTransactionStatus,
  pollTransactionStatus,
} from './transactionVerifier'

export async function connectFreighter() {
  const result = await requestAccess()
  if (result.error) {
    throw new Error(result.error.message)
  }
  return result.address
}

/**
 * Return the network passphrase that the connected Freighter wallet is
 * currently pointed at. Returns an empty string when the extension is
 * unavailable or returns an error so the caller can handle both cases
 * uniformly.
 */
export async function getWalletNetwork(): Promise<string> {
  const result = await getNetwork()
  if (result.error) {
    return ''
  }
  return result.networkPassphrase ?? ''
}
