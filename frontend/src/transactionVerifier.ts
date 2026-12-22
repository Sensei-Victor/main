import { StrKey, rpc, xdr } from '@stellar/stellar-sdk'

const RPC_URL = import.meta.env.VITE_STELLAR_RPC_URL ?? 'https://soroban-testnet.stellar.org'
const CONTRACT_ID_BYTE_LENGTH = 32

export type TransactionStatus = 'confirmed' | 'pending' | 'failed' | 'missing'

export type ContractVerificationStatus =
  | 'matched'
  | 'mismatch'
  | 'unsupported_envelope'
  | 'multi_operation'
  | 'unsupported_operation'
  | 'invalid_expected_contract'

export type TransactionVerification = {
  status: TransactionStatus
  txHash: string
  ledger?: number
  createdAt?: number
  contractMatch?: boolean
  contractVerificationStatus?: ContractVerificationStatus
  contractVerificationReason?: string
  envelopeType?: string
  invokedContractId?: string
  operationCount?: number
}

type EnvelopeInspection =
  | {
      kind: 'invoke_contract'
      envelopeType: 'envelopeTypeTx'
      operationCount: 1
      contractBytes: Uint8Array
      invokedContractId: string
    }
  | {
      kind: 'unsupported_envelope'
      envelopeType: string
      operationCount?: undefined
      reason: string
    }
  | {
      kind: 'multi_operation'
      envelopeType: 'envelopeTypeTx'
      operationCount: number
      reason: string
    }
  | {
      kind: 'unsupported_operation'
      envelopeType: 'envelopeTypeTx'
      operationCount: number
      reason: string
    }

export function createServer(url?: string): rpc.Server {
  return new rpc.Server(url ?? RPC_URL)
}

export async function verifyTransactionStatus(
  txHash: string,
  expectedContractId?: string,
  server?: rpc.Server,
): Promise<TransactionVerification> {
  const srv = server ?? createServer()
  const response = await srv.getTransaction(txHash)

  switch (response.status) {
    case rpc.Api.GetTransactionStatus.NOT_FOUND:
      return { status: 'missing', txHash }

    case rpc.Api.GetTransactionStatus.FAILED:
      return buildResult(response, txHash, 'failed', expectedContractId)

    case rpc.Api.GetTransactionStatus.SUCCESS:
      return buildResult(response, txHash, 'confirmed', expectedContractId)

    default:
      return { status: 'missing', txHash }
  }
}

function buildResult(
  response: rpc.Api.GetFailedTransactionResponse | rpc.Api.GetSuccessfulTransactionResponse,
  txHash: string,
  status: 'failed' | 'confirmed',
  expectedContractId?: string,
): TransactionVerification {
  const inspection = inspectEnvelope(response.envelopeXdr)

  const result: TransactionVerification = {
    status,
    txHash,
    ledger: response.ledger,
    createdAt: response.createdAt,
    envelopeType: inspection.envelopeType,
    operationCount: inspection.operationCount,
  }

  if (inspection.kind === 'invoke_contract') {
    result.invokedContractId = inspection.invokedContractId
  }

  if (expectedContractId === undefined) {
    return result
  }

  if (!StrKey.isValidContract(expectedContractId)) {
    result.contractVerificationStatus = 'invalid_expected_contract'
    result.contractVerificationReason =
      'Expected contract ID must be a valid Stellar contract StrKey (C...).'
    return result
  }

  if (inspection.kind !== 'invoke_contract') {
    result.contractVerificationStatus = inspection.kind
    result.contractVerificationReason = inspection.reason
    return result
  }

  const expectedBytes = StrKey.decodeContract(expectedContractId)
  const matched = constantTimeBytesEqual(inspection.contractBytes, expectedBytes)
  result.contractMatch = matched
  result.contractVerificationStatus = matched ? 'matched' : 'mismatch'
  if (!matched) {
    result.contractVerificationReason =
      `Invoked contract '${inspection.invokedContractId}' does not match expected contract '${expectedContractId}'.`
  }

  return result
}

function inspectEnvelope(envelope: xdr.TransactionEnvelope | null | undefined): EnvelopeInspection {
  try {
    if (!envelope || typeof envelope !== 'object' || typeof envelope.type !== 'string') {
      return {
        kind: 'unsupported_envelope',
        envelopeType: 'unknown',
        reason: 'Transaction envelope is missing or malformed.',
      }
    }

    // stellar-sdk 17 exposes the union as a tagged `type` with plain fields.
    if (envelope.type !== 'envelopeTypeTx') {
      return {
        kind: 'unsupported_envelope',
        envelopeType: envelope.type,
        reason: `Unsupported transaction envelope type '${envelope.type}'; expected 'envelopeTypeTx'.`,
      }
    }

    const operations = envelope.v1?.tx?.operations
    if (!Array.isArray(operations)) {
      return {
        kind: 'unsupported_envelope',
        envelopeType: envelope.type,
        reason: 'Transaction envelope v1 payload is missing operations.',
      }
    }

    const operationCount = operations.length
    if (operationCount === 0) {
      return {
        kind: 'unsupported_operation',
        envelopeType: envelope.type,
        operationCount,
        reason: 'Transaction contains no operations; expected a single invokeHostFunction operation.',
      }
    }

    if (operationCount > 1) {
      return {
        kind: 'multi_operation',
        envelopeType: envelope.type,
        operationCount,
        reason: `Transaction contains ${operationCount} operations; expected a single invokeHostFunction operation.`,
      }
    }

    const body = operations[0]?.body
    if (!body || typeof body.type !== 'string') {
      return {
        kind: 'unsupported_operation',
        envelopeType: envelope.type,
        operationCount,
        reason: 'Transaction operation body is missing or malformed.',
      }
    }

    if (body.type !== 'invokeHostFunction') {
      return {
        kind: 'unsupported_operation',
        envelopeType: envelope.type,
        operationCount,
        reason: `Unsupported operation type '${body.type}'; expected 'invokeHostFunction'.`,
      }
    }

    const hostFunction = body.invokeHostFunctionOp?.hostFunction
    if (!hostFunction || typeof hostFunction.type !== 'string') {
      return {
        kind: 'unsupported_operation',
        envelopeType: envelope.type,
        operationCount,
        reason: 'InvokeHostFunction operation is missing hostFunction payload.',
      }
    }

    if (hostFunction.type !== 'hostFunctionTypeInvokeContract') {
      return {
        kind: 'unsupported_operation',
        envelopeType: envelope.type,
        operationCount,
        reason: `Unsupported host function type '${hostFunction.type}'; expected 'hostFunctionTypeInvokeContract'.`,
      }
    }

    const contractAddress = hostFunction.invokeContract?.contractAddress
    if (!contractAddress || typeof contractAddress.type !== 'string') {
      return {
        kind: 'unsupported_operation',
        envelopeType: envelope.type,
        operationCount,
        reason: 'InvokeContract host function is missing contractAddress.',
      }
    }

    if (contractAddress.type !== 'scAddressTypeContract') {
      return {
        kind: 'unsupported_operation',
        envelopeType: envelope.type,
        operationCount,
        reason: `Unsupported contract address type '${contractAddress.type}'; expected 'scAddressTypeContract'.`,
      }
    }

    const contractBytes = contractAddress.contractId?.value
    if (!(contractBytes instanceof Uint8Array) || contractBytes.length !== CONTRACT_ID_BYTE_LENGTH) {
      return {
        kind: 'unsupported_operation',
        envelopeType: envelope.type,
        operationCount,
        reason: 'Invoked contract address must contain 32 raw contract ID bytes.',
      }
    }

    return {
      kind: 'invoke_contract',
      envelopeType: envelope.type,
      operationCount: 1,
      contractBytes,
      invokedContractId: StrKey.encodeContract(contractBytes),
    }
  } catch {
    return {
      kind: 'unsupported_envelope',
      envelopeType: 'unknown',
      reason: 'Transaction envelope could not be decoded.',
    }
  }
}

function constantTimeBytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i]
  }
  return diff === 0
}

function createAbortError(signal: AbortSignal): unknown {
  if (signal.reason !== undefined) {
    return signal.reason
  }
  return new DOMException('The operation was aborted.', 'AbortError')
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (!signal) {
    return new Promise((resolve) => setTimeout(resolve, ms))
  }
  if (signal.aborted) {
    return Promise.reject(createAbortError(signal))
  }

  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer)
      reject(createAbortError(signal))
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal.addEventListener('abort', onAbort, { once: true })
  })
}

/**
 * Poll a transaction's verification status until it is confirmed, failed,
 * maxAttempts/timeoutMs is reached, or `options.signal` is aborted.
 *
 * When `options.signal` is aborted, polling and any pending sleep stop
 * immediately and the returned promise rejects with the signal's abort
 * reason (or a standard `DOMException` with name `'AbortError'`).
 */
export async function pollTransactionStatus(
  txHash: string,
  expectedContractId?: string,
  options?: {
    maxAttempts?: number
    intervalMs?: number
    timeoutMs?: number
    server?: rpc.Server
    signal?: AbortSignal
  },
): Promise<TransactionVerification> {
  const maxAttempts = options?.maxAttempts ?? 10
  const intervalMs = options?.intervalMs ?? 3000
  const timeoutMs = options?.timeoutMs ?? 30000
  const server = options?.server
  const signal = options?.signal

  if (signal?.aborted) {
    throw createAbortError(signal)
  }

  const startTime = Date.now()

  // Check bounded timeout before starting
  if (timeoutMs <= 0) {
    return { status: 'pending', txHash }
  }

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (signal?.aborted) {
      throw createAbortError(signal)
    }

    // Check bounded timeout before each attempt
    if (Date.now() - startTime >= timeoutMs) {
      return { status: 'pending', txHash }
    }

    const result = await verifyTransactionStatus(txHash, expectedContractId, server)

    if (signal?.aborted) {
      throw createAbortError(signal)
    }

    if (result.status === 'confirmed' || result.status === 'failed') {
      return result
    }

    if (attempt < maxAttempts - 1) {
      // Check timeout before sleeping
      const elapsed = Date.now() - startTime
      const remainingTime = timeoutMs - elapsed
      if (remainingTime <= 0) {
        return { status: 'pending', txHash }
      }
      // Sleep for the lesser of intervalMs or remaining time
      const sleepMs = Math.min(intervalMs, remainingTime)
      await sleepWithAbort(sleepMs, signal)
    }
  }

  return { status: 'pending', txHash }
}
