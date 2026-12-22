import { describe, it, expect, vi } from 'vitest'
import {
  Account,
  Address,
  Contract,
  Keypair,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  xdr,
} from '@stellar/stellar-sdk'
import { verifyTransactionStatus, pollTransactionStatus } from './transactionVerifier'

const SOURCE_KEYPAIR = Keypair.random()
const EXPECTED_CONTRACT_BYTES = new Uint8Array(32).fill(0x11)
const OTHER_CONTRACT_BYTES = new Uint8Array(32).fill(0x22)
const EXPECTED_CONTRACT_ID = StrKey.encodeContract(EXPECTED_CONTRACT_BYTES)
const OTHER_CONTRACT_ID = StrKey.encodeContract(OTHER_CONTRACT_BYTES)

function mockEnvelopeXdr(ops: unknown[] = []) {
  return {
    type: 'envelopeTypeTx',
    v1: {
      tx: {
        operations: ops,
      },
    },
  } as unknown as xdr.TransactionEnvelope
}

function buildInvokeContractTx(
  contractId: string,
  args: xdr.ScVal[] = [],
  extraOperations: xdr.Operation[] = [],
) {
  const account = new Account(SOURCE_KEYPAIR.publicKey(), '0')
  const contract = new Contract(contractId)
  const builder = new TransactionBuilder(account, {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  }).addOperation(contract.call('register_proof', ...args))

  for (const op of extraOperations) {
    builder.addOperation(op)
  }

  return builder.setTimeout(30).build()
}

function buildV0Envelope(): xdr.TransactionEnvelope {
  return {
    type: 'envelopeTypeTxV0',
    v0: {},
  } as unknown as xdr.TransactionEnvelope
}

function createMockServer(responses: Record<string, unknown>) {
  return {
    getTransaction: vi.fn().mockImplementation((hash: string) => {
      const response = responses[hash]
      if (!response) {
        return Promise.resolve({
          status: rpc.Api.GetTransactionStatus.NOT_FOUND,
          txHash: hash,
        })
      }
      return Promise.resolve(response)
    }),
  } as unknown as rpc.Server
}

describe('verifyTransactionStatus', () => {
  it('returns confirmed for a successful transaction', async () => {
    const server = createMockServer({
      abc123: {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'abc123',
        ledger: 100,
        createdAt: 1700000000,
        envelopeXdr: mockEnvelopeXdr(),
      },
    })

    const result = await verifyTransactionStatus('abc123', undefined, server)
    expect(result.status).toBe('confirmed')
    expect(result.txHash).toBe('abc123')
    expect(result.ledger).toBe(100)
    expect(result.createdAt).toBe(1700000000)
  })

  it('returns failed for a failed transaction', async () => {
    const server = createMockServer({
      def456: {
        status: rpc.Api.GetTransactionStatus.FAILED,
        txHash: 'def456',
        ledger: 200,
        createdAt: 1700001000,
        envelopeXdr: mockEnvelopeXdr(),
      },
    })

    const result = await verifyTransactionStatus('def456', undefined, server)
    expect(result.status).toBe('failed')
    expect(result.txHash).toBe('def456')
    expect(result.ledger).toBe(200)
  })

  it('returns missing for a not-found transaction', async () => {
    const server = createMockServer({})

    const result = await verifyTransactionStatus('ghi789', undefined, server)
    expect(result.status).toBe('missing')
    expect(result.txHash).toBe('ghi789')
  })

  it('returns operationCount for successful transactions', async () => {
    const server = createMockServer({
      'op-count': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'op-count',
        ledger: 400,
        createdAt: 1700003000,
        envelopeXdr: mockEnvelopeXdr([{}, {}, {}]),
      },
    })

    const result = await verifyTransactionStatus('op-count', undefined, server)
    expect(result.operationCount).toBe(3)
  })

  it('returns undefined contractMatch when no expectedContractId', async () => {
    const server = createMockServer({
      nocontract: {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'nocontract',
        ledger: 500,
        createdAt: 1700004000,
        envelopeXdr: mockEnvelopeXdr(),
      },
    })

    const result = await verifyTransactionStatus('nocontract', undefined, server)
    expect(result.contractMatch).toBeUndefined()
    expect(result.contractVerificationStatus).toBeUndefined()
  })

  it('matches when a single invoke-host-function operation invokes the expected contract StrKey', async () => {
    const tx = buildInvokeContractTx(EXPECTED_CONTRACT_ID)
    const server = createMockServer({
      'tx-match': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'tx-match',
        ledger: 501,
        createdAt: 1700004001,
        envelopeXdr: tx.toEnvelope(),
      },
    })

    const result = await verifyTransactionStatus('tx-match', EXPECTED_CONTRACT_ID, server)
    expect(result.status).toBe('confirmed')
    expect(result.contractMatch).toBe(true)
    expect(result.contractVerificationStatus).toBe('matched')
    expect(result.contractVerificationReason).toBeUndefined()
    expect(result.invokedContractId).toBe(EXPECTED_CONTRACT_ID)
    expect(result.envelopeType).toBe('envelopeTypeTx')
    expect(result.operationCount).toBe(1)
  })

  it('reports mismatch when invoking a different contract', async () => {
    const tx = buildInvokeContractTx(OTHER_CONTRACT_ID)
    const server = createMockServer({
      'tx-mismatch': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'tx-mismatch',
        ledger: 502,
        createdAt: 1700004002,
        envelopeXdr: tx.toEnvelope(),
      },
    })

    const result = await verifyTransactionStatus('tx-mismatch', EXPECTED_CONTRACT_ID, server)
    expect(result.contractMatch).toBe(false)
    expect(result.contractVerificationStatus).toBe('mismatch')
    expect(result.invokedContractId).toBe(OTHER_CONTRACT_ID)
    expect(result.contractVerificationReason).toContain(OTHER_CONTRACT_ID)
    expect(result.contractVerificationReason).toContain(EXPECTED_CONTRACT_ID)
  })

  it('does not false-match when the expected contract bytes only appear in an argument', async () => {
    const tx = buildInvokeContractTx(OTHER_CONTRACT_ID, [
      Address.fromString(EXPECTED_CONTRACT_ID).toScVal(),
      nativeToScVal(EXPECTED_CONTRACT_BYTES),
    ])
    const server = createMockServer({
      'tx-arg-spoof': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'tx-arg-spoof',
        ledger: 503,
        createdAt: 1700004003,
        envelopeXdr: tx.toEnvelope(),
      },
    })

    const result = await verifyTransactionStatus('tx-arg-spoof', EXPECTED_CONTRACT_ID, server)
    expect(result.contractMatch).toBe(false)
    expect(result.contractVerificationStatus).toBe('mismatch')
    expect(result.invokedContractId).toBe(OTHER_CONTRACT_ID)
  })

  it('reports fee-bump envelopes explicitly as unsupported_envelope instead of a mismatch', async () => {
    const innerTx = buildInvokeContractTx(EXPECTED_CONTRACT_ID)
    const feeBumpTx = TransactionBuilder.buildFeeBumpTransaction(
      SOURCE_KEYPAIR,
      '200',
      innerTx,
      Networks.TESTNET,
    )
    const server = createMockServer({
      'tx-feebump': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'tx-feebump',
        ledger: 504,
        createdAt: 1700004004,
        envelopeXdr: feeBumpTx.toEnvelope(),
      },
    })

    const result = await verifyTransactionStatus('tx-feebump', EXPECTED_CONTRACT_ID, server)
    expect(result.contractMatch).toBeUndefined()
    expect(result.contractVerificationStatus).toBe('unsupported_envelope')
    expect(result.envelopeType).toBe('envelopeTypeTxFeeBump')
    expect(result.operationCount).toBeUndefined()
    expect(result.contractVerificationReason).toContain('envelopeTypeTxFeeBump')
  })

  it('reports v0 envelopes explicitly as unsupported_envelope instead of a mismatch', async () => {
    const server = createMockServer({
      'tx-v0': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'tx-v0',
        ledger: 505,
        createdAt: 1700004005,
        envelopeXdr: buildV0Envelope(),
      },
    })

    const result = await verifyTransactionStatus('tx-v0', EXPECTED_CONTRACT_ID, server)
    expect(result.contractMatch).toBeUndefined()
    expect(result.contractVerificationStatus).toBe('unsupported_envelope')
    expect(result.envelopeType).toBe('envelopeTypeTxV0')
    expect(result.contractVerificationReason).toContain('envelopeTypeTxV0')
  })

  it('reports multi-operation transactions explicitly as multi_operation instead of a mismatch', async () => {
    const contract = new Contract(EXPECTED_CONTRACT_ID)
    const tx = buildInvokeContractTx(EXPECTED_CONTRACT_ID, [], [
      contract.call('register_proof'),
    ])
    const server = createMockServer({
      'tx-multi-op': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'tx-multi-op',
        ledger: 506,
        createdAt: 1700004006,
        envelopeXdr: tx.toEnvelope(),
      },
    })

    const result = await verifyTransactionStatus('tx-multi-op', EXPECTED_CONTRACT_ID, server)
    expect(result.contractMatch).toBeUndefined()
    expect(result.contractVerificationStatus).toBe('multi_operation')
    expect(result.operationCount).toBe(2)
    expect(result.contractVerificationReason).toContain('2 operations')
  })

  it('reports non-invokeHostFunction operations explicitly as unsupported_operation', async () => {
    const account = new Account(SOURCE_KEYPAIR.publicKey(), '0')
    const tx = new TransactionBuilder(account, {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.manageData({
          name: 'key',
          value: 'val',
        }),
      )
      .setTimeout(30)
      .build()

    const server = createMockServer({
      'tx-manage-data': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'tx-manage-data',
        ledger: 507,
        createdAt: 1700004007,
        envelopeXdr: tx.toEnvelope(),
      },
    })

    const result = await verifyTransactionStatus('tx-manage-data', EXPECTED_CONTRACT_ID, server)
    expect(result.contractMatch).toBeUndefined()
    expect(result.contractVerificationStatus).toBe('unsupported_operation')
    expect(result.operationCount).toBe(1)
    expect(result.contractVerificationReason).toContain('manageData')
  })

  it('reports non-invokeContract host functions explicitly as unsupported_operation', async () => {
    const account = new Account(SOURCE_KEYPAIR.publicKey(), '0')
    const tx = new TransactionBuilder(account, {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.invokeHostFunction({
          func: xdr.HostFunction.hostFunctionTypeUploadContractWasm(new Uint8Array([0, 97, 115, 109])),
          auth: [],
        }),
      )
      .setTimeout(30)
      .build()

    const server = createMockServer({
      'tx-upload-wasm': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'tx-upload-wasm',
        ledger: 508,
        createdAt: 1700004008,
        envelopeXdr: tx.toEnvelope(),
      },
    })

    const result = await verifyTransactionStatus('tx-upload-wasm', EXPECTED_CONTRACT_ID, server)
    expect(result.contractMatch).toBeUndefined()
    expect(result.contractVerificationStatus).toBe('unsupported_operation')
    expect(result.operationCount).toBe(1)
    expect(result.contractVerificationReason).toContain('hostFunctionTypeUploadContractWasm')
  })

  it('fails closed with invalid_expected_contract when expectedContractId is not a valid contract StrKey', async () => {
    const tx = buildInvokeContractTx(EXPECTED_CONTRACT_ID)
    const hexOfExpected = Array.from(EXPECTED_CONTRACT_BYTES, (b) => b.toString(16).padStart(2, '0')).join('')

    for (const invalidId of [hexOfExpected, SOURCE_KEYPAIR.publicKey(), 'not-a-strkey', '']) {
      const server = createMockServer({
        'tx-invalid-expected': {
          status: rpc.Api.GetTransactionStatus.SUCCESS,
          txHash: 'tx-invalid-expected',
          ledger: 509,
          createdAt: 1700004009,
          envelopeXdr: tx.toEnvelope(),
        },
      })

      const result = await verifyTransactionStatus('tx-invalid-expected', invalidId, server)
      expect(result.contractMatch).toBeUndefined()
      expect(result.contractVerificationStatus).toBe('invalid_expected_contract')
      expect(result.invokedContractId).toBe(EXPECTED_CONTRACT_ID)
    }
  })

  it('verifies invoked contract on failed transactions as well', async () => {
    const tx = buildInvokeContractTx(EXPECTED_CONTRACT_ID)
    const server = createMockServer({
      'tx-failed-match': {
        status: rpc.Api.GetTransactionStatus.FAILED,
        txHash: 'tx-failed-match',
        ledger: 510,
        createdAt: 1700004010,
        envelopeXdr: tx.toEnvelope(),
      },
    })

    const result = await verifyTransactionStatus('tx-failed-match', EXPECTED_CONTRACT_ID, server)
    expect(result.status).toBe('failed')
    expect(result.contractMatch).toBe(true)
    expect(result.contractVerificationStatus).toBe('matched')
    expect(result.invokedContractId).toBe(EXPECTED_CONTRACT_ID)
  })
})

describe('pollTransactionStatus', () => {
  it('returns confirmed immediately if first poll succeeds', async () => {
    const server = createMockServer({
      'poll-ok': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'poll-ok',
        ledger: 500,
        createdAt: 1700004000,
        envelopeXdr: mockEnvelopeXdr(),
      },
    })

    const result = await pollTransactionStatus('poll-ok', undefined, {
      maxAttempts: 3,
      intervalMs: 10,
      server,
    })
    expect(result.status).toBe('confirmed')
  })

  it('retries on NOT_FOUND then returns confirmed', async () => {
    const getTransaction = vi.fn()
      .mockResolvedValueOnce({
        status: rpc.Api.GetTransactionStatus.NOT_FOUND,
        txHash: 'poll-retry',
      })
      .mockResolvedValueOnce({
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'poll-retry',
        ledger: 600,
        createdAt: 1700005000,
        envelopeXdr: mockEnvelopeXdr(),
      })

    const server = { getTransaction } as unknown as rpc.Server

    const result = await pollTransactionStatus('poll-retry', undefined, {
      maxAttempts: 3,
      intervalMs: 10,
      server,
    })
    expect(result.status).toBe('confirmed')
    expect(getTransaction).toHaveBeenCalledTimes(2)
  })

  it('returns pending after exhausting all attempts', async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
      txHash: 'poll-timeout',
    })

    const server = { getTransaction } as unknown as rpc.Server

    const result = await pollTransactionStatus('poll-timeout', undefined, {
      maxAttempts: 2,
      intervalMs: 10,
      server,
    })
    expect(result.status).toBe('pending')
    expect(getTransaction).toHaveBeenCalledTimes(2)
  })

  it('returns failed immediately on failure', async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.FAILED,
      txHash: 'poll-fail',
      ledger: 700,
      createdAt: 1700006000,
      envelopeXdr: mockEnvelopeXdr(),
    })

    const server = { getTransaction } as unknown as rpc.Server

    const result = await pollTransactionStatus('poll-fail', undefined, {
      maxAttempts: 5,
      intervalMs: 10,
      server,
    })
    expect(result.status).toBe('failed')
    expect(getTransaction).toHaveBeenCalledTimes(1)
  })

  it('stops polling after maxAttempts', async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
      txHash: 'poll-max',
    })

    const server = { getTransaction } as unknown as rpc.Server

    const result = await pollTransactionStatus('poll-max', undefined, {
      maxAttempts: 4,
      intervalMs: 10,
      server,
    })
    expect(result.status).toBe('pending')
    expect(getTransaction).toHaveBeenCalledTimes(4)
  })

  it('returns pending when timeoutMs is 0 (exceeded before first attempt)', async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
      txHash: 'poll-timeout-before',
    })

    const server = { getTransaction } as unknown as rpc.Server

    // Use timeoutMs: 0 - should timeout immediately before any attempt
    const result = await pollTransactionStatus('poll-timeout-before', undefined, {
      maxAttempts: 10,
      intervalMs: 100,
      timeoutMs: 0,
      server,
    })
    expect(result.status).toBe('pending')
    // Should not call getTransaction since timeout is 0
    expect(getTransaction).toHaveBeenCalledTimes(0)
  })

  it('returns pending when timeoutMs is negative (exceeded before first attempt)', async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
      txHash: 'poll-timeout-negative',
    })

    const server = { getTransaction } as unknown as rpc.Server

    // Use negative timeout - should timeout immediately before any attempt
    const result = await pollTransactionStatus('poll-timeout-negative', undefined, {
      maxAttempts: 10,
      intervalMs: 100,
      timeoutMs: -1,
      server,
    })
    expect(result.status).toBe('pending')
    expect(getTransaction).toHaveBeenCalledTimes(0)
  })

  it('returns pending when timeoutMs is exceeded during polling', async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
      txHash: 'poll-timeout-during',
    })

    const server = { getTransaction } as unknown as rpc.Server

    // Timeout after 50ms, interval 100ms - should timeout after first attempt
    const result = await pollTransactionStatus('poll-timeout-during', undefined, {
      maxAttempts: 10,
      intervalMs: 100,
      timeoutMs: 50,
      server,
    })
    expect(result.status).toBe('pending')
    // Should only call once before timeout
    expect(getTransaction).toHaveBeenCalledTimes(1)
  })

  it('uses default timeoutMs (30000ms) when not specified', async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
      txHash: 'poll-default-timeout',
    })

    const server = { getTransaction } as unknown as rpc.Server

    const result = await pollTransactionStatus('poll-default-timeout', undefined, {
      maxAttempts: 10,
      intervalMs: 100,
      server,
    })
    // With defaults, should exhaust maxAttempts (10 * 100ms = 1000ms) which is less than default 30000ms
    expect(result.status).toBe('pending')
    expect(getTransaction).toHaveBeenCalledTimes(10)
  })

  it('timeoutMs takes precedence over maxAttempts * intervalMs', async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
      txHash: 'poll-timeout-precedence',
    })

    const server = { getTransaction } as unknown as rpc.Server

    // maxAttempts * intervalMs = 10 * 1000 = 10000ms, but timeoutMs = 100ms
    const result = await pollTransactionStatus('poll-timeout-precedence', undefined, {
      maxAttempts: 10,
      intervalMs: 1000,
      timeoutMs: 100,
      server,
    })
    expect(result.status).toBe('pending')
    // Should timeout before exhausting maxAttempts
    expect(getTransaction).toHaveBeenCalledTimes(1)
  })

  it('respects remaining time for final sleep', async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
      txHash: 'poll-sleep-adjust',
    })

    const server = { getTransaction } as unknown as rpc.Server

    const start = Date.now()
    // timeoutMs = 150ms, intervalMs = 100ms
    // First attempt at 0ms, sleep min(100, 150) = 100ms
    // Second attempt at ~100ms, sleep min(100, 50) = 50ms
    // Third attempt at ~150ms, timeout exceeded
    const result = await pollTransactionStatus('poll-sleep-adjust', undefined, {
      maxAttempts: 10,
      intervalMs: 100,
      timeoutMs: 150,
      server,
    })
    const elapsed = Date.now() - start
    expect(result.status).toBe('pending')
    // Should take approximately 150ms (not 200ms from 2 full intervals)
    expect(elapsed).toBeLessThan(200)
    expect(elapsed).toBeGreaterThanOrEqual(140)
    // Should only make 2 attempts (first at 0ms, second at ~100ms)
    expect(getTransaction).toHaveBeenCalledTimes(2)
  })

  it('rejects immediately with AbortError when signal is already aborted', async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
      txHash: 'poll-pre-aborted',
    })
    const server = { getTransaction } as unknown as rpc.Server
    const controller = new AbortController()
    controller.abort()

    await expect(
      pollTransactionStatus('poll-pre-aborted', undefined, {
        maxAttempts: 5,
        intervalMs: 1000,
        timeoutMs: 0,
        server,
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ name: 'AbortError' })

    expect(getTransaction).toHaveBeenCalledTimes(0)
  })

  it('stops polling and cancels pending sleep immediately on abort', async () => {
    const controller = new AbortController()
    const getTransaction = vi.fn().mockImplementation(async () => {
      setTimeout(() => controller.abort(), 10)
      return {
        status: rpc.Api.GetTransactionStatus.NOT_FOUND,
        txHash: 'poll-abort-sleep',
      }
    })
    const server = { getTransaction } as unknown as rpc.Server

    const start = Date.now()
    await expect(
      pollTransactionStatus('poll-abort-sleep', undefined, {
        maxAttempts: 5,
        intervalMs: 10000,
        timeoutMs: 30000,
        server,
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ name: 'AbortError' })
    const elapsed = Date.now() - start

    expect(elapsed).toBeLessThan(1000)
    expect(getTransaction).toHaveBeenCalledTimes(1)
  })

  it('rejects with AbortError if aborted during an in-flight RPC call', async () => {
    const controller = new AbortController()
    const getTransaction = vi.fn().mockImplementation(async () => {
      controller.abort()
      return {
        status: rpc.Api.GetTransactionStatus.NOT_FOUND,
        txHash: 'poll-abort-inflight',
      }
    })
    const server = { getTransaction } as unknown as rpc.Server

    await expect(
      pollTransactionStatus('poll-abort-inflight', undefined, {
        maxAttempts: 5,
        intervalMs: 10000,
        timeoutMs: 30000,
        server,
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ name: 'AbortError' })

    expect(getTransaction).toHaveBeenCalledTimes(1)
  })

  it('rejects with the custom abort reason when provided', async () => {
    const getTransaction = vi.fn()
    const server = { getTransaction } as unknown as rpc.Server
    const controller = new AbortController()
    const customReason = new Error('user navigated away')
    controller.abort(customReason)

    await expect(
      pollTransactionStatus('poll-abort-reason', undefined, {
        server,
        signal: controller.signal,
      }),
    ).rejects.toBe(customReason)

    expect(getTransaction).toHaveBeenCalledTimes(0)
  })

  it('completes normally when given an unaborted signal', async () => {
    const server = createMockServer({
      'poll-signal-ok': {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash: 'poll-signal-ok',
        ledger: 800,
        createdAt: 1700007000,
        envelopeXdr: mockEnvelopeXdr(),
      },
    })
    const controller = new AbortController()

    const result = await pollTransactionStatus('poll-signal-ok', undefined, {
      maxAttempts: 3,
      intervalMs: 10,
      server,
      signal: controller.signal,
    })
    expect(result.status).toBe('confirmed')
  })
})
