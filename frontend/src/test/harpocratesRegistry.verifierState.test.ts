import { describe, it, expect, vi, beforeEach } from 'vitest'
import { xdrToScVal, scValToNative, nativeToScVal, rpc } from '@stellar/stellar-sdk'

const simulateTransaction = vi.fn()
const getAccount = vi.fn()

vi.mock('@stellar/stellar-sdk', async () => {
  const actual = await vi.importActual('@stellar/stellar-sdk')
  return {
    ...actual,
    rpc: {
      ...actual.rpc,
      Server: class {
        getAccount = getAccount
        simulateTransaction = simulateTransaction
      },
    },
    Contract: class {
      constructor(public id: string) {}
      call = vi.fn().mockReturnValue({})
    },
    TransactionBuilder: class {
      constructor(public account: unknown, public opts: unknown) {}
      addOperation = vi.fn().mockReturnThis()
      setTimeout = vi.fn().mockReturnThis()
      build = vi.fn().mockReturnValue({})
    },
  }
})

vi.mock('@stellar/freighter-api', async () => {
  const actual = await vi.importActual('@stellar/freighter-api')
  return {
    ...actual,
    signTransaction: vi.fn(),
  }
})

const { getVerifierState, VerifierStateError } = await import('../harpocratesRegistry')

const CONTRACT_ID = 'CCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
const SOURCE = 'G' + 'A'.repeat(55)
const OTHER_VERIFIER = 'G' + 'B'.repeat(55)

function success(retval: unknown) {
  return {
    result: { retval: nativeToScVal(retval) },
    latestLedger: 1,
    events: [],
  }
}

beforeEach(() => {
  simulateTransaction.mockReset()
  getAccount.mockReset()
  getAccount.mockResolvedValue({
    accountId: () => SOURCE,
    sequenceNumber: () => '0',
  })
  vi.spyOn(rpc.Api, 'isSimulationRestore').mockReturnValue(false)
  vi.spyOn(rpc.Api, 'isSimulationSuccess').mockReturnValue(true)
})

describe('getVerifierState validation', () => {
  it('decodes a valid verifier state record', async () => {
    simulateTransaction.mockResolvedValue(
      success({
        active_verifier: SOURCE,
        pending_verifier: OTHER_VERIFIER,
        previous_verifier: null,
        activation_ledger: 1000,
        overlap_window: 100,
        rollback_window: 50,
        rollback_window_end: 1050,
      }),
    )

    const state = await getVerifierState(CONTRACT_ID, SOURCE)

    expect(state).toEqual({
      activeVerifier: SOURCE,
      pendingVerifier: OTHER_VERIFIER,
      previousVerifier: null,
      activationLedger: '1000',
      overlapWindow: '100',
      rollbackWindow: '50',
      rollbackWindowEnd: '1050',
      restoreRequired: false,
    })
  })

  it('treats absent verifier slots as null', async () => {
    simulateTransaction.mockResolvedValue(
      success({
        active_verifier: null,
        pending_verifier: null,
        previous_verifier: null,
        activation_ledger: 0,
        overlap_window: 0,
        rollback_window: 0,
        rollback_window_end: 0,
      }),
    )

    const state = await getVerifierState(CONTRACT_ID, SOURCE)

    expect(state?.activeVerifier).toBeNull()
    expect(state?.pendingVerifier).toBeNull()
    expect(state?.previousVerifier).toBeNull()
    expect(state?.activationLedger).toBe('0')
    expect(state?.restoreRequired).toBe(false)
  })

  it('throws VerifierStateError when activation_ledger is missing', async () => {
    simulateTransaction.mockResolvedValue(
      success({
        active_verifier: SOURCE,
        pending_verifier: null,
        previous_verifier: null,
        overlap_window: 100,
        rollback_window: 50,
        rollback_window_end: 1050,
      }),
    )

    await expect(getVerifierState(CONTRACT_ID, SOURCE)).rejects.toMatchObject({
      name: 'VerifierStateError',
      field: 'activation_ledger',
    })
  })

  it('throws VerifierStateError when a ledger field is negative', async () => {
    simulateTransaction.mockResolvedValue(
      success({
        active_verifier: SOURCE,
        pending_verifier: null,
        previous_verifier: null,
        activation_ledger: -1,
        overlap_window: 100,
        rollback_window: 50,
        rollback_window_end: 1050,
      }),
    )

    await expect(getVerifierState(CONTRACT_ID, SOURCE)).rejects.toMatchObject({
      name: 'VerifierStateError',
      field: 'activation_ledger',
    })
  })

  it('throws VerifierStateError when a ledger field is non-integer', async () => {
    simulateTransaction.mockResolvedValue(
      success({
        active_verifier: SOURCE,
        pending_verifier: null,
        previous_verifier: null,
        activation_ledger: '10.5',
        overlap_window: 100,
        rollback_window: 50,
        rollback_window_end: 1050,
      }),
    )

    await expect(getVerifierState(CONTRACT_ID, SOURCE)).rejects.toMatchObject({
      name: 'VerifierStateError',
      field: 'activation_ledger',
    })
  })

  it('throws VerifierStateError when active_verifier is not a Stellar address', async () => {
    simulateTransaction.mockResolvedValue(
      success({
        active_verifier: 'not-an-address',
        pending_verifier: null,
        previous_verifier: null,
        activation_ledger: 1000,
        overlap_window: 100,
        rollback_window: 50,
        rollback_window_end: 1050,
      }),
    )

    await expect(getVerifierState(CONTRACT_ID, SOURCE)).rejects.toMatchObject({
      name: 'VerifierStateError',
      field: 'active_verifier',
    })
  })

  it('throws VerifierStateError when a window field is missing', async () => {
    simulateTransaction.mockResolvedValue(
      success({
        active_verifier: SOURCE,
        pending_verifier: null,
        previous_verifier: null,
        activation_ledger: 1000,
        rollback_window: 50,
        rollback_window_end: 1050,
      }),
    )

    await expect(getVerifierState(CONTRACT_ID, SOURCE)).rejects.toMatchObject({
      name: 'VerifierStateError',
      field: 'overlap_window',
    })
  })

  it('throws VerifierStateError when pending_verifier is not a Stellar address', async () => {
    simulateTransaction.mockResolvedValue(
      success({
        active_verifier: SOURCE,
        pending_verifier: 'not-an-address',
        previous_verifier: null,
        activation_ledger: 1000,
        overlap_window: 100,
        rollback_window: 50,
        rollback_window_end: 1050,
      }),
    )

    await expect(getVerifierState(CONTRACT_ID, SOURCE)).rejects.toMatchObject({
      name: 'VerifierStateError',
      field: 'pending_verifier',
    })
  })
})

describe('getVerifierState restore-required handling', () => {
  it('surfaces restore-required simulation as distinct state', async () => {
    vi.spyOn(rpc.Api, 'isSimulationRestore').mockReturnValue(true)
    vi.spyOn(rpc.Api, 'isSimulationSuccess').mockReturnValue(false)

    simulateTransaction.mockResolvedValue(
      success({
        active_verifier: SOURCE,
        pending_verifier: null,
        previous_verifier: null,
        activation_ledger: 0,
        overlap_window: 0,
        rollback_window: 0,
        rollback_window_end: 0,
      }),
    )

    const state = await getVerifierState(CONTRACT_ID, SOURCE)

    expect(state).toEqual({
      activeVerifier: null,
      pendingVerifier: null,
      previousVerifier: null,
      activationLedger: '0',
      overlapWindow: '0',
      rollbackWindow: '0',
      rollbackWindowEnd: '0',
      restoreRequired: true,
    })
  })
})
