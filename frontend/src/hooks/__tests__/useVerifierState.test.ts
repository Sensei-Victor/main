import { renderHook, waitFor } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { getVerifierState } from '../../stellar'
import { useVerifierState } from '../useVerifierState'

vi.mock('../../stellar', () => ({
  getVerifierState: vi.fn(),
}))

const mockGetVerifierState = vi.mocked(getVerifierState)

describe('useVerifierState', () => {
  beforeEach(() => {
    mockGetVerifierState.mockReset()
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('returns the initial loading state before resolving', () => {
    mockGetVerifierState.mockResolvedValue({
      activeVerifier: null,
      pendingVerifier: null,
      previousVerifier: null,
      activationLedger: '0',
      overlapWindow: '0',
      rollbackWindow: '0',
      rollbackWindowEnd: '0',
      restoreRequired: false,
    })

    const { result } = renderHook(() => useVerifierState())

    expect(result.current.loading).toBe(true)
    expect(result.current.error).toBeNull()
    expect(result.current.restoreRequired).toBe(false)
  })

  it('resolves to success state with verifier data', async () => {
    mockGetVerifierState.mockResolvedValue({
      activeVerifier: 'GBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      pendingVerifier: null,
      previousVerifier: null,
      activationLedger: '1000',
      overlapWindow: '100',
      rollbackWindow: '50',
      rollbackWindowEnd: '1050',
      restoreRequired: false,
    })

    const { result } = renderHook(() => useVerifierState())

    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.verifierState?.activeVerifier).toBe('GBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')
    expect(result.current.restoreRequired).toBe(false)
    expect(result.current.error).toBeNull()
  })

  it('surfaces restore-required as distinct state', async () => {
    mockGetVerifierState.mockResolvedValue({
      activeVerifier: null,
      pendingVerifier: null,
      previousVerifier: null,
      activationLedger: '0',
      overlapWindow: '0',
      rollbackWindow: '0',
      rollbackWindowEnd: '0',
      restoreRequired: true,
    })

    const { result } = renderHook(() => useVerifierState())

    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.restoreRequired).toBe(true)
    expect(result.current.error).toBeNull()
  })

  it('reports an error state when getVerifierState rejects', async () => {
    mockGetVerifierState.mockRejectedValue(new Error('registry unavailable'))

    const { result } = renderHook(() => useVerifierState())

    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toBeTruthy()
    expect(result.current.verifierState).toBeNull()
    expect(result.current.restoreRequired).toBe(false)
  })

  it('propagates VerifierStateError from malformed reads', async () => {
    const error = new Error("Invalid verifier state field 'activation_ledger': must be a non-negative integer")
    ;(error as any).name = 'VerifierStateError'
    ;(error as any).field = 'activation_ledger'
    mockGetVerifierState.mockRejectedValue(error)

    const { result } = renderHook(() => useVerifierState())

    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toMatchObject({ name: 'VerifierStateError', field: 'activation_ledger' })
  })
})
