import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { getOpenDisputeCount } from '../stellar'
import { useOpenDisputeCount } from './useOpenDisputeCount'

vi.mock('../stellar', () => ({
  getOpenDisputeCount: vi.fn(),
}))

const mockedGetOpenDisputeCount = vi.mocked(getOpenDisputeCount)

const CONTRACT_ID = `C${'A'.repeat(55)}`
const PROOF_ID = 'd'.repeat(64)
const SOURCE = `G${'B'.repeat(55)}`

let warnSpy: ReturnType<typeof vi.spyOn>

beforeEach(() => {
  mockedGetOpenDisputeCount.mockReset()
  warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
})

afterEach(() => {
  warnSpy.mockRestore()
})

describe('useOpenDisputeCount', () => {
  it('returns the registry count for the proof', async () => {
    mockedGetOpenDisputeCount.mockResolvedValue(2)

    const { result } = renderHook(() =>
      useOpenDisputeCount({ proofId: PROOF_ID, sourceAddress: SOURCE, contractId: CONTRACT_ID }),
    )

    expect(result.current).toEqual({ status: 'loading' })
    await waitFor(() => expect(result.current).toEqual({ status: 'known', count: 2 }))
    expect(mockedGetOpenDisputeCount).toHaveBeenCalledWith(CONTRACT_ID, PROOF_ID, SOURCE)
  })

  it('returns unavailable and logs a scrubbed warning when the RPC read fails', async () => {
    mockedGetOpenDisputeCount.mockRejectedValue(new TypeError(`simulation failed for ${PROOF_ID}`))

    const { result } = renderHook(() =>
      useOpenDisputeCount({ proofId: PROOF_ID, contractId: CONTRACT_ID }),
    )

    await waitFor(() => expect(result.current).toEqual({ status: 'unavailable' }))
    expect(warnSpy).toHaveBeenCalled()
    const logged = JSON.stringify(warnSpy.mock.calls)
    expect(logged).toContain('provenance.dispute_count_unavailable')
    expect(logged).toContain('TypeError')
    expect(logged).not.toContain(PROOF_ID)
  })

  it('returns unavailable when the registry gives no usable answer', async () => {
    mockedGetOpenDisputeCount.mockResolvedValue(null)

    const { result } = renderHook(() =>
      useOpenDisputeCount({ proofId: PROOF_ID, contractId: CONTRACT_ID }),
    )

    expect(result.current).toEqual({ status: 'loading' })
    await waitFor(() => expect(result.current).toEqual({ status: 'unavailable' }))
  })

  it('returns a known zero, distinct from unavailable', async () => {
    mockedGetOpenDisputeCount.mockResolvedValue(0)

    const { result } = renderHook(() =>
      useOpenDisputeCount({ proofId: PROOF_ID, contractId: CONTRACT_ID }),
    )

    await waitFor(() => expect(result.current).toEqual({ status: 'known', count: 0 }))
  })

  it('does not query without a proof id or contract id', () => {
    const noProof = renderHook(() => useOpenDisputeCount({ proofId: null, contractId: CONTRACT_ID }))
    const noContract = renderHook(() => useOpenDisputeCount({ proofId: PROOF_ID, contractId: '' }))

    expect(mockedGetOpenDisputeCount).not.toHaveBeenCalled()
    expect(noProof.result.current).toEqual({ status: 'loading' })
    expect(noContract.result.current).toEqual({ status: 'loading' })
  })

  it('drops a stale answer when the proof changes', async () => {
    mockedGetOpenDisputeCount.mockResolvedValueOnce(5).mockResolvedValueOnce(0)

    const { result, rerender } = renderHook(
      ({ proofId }) => useOpenDisputeCount({ proofId, contractId: CONTRACT_ID }),
      { initialProps: { proofId: PROOF_ID } },
    )
    await waitFor(() => expect(result.current).toEqual({ status: 'known', count: 5 }))

    rerender({ proofId: 'e'.repeat(64) })
    expect(result.current).toEqual({ status: 'loading' })
    await waitFor(() => expect(result.current).toEqual({ status: 'known', count: 0 }))
  })
})
