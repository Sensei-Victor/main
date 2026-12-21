/**
 * Tests for useRegistrationPause hook.
 * Mocks the stellar pause read and the wallet hook via vi.mock.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, renderHook, waitFor } from '@testing-library/react'
import { useRegistrationPause } from './useRegistrationPause'

const { getRegistrationPause } = vi.hoisted(() => ({
  getRegistrationPause: vi.fn(),
}))

vi.mock('../stellar', () => ({
  getRegistrationPause,
}))

vi.mock('./useWallet', () => ({
  useWallet: () => ({ wallet: null }),
}))

beforeEach(() => {
  getRegistrationPause.mockReset()
  getRegistrationPause.mockResolvedValue({ paused: false, expiresAt: null })
})

describe('useRegistrationPause', () => {
  it('resolves the registry pause state', async () => {
    getRegistrationPause.mockResolvedValue({ paused: true, expiresAt: 4102444800000 })

    const { result } = renderHook(() => useRegistrationPause())

    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.pause).toEqual({ paused: true, expiresAt: 4102444800000 })
    expect(getRegistrationPause).toHaveBeenCalledWith('CTESTID', undefined)
  })

  it('fails closed to a hidden banner when the pause read fails', async () => {
    getRegistrationPause.mockRejectedValue(new Error('registry unavailable'))

    const { result } = renderHook(() => useRegistrationPause())

    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.pause).toEqual({ paused: false, expiresAt: null })
  })

  it('re-reads the pause state when refresh is invoked', async () => {
    getRegistrationPause
      .mockResolvedValueOnce({ paused: true, expiresAt: 1 })
      .mockResolvedValueOnce({ paused: false, expiresAt: null })

    const { result } = renderHook(() => useRegistrationPause())
    await waitFor(() => expect(result.current.pause.paused).toBe(true))
    expect(getRegistrationPause).toHaveBeenCalledTimes(1)

    act(() => {
      result.current.refresh()
    })
    await waitFor(() => expect(result.current.pause.paused).toBe(false))
    expect(getRegistrationPause).toHaveBeenCalledTimes(2)
    expect(result.current.loading).toBe(false)
  })
})
