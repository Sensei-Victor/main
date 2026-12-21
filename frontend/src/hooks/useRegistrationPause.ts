import { useCallback, useEffect, useRef, useState } from 'react'
import { getRegistrationPause } from '../stellar'
import { useWallet } from './useWallet'

const CONTRACT_ID = import.meta.env.VITE_HARPOCRATES_REGISTRY_ID ?? ''

export type RegistrationPauseState = {
  paused: boolean
  expiresAt: number | null
}

/**
 * Registration pause state for the Studio banner.
 *
 * A failed read resolves to "not paused" so the banner stays hidden rather
 * than blocking registration on an unreadable registry; `refresh` re-reads
 * the pause records so an expiry that elapsed while the view was open can be
 * re-checked on demand.
 */
export function useRegistrationPause() {
  const [pause, setPause] = useState<RegistrationPauseState>({ paused: false, expiresAt: null })
  const [loading, setLoading] = useState(true)
  const { wallet } = useWallet()
  const mountedRef = useRef(true)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const refresh = useCallback(() => {
    if (!CONTRACT_ID) {
      setLoading(false)
      return
    }

    setLoading(true)
    getRegistrationPause(CONTRACT_ID, wallet || undefined)
      .then((state) => {
        if (mountedRef.current) setPause(state)
      })
      .catch(() => {
        if (mountedRef.current) setPause({ paused: false, expiresAt: null })
      })
      .finally(() => {
        if (mountedRef.current) setLoading(false)
      })
  }, [wallet])

  useEffect(() => {
    const timer = setTimeout(() => refresh(), 0)
    return () => clearTimeout(timer)
  }, [refresh])

  return { pause, loading, refresh }
}
