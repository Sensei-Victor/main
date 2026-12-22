import { useEffect, useState } from 'react'
import { getOpenDisputeCount } from '../stellar'
import { emitScrubbedTelemetry } from '../telemetry'

const REGISTRY_CONTRACT_ID = import.meta.env.VITE_HARPOCRATES_REGISTRY_ID ?? ''

/**
 * Open dispute count for a proof, as a discriminated state.
 *
 * `loading` covers the read still running and nothing to look up yet.
 * `known` carries the registry count, including zero. `unavailable`
 * means the read failed or gave no usable answer, so the count is
 * unknown and must not be shown as "no open disputes".
 */
export type OpenDisputeCountState =
  | { status: 'loading' }
  | { status: 'known'; count: number }
  | { status: 'unavailable' }

type Settled = {
  key: string
  state: OpenDisputeCountState
}

const EMPTY: Settled = { key: '', state: { status: 'loading' } }

type Options = {
  proofId: string | null | undefined
  sourceAddress?: string
  contractId?: string
}

/**
 * Read the open dispute count from the registry.
 *
 * A failed read is logged through the telemetry scrubber (error class
 * only, never the proof id or RPC payload) and reported as
 * `unavailable`, so the caller can show that the dispute status is
 * unknown instead of hiding the notice.
 */
export function useOpenDisputeCount({
  proofId,
  sourceAddress,
  contractId = REGISTRY_CONTRACT_ID,
}: Options): OpenDisputeCountState {
  const [settled, setSettled] = useState(EMPTY)
  const lookupKey = proofId && contractId
    ? `${contractId}|${proofId}|${sourceAddress ?? ''}`
    : ''

  useEffect(() => {
    if (!lookupKey || !proofId) return

    let cancelled = false
    void (async () => {
      let state: OpenDisputeCountState
      try {
        const count = await getOpenDisputeCount(contractId, proofId, sourceAddress)
        state = count === null ? { status: 'unavailable' } : { status: 'known', count }
      } catch (error) {
        emitScrubbedTelemetry('warn', 'provenance.dispute_count_unavailable', {
          reason: error instanceof Error ? error.name : 'unknown',
        })
        state = { status: 'unavailable' }
      }

      if (!cancelled) setSettled({ key: lookupKey, state })
    })()

    return () => {
      cancelled = true
    }
  }, [lookupKey, proofId, contractId, sourceAddress])

  if (!lookupKey || settled.key !== lookupKey) return { status: 'loading' }
  return settled.state
}
