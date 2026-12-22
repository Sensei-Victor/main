import { afterEach, describe, expect, it, vi } from 'vitest'
import helper from '../public/noir/silent_witness_helper.json'
import main from '../public/noir/silent_witness.json'
import { CircuitInputError } from './circuitInputSchema'
import { generateAggregatedProof, generateSilentWitnessProof } from './noirClient'

const input = {
  videoHash: '11'.repeat(16) + '22'.repeat(16),
  credentialSecret: '12345',
  nullifierSecret: '67890',
}

afterEach(() => vi.unstubAllGlobals())

describe('versioned browser proving boundary', () => {
  it('rejects scope inputs that the published four-field artifact cannot bind', async () => {
    const fetchArtifact = vi.fn(async (path: string) => ({
      ok: true,
      json: async () => path.includes('helper') ? helper : main,
    }))
    vi.stubGlobal('fetch', fetchArtifact)

    await expect(generateSilentWitnessProof({ ...input, verifierScope: '7' })).rejects.toThrowError(
      new CircuitInputError('unsupported_input_schema'),
    )
    expect(fetchArtifact).toHaveBeenCalledTimes(2)
  })

  it('generates a four-field proof with the checked-in browser artifacts', async () => {
    vi.stubGlobal('fetch', vi.fn(async (path: string) => ({
      ok: true,
      json: async () => path.includes('helper') ? helper : main,
    })))

    const result = await generateSilentWitnessProof(input)
    expect(result.publicInputBytes).toBe(128)
    expect(result.proofBytes).toBeGreaterThan(64)
    expect(result.domainTag).toBeUndefined()
  }, 120_000)

  it('rejects invalid aggregation input without fetching or echoing it', async () => {
    const fetchArtifact = vi.fn()
    vi.stubGlobal('fetch', fetchArtifact)
    const secret = 'private-value'
    const invalidHash = 'private-hash-value'
    try {
      await generateAggregatedProof({
        videoHashes: [invalidHash],
        credentialSecret: secret,
        nullifierSecret: '67890',
      })
      throw new Error('expected rejection')
    } catch (error) {
      expect(error).toBeInstanceOf(CircuitInputError)
      expect((error as Error).message).toBe('invalid_input')
      expect((error as Error).message).not.toContain(secret)
      expect((error as Error).message).not.toContain(invalidHash)
    }
    expect(fetchArtifact).not.toHaveBeenCalled()
  })

  it('reads circuit artifacts through the bounded reader and clears cached promises on failure', async () => {
    vi.resetModules()
    const { generateSilentWitnessProof: freshGenerate } = await import('./noirClient')

    let attempt = 0
    const jsonSpy = vi.fn(async () => helper)
    const fetchArtifact = vi.fn(async (path: string) => {
      attempt += 1
      if (attempt <= 2) {
        return {
          ok: true,
          headers: new Headers({ 'content-length': String(Number.MAX_SAFE_INTEGER) }),
          json: jsonSpy,
        }
      }
      return {
        ok: true,
        json: async () => path.includes('helper') ? helper : main,
      }
    })
    vi.stubGlobal('fetch', fetchArtifact)

    await expect(freshGenerate({ ...input, verifierScope: '7' })).rejects.toThrowError(
      new CircuitInputError('proof_worker_memory_exceeded'),
    )
    expect(jsonSpy).not.toHaveBeenCalled()
    expect(fetchArtifact).toHaveBeenCalledTimes(2)

    // Subsequent call must retry because the failed cached promises were cleared.
    await expect(freshGenerate({ ...input, verifierScope: '7' })).rejects.toThrowError(
      new CircuitInputError('unsupported_input_schema'),
    )
    expect(fetchArtifact).toHaveBeenCalledTimes(4)
  })
})
