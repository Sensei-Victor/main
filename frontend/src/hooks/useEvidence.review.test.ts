import { act, renderHook } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { useEvidence } from './useEvidence'

const { hashFileInWorkerMock, embedVideoMock } = vi.hoisted(() => ({
  hashFileInWorkerMock: vi.fn(),
  embedVideoMock: vi.fn(),
}))

vi.mock('../config', () => ({
  appConfig: {
    harpocratesRegistryId: 'CTEST_REGISTRY_ID',
  },
}))

vi.mock('../stellar', () => ({
  CONTRACT_NETWORK_PASSPHRASE: 'Test SDF Network ; September 2015',
  getWalletNetwork: vi.fn(),
  registerProofOnStellar: vi.fn(),
}))

vi.mock('../workers/fileHashWorkerClient', () => ({
  hashFileInWorker: hashFileInWorkerMock,
}))

vi.mock('../services/evidenceService', () => ({
  embedVideo: embedVideoMock,
}))

describe('useEvidence pre-registration review', () => {
  afterEach(() => {
    vi.clearAllMocks()
  })

  async function prepareReadyEvidence() {
    hashFileInWorkerMock.mockResolvedValue('a'.repeat(64))
    embedVideoMock.mockResolvedValue({
      embeddedBlob: new Blob(['embedded']),
      embeddedHash: 'b'.repeat(64),
      metadataHash: 'c'.repeat(64),
    })
    Object.defineProperty(URL, 'createObjectURL', {
      configurable: true,
      value: () => 'blob:embedded',
    })
    Object.defineProperty(URL, 'revokeObjectURL', {
      configurable: true,
      value: vi.fn(),
    })

    const hook = renderHook(() => useEvidence())
    const file = new File(['synthetic-video'], 'sample.mp4', { lastModified: 1700000000000 })
    await act(async () => {
      await hook.result.current.handleEvidence(file)
    })
    return hook
  }

  it('builds a review snapshot with identity tier, statement digest, and network', async () => {
    const { result } = await prepareReadyEvidence()

    expect(result.current.review).toBeNull()
    await act(async () => {
      await result.current.openReview()
    })

    expect(result.current.review).not.toBeNull()
    expect(result.current.review?.tier).toBe('silent')
    expect(result.current.review?.tierTitle).toBe('Silent Witness')
    expect(result.current.review?.networkName).toBe('Testnet')
    expect(result.current.review?.networkPassphrase).toBe('Test SDF Network ; September 2015')
    expect(result.current.review?.statementDigest).toMatch(/^[0-9a-f]{64}$/)
    expect(result.current.reviewInvalidatedReason).toBeNull()
  })

  it('invalidates the review when identity tier or proof parameters change', async () => {
    const { result } = await prepareReadyEvidence()

    await act(async () => {
      await result.current.openReview()
    })
    expect(result.current.review).not.toBeNull()

    // Changing credential seed invalidates the active review
    act(() => {
      result.current.setCredentialSeed('new-secret-seed')
    })
    expect(result.current.review).toBeNull()
    expect(result.current.reviewInvalidatedReason).toMatch(/proof parameters changed/i)
    // Privacy check: secret seed must never appear in the invalidation message
    expect(result.current.reviewInvalidatedReason).not.toContain('new-secret-seed')

    // Re-open review, then change nullifier seed
    await act(async () => {
      await result.current.openReview()
    })
    expect(result.current.review).not.toBeNull()
    act(() => {
      result.current.setNullifierSeed('new-nullifier-seed')
    })
    expect(result.current.review).toBeNull()
    expect(result.current.reviewInvalidatedReason).toMatch(/proof parameters changed/i)

    // Re-open review, then change identity tier
    await act(async () => {
      await result.current.openReview()
    })
    expect(result.current.review).not.toBeNull()
    act(() => {
      result.current.setSelectedTier('source')
    })
    expect(result.current.review).toBeNull()
    expect(result.current.reviewInvalidatedReason).toMatch(/identity tier changed/i)
  })

  it('invalidates the review when a new source file is selected', async () => {
    const { result } = await prepareReadyEvidence()

    await act(async () => {
      await result.current.openReview()
    })
    expect(result.current.review).not.toBeNull()

    hashFileInWorkerMock.mockResolvedValueOnce('d'.repeat(64))
    const nextFile = new File(['next-video'], 'next.mp4', { lastModified: 1700000001000 })
    await act(async () => {
      await result.current.handleEvidence(nextFile)
    })

    expect(result.current.review).toBeNull()
    expect(result.current.reviewInvalidatedReason).toMatch(/source file changed/i)
  })

  it('fails closed when registerProof is called without an active review', async () => {
    const { result } = await prepareReadyEvidence()

    await act(async () => {
      await result.current.registerProof('GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF')
    })

    expect(result.current.stage).toBe('ready')
    expect(result.current.registration).toBeNull()
    expect(result.current.message).toMatch(/review the evidence package before registering/i)
  })

  it('requires a fresh review after resuming an interrupted upload', async () => {
    const { result } = await prepareReadyEvidence()
    await act(async () => {
      await result.current.openReview()
    })
    expect(result.current.review).not.toBeNull()

    // Start a replacement run and cancel it mid-hash.
    hashFileInWorkerMock.mockImplementationOnce(
      (_file: File, _onProgress: unknown, signal: AbortSignal) =>
        new Promise<string>((_resolve, reject) => {
          signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), {
            once: true,
          })
        }),
    )
    const nextFile = new File(['next-video'], 'next.mp4', { lastModified: 1700000001000 })
    let run!: Promise<void>
    act(() => {
      run = result.current.handleEvidence(nextFile)
    })
    act(() => {
      result.current.cancelEvidence()
    })
    await act(async () => {
      await run
    })
    expect(result.current.interruptedSession.category).toBe('resumable')

    await act(async () => {
      await result.current.resumeEvidence()
    })
    expect(result.current.stage).toBe('ready')
    expect(result.current.review).toBeNull()

    await act(async () => {
      await result.current.registerProof('GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF')
    })
    expect(result.current.registration).toBeNull()
    expect(result.current.message).toMatch(/review/i)
  })
})
