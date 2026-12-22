import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  DEFAULT_TEARDOWN_TIMEOUT_MS,
  ProofWorkerManager,
  boundProofWorkerDiagnostic,
  buildOfflineWorkerCapabilityReport,
  PROOF_WORKER_DIAGNOSTIC_MAX_BYTES,
} from './proof-worker-manager'
import { PROOF_WORKER_MEMORY_LIMITS } from '../proofWorkerMemory'
import { ProofWorkerLogger } from './proof-worker-logger'
import type { ProofWorkerMessage, ProofWorkerResponse } from './proof.worker.types'
import { PROOF_WORKER_PROTOCOL_VERSION } from './proof.worker.types'

/**
 * `ProofWorkerManager` does not spawn a real worker yet: `init` only flips
 * the initialized flag, and the `postMessage` calls are commented out, so a
 * verify request settles only through its timeout. These tests pin that
 * behaviour, so wiring up a real worker later will show up as a test change.
 * A fake `Worker` is injected where the manager does touch one (`destroy`).
 */

const ALLOWED_ORIGIN = 'https://evidence-studio.example.com'

// Distinctive values; they must never appear in anything the logger receives.
const EVIDENCE = 'evidence-WITNESS-7f3a9c'
const PROOF = 'proof-SECRET-b81d2e'
const CONTRACT = 'C'.repeat(56)

type Internals = {
  worker: Worker | null
  messageHandlers: Map<string, (response: ProofWorkerResponse) => void>
  isInitialized: boolean
}

function internals(manager: ProofWorkerManager): Internals {
  return manager as unknown as Internals
}

class FakeWorker {
  static live = new Set<FakeWorker>()
  terminated = false
  listeners = new Map<string, Set<EventListener>>()
  posted: unknown[] = []
  onmessage: ((event: MessageEvent) => void) | null = null
  onerror: ((event: ErrorEvent) => void) | null = null

  constructor() {
    FakeWorker.live.add(this)
  }

  postMessage(message: unknown) {
    this.posted.push(message)
  }

  addEventListener(type: string, listener: EventListener) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set())
    this.listeners.get(type)!.add(listener)
  }

  removeEventListener(type: string, listener: EventListener) {
    this.listeners.get(type)?.delete(listener)
  }

  emit(type: string, event: Event) {
    this.listeners.get(type)?.forEach((listener) => listener(event))
  }

  terminate() {
    this.terminated = true
    this.listeners.clear()
    FakeWorker.live.delete(this)
  }

  listenerCount() {
    let n = 0
    this.listeners.forEach((set) => (n += set.size))
    return n
  }
}

const managers: ProofWorkerManager[] = []
let logSpy: ReturnType<typeof vi.spyOn>

function createManager(config?: ConstructorParameters<typeof ProofWorkerManager>[0]) {
  const manager = new ProofWorkerManager(config)
  managers.push(manager)
  return manager
}

function loggedText(): string {
  return JSON.stringify(logSpy.mock.calls)
}

beforeEach(() => {
  logSpy = vi.spyOn(ProofWorkerLogger.prototype, 'log')
  vi.spyOn(console, 'info').mockImplementation(() => {})
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.spyOn(console, 'debug').mockImplementation(() => {})
})

afterEach(() => {
  while (managers.length) managers.pop()?.destroy()
  vi.useRealTimers()
  vi.restoreAllMocks()
  // No fake worker may outlive its test.
  expect(FakeWorker.live.size).toBe(0)
  FakeWorker.live.clear()
})

describe('ProofWorkerManager construction', () => {
  it('rejects an invalid CSP config', () => {
    expect(() => new ProofWorkerManager({ maxMemoryMB: 0 })).toThrow('Invalid maxMemoryMB')
    expect(() => new ProofWorkerManager({ maxExecutionTimeMs: 300001 })).toThrow('Invalid maxExecutionTimeMs')
  })
})

describe('init', () => {
  it('initializes without an origin and logs the CSP config only', async () => {
    const manager = createManager()

    await manager.init()

    expect(internals(manager).isInitialized).toBe(true)
    expect(logSpy).toHaveBeenCalledWith('info', 'Worker manager initialized', expect.objectContaining({ cspConfig: expect.any(Object) }))
  })

  it('accepts an allowed origin', async () => {
    const manager = createManager()

    await expect(manager.init(ALLOWED_ORIGIN)).resolves.toBeUndefined()
    expect(internals(manager).isInitialized).toBe(true)
  })

  it('rejects an origin that is not allowed and stays uninitialized', async () => {
    const manager = createManager()

    await expect(manager.init('https://evil.example')).rejects.toThrow('Origin not allowed: https://evil.example')
    expect(internals(manager).isInitialized).toBe(false)
    await expect(manager.verifyProof(EVIDENCE, PROOF, CONTRACT)).rejects.toThrow('Worker manager not initialized')
  })

  it('warns and does nothing on a second init', async () => {
    const manager = createManager()
    await manager.init()
    logSpy.mockClear()

    await manager.init()

    expect(logSpy).toHaveBeenCalledTimes(1)
    expect(logSpy).toHaveBeenCalledWith('warn', 'Worker already initialized', undefined)
  })
})

describe('verifyProof', () => {
  it('refuses to run before init', async () => {
    const manager = createManager()

    await expect(manager.verifyProof(EVIDENCE, PROOF, CONTRACT)).rejects.toThrow('Worker manager not initialized')
  })

  it('registers a handler, then times out and removes it', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 500)
    const assertion = expect(pending).rejects.toThrow('Verification timed out')
    expect(internals(manager).messageHandlers.size).toBe(1)

    await vi.advanceTimersByTimeAsync(499)
    expect(internals(manager).messageHandlers.size).toBe(1)
    await vi.advanceTimersByTimeAsync(1)

    await assertion
    expect(internals(manager).messageHandlers.size).toBe(0)
  })

  it('falls back to the CSP maxExecutionTimeMs when no timeout is given', async () => {
    vi.useFakeTimers()
    const manager = createManager({ maxExecutionTimeMs: 2000 })
    await manager.init()

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT)
    const assertion = expect(pending).rejects.toThrow('Verification timed out')

    await vi.advanceTimersByTimeAsync(1999)
    expect(internals(manager).messageHandlers.size).toBe(1)
    await vi.advanceTimersByTimeAsync(1)
    await assertion
  })

  it('resolves with the response and clears its timer when its handler is called', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 1000)
    const [id, handler] = [...internals(manager).messageHandlers.entries()][0]
    const response: ProofWorkerResponse = { type: 'success', id, data: { valid: true } }
    handler(response)

    await expect(pending).resolves.toEqual(response)
    expect(internals(manager).messageHandlers.size).toBe(0)
    // The timeout was cleared: advancing past it must not reject anything.
    await vi.advanceTimersByTimeAsync(5000)
    expect(vi.getTimerCount()).toBe(0)
  })

  it('keeps concurrent requests independent, each with its own id and timeout', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const short = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 100)
    const long = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 300)
    const shortDone = expect(short).rejects.toThrow('Verification timed out')
    const ids = [...internals(manager).messageHandlers.keys()]
    expect(ids).toHaveLength(2)
    expect(new Set(ids).size).toBe(2)

    await vi.advanceTimersByTimeAsync(100)
    await shortDone
    expect([...internals(manager).messageHandlers.keys()]).toEqual([ids[1]])

    const longDone = expect(long).rejects.toThrow('Verification timed out')
    await vi.advanceTimersByTimeAsync(200)
    await longDone
    expect(internals(manager).messageHandlers.size).toBe(0)
  })

  it('is not settled by unexpected worker messages or worker errors (no listener is attached)', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()
    const fake = new FakeWorker()
    internals(manager).worker = fake as unknown as Worker

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 200)
    const assertion = expect(pending).rejects.toThrow('Verification timed out')
    fake.emit('message', new MessageEvent('message', { data: { type: 'bogus', id: 'nope' } }))
    fake.emit('error', new Event('error'))

    expect(fake.listenerCount()).toBe(0)
    expect(fake.posted).toEqual([])
    expect(internals(manager).messageHandlers.size).toBe(1)

    await vi.advanceTimersByTimeAsync(200)
    await assertion
  })

  it('never passes evidence or proof material to the logger', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 50)
    const assertion = expect(pending).rejects.toThrow()
    await vi.advanceTimersByTimeAsync(50)
    await assertion
    await manager.cancelProof()
    manager.destroy()

    const text = loggedText()
    expect(text).toContain('Sending verify message')
    expect(text).not.toContain(EVIDENCE)
    expect(text).not.toContain(PROOF)
    for (const call of logSpy.mock.calls) {
      const context = call[2] as Record<string, unknown> | undefined
      if (!context) continue
      for (const key of Object.keys(context)) {
        expect(key).not.toMatch(/evidence|proof|witness|secret|nullifier/i)
      }
    }
  })
})

describe('cancelProof', () => {
  it('refuses to run before init', async () => {
    const manager = createManager()

    await expect(manager.cancelProof()).rejects.toThrow('Worker manager not initialized')
  })

  it('logs a cancel message id and leaves pending verify handlers alone', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()
    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 100)
    const assertion = expect(pending).rejects.toThrow('Verification timed out')

    await expect(manager.cancelProof()).resolves.toBeUndefined()

    expect(logSpy).toHaveBeenCalledWith('info', 'Sending cancel message', { id: expect.stringMatching(/^cancel_\d+$/) })
    expect(internals(manager).messageHandlers.size).toBe(1)
    await vi.advanceTimersByTimeAsync(100)
    await assertion
  })
})

describe('getStatus and getCSPHeaders', () => {
  it('reports an idle worker', () => {
    expect(createManager().getStatus()).toEqual({ isRunning: false, currentTaskId: undefined, memoryUsage: undefined })
  })

  it('returns the sandbox CSP headers', () => {
    const headers = createManager().getCSPHeaders()

    expect(headers['Content-Security-Policy']).toContain("default-src 'none'")
    expect(headers['Content-Security-Policy']).toContain("worker-src 'self'")
    expect(headers['X-Frame-Options']).toBe('DENY')
    expect(headers['X-Content-Type-Options']).toBe('nosniff')
  })

  it('omits the CSP header when sandbox is off', () => {
    const headers = createManager({ sandbox: false }).getCSPHeaders()

    expect(headers['Content-Security-Policy']).toBeUndefined()
    expect(headers['X-Frame-Options']).toBe('DENY')
  })
})

describe('offline worker capability report', () => {
  const capableGlobal = {
    Worker: FakeWorker,
    WebAssembly: function WebAssembly() {},
    crypto: { subtle: {} },
    BigInt,
    ArrayBuffer,
  } as unknown as typeof globalThis

  it('inspects required browser features and configured artifact metadata offline without network or worker init', () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(() => {
      throw new Error('fetch must not be called during offline capability inspection')
    })
    const manager = createManager({ maxMemoryMB: 256, maxExecutionTimeMs: 45000 })

    const report = manager.getOfflineCapabilityReport({ globalObj: capableGlobal })

    expect(report.offline).toBe(true)
    expect(report.ready).toBe(true)
    expect(report.issues).toEqual([])
    expect(report.browser.ok).toBe(true)
    expect(report.browser.tier).toBe('supported')
    expect(report.browser.missing).toEqual([])
    expect(report.artifacts.publishedArtifactCount).toBeGreaterThan(0)
    expect(report.artifacts.allArtifactsWithinLimit).toBe(true)
    expect(report.csp).toEqual({
      sandbox: true,
      maxMemoryMB: 256,
      maxExecutionTimeMs: 45000,
      allowedOriginsCount: 2,
    })
    expect(internals(manager).isInitialized).toBe(false)
    expect(internals(manager).worker).toBeNull()
    expect(FakeWorker.live.size).toBe(0)
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('fails closed when required browser capabilities are missing', () => {
    const missingCapabilitiesGlobal = {
      BigInt,
      ArrayBuffer,
    } as unknown as typeof globalThis

    const report = createManager().getOfflineCapabilityReport({
      globalObj: missingCapabilitiesGlobal,
    })

    expect(report.offline).toBe(true)
    expect(report.ready).toBe(false)
    expect(report.browser.ok).toBe(false)
    expect(report.browser.tier).toBe('unsupported')
    expect(report.browser.missing).toEqual(['Worker', 'moduleWorkerType', 'WebAssembly', 'SubtleCrypto'])
    expect(report.issues).toContain(report.browser.reason)
  })

  it('fails closed when configured artifact metadata is empty or exceeds limits', () => {
    const emptyManifestReport = buildOfflineWorkerCapabilityReport({
      globalObj: capableGlobal,
      manifest: { format: 'test', version: 1, artifacts: [] },
    })
    expect(emptyManifestReport.ready).toBe(false)
    expect(emptyManifestReport.issues).toContain(
      'No published proving artifacts configured in manifest.',
    )

    const oversizedArtifactReport = buildOfflineWorkerCapabilityReport({
      globalObj: capableGlobal,
      cspConfig: { maxMemoryMB: 1 },
      manifest: {
        format: 'test',
        version: 1,
        artifacts: [
          {
            path: 'frontend/public/noir/oversized.json',
            raw_bytes: PROOF_WORKER_MEMORY_LIMITS.maxArtifactBytes + 1,
          },
        ],
      },
    })
    expect(oversizedArtifactReport.ready).toBe(false)
    expect(oversizedArtifactReport.artifacts.allArtifactsWithinLimit).toBe(false)
    expect(oversizedArtifactReport.issues).toContain(
      'One or more configured proving artifacts exceed the worker artifact byte limit.',
    )
  })
})

describe('destroy', () => {
  it('terminates the worker, clears handlers and resets initialization', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()
    const fake = new FakeWorker()
    fake.addEventListener('message', () => {})
    internals(manager).worker = fake as unknown as Worker
    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 100)
    pending.catch(() => {})

    manager.destroy()

    expect(fake.terminated).toBe(true)
    expect(fake.listenerCount()).toBe(0)
    expect(internals(manager).worker).toBeNull()
    expect(internals(manager).messageHandlers.size).toBe(0)
    expect(internals(manager).isInitialized).toBe(false)
    await expect(manager.verifyProof(EVIDENCE, PROOF, CONTRACT)).rejects.toThrow('Worker manager not initialized')
    await vi.advanceTimersByTimeAsync(100)
  })

  it('is safe without a worker and can be re-initialized afterwards', async () => {
    const manager = createManager()
    await manager.init()

    expect(() => manager.destroy()).not.toThrow()
    expect(() => manager.destroy()).not.toThrow()
    await manager.init()
    expect(internals(manager).isInitialized).toBe(true)
  })
})

describe('boundProofWorkerDiagnostic and telemetry forwarding', () => {
  it('redacts witness-shaped values while retaining stable stage and error identifiers', () => {
    const witnessHex = '0x' + 'ab'.repeat(32)
    const fieldElement = '1234567890123456789012345678901234567890'
    const bounded = boundProofWorkerDiagnostic({
      level: 'error',
      stage: 'generating_witness',
      errorCode: 'PROOF_GENERATION_FAILED',
      code: 'proof_worker_memory_exceeded',
      id: 'msg_123',
      message: `Witness execution failed for witness=${witnessHex} scalar=${fieldElement} evidence=${EVIDENCE} proof=${PROOF}`,
      context: {
        witness: [1n, 2n, 3n],
        credentialSecret: 'super-secret-value',
        rawBytes: new Uint8Array([1, 2, 3, 4]),
        witnessVector: [11, 22, 33, 44, 55],
        duration_ms: 42,
      },
    })

    const serialized = JSON.stringify(bounded)
    expect(bounded.stage).toBe('generating_witness')
    expect(bounded.errorCode).toBe('PROOF_GENERATION_FAILED')
    expect(bounded.code).toBe('proof_worker_memory_exceeded')
    expect(bounded.id).toBe('msg_123')
    expect(bounded.redactedWitnessValues).toBeGreaterThan(0)
    expect(serialized).not.toContain(witnessHex)
    expect(serialized).not.toContain(fieldElement)
    expect(serialized).not.toContain(EVIDENCE)
    expect(serialized).not.toContain(PROOF)
    expect(serialized).not.toContain('super-secret-value')
    expect(bounded.context?.duration_ms).toBe(42)
  })

  it('caps oversized diagnostic payloads to maxBytes while preserving stage and errorCode', () => {
    const maxBytes = 256
    const oversizedMessage = 'prover diagnostic failure: ' + 'x'.repeat(2000)
    const bounded = boundProofWorkerDiagnostic(
      {
        level: 'error',
        stage: 'proving',
        errorCode: 'MEMORY_LIMIT_EXCEEDED',
        message: oversizedMessage,
        context: {
          extra: 'y'.repeat(1000),
        },
      },
      { maxBytes },
    )

    const serializedBytes = new TextEncoder().encode(JSON.stringify(bounded)).byteLength
    expect(bounded.truncated).toBe(true)
    expect(bounded.stage).toBe('proving')
    expect(bounded.errorCode).toBe('MEMORY_LIMIT_EXCEEDED')
    expect(bounded.context).toBeUndefined()
    expect(serializedBytes).toBeLessThanOrEqual(maxBytes)
    expect(bounded.byteLength).toBe(serializedBytes)
  })

  it('forwards bounded diagnostics to telemetry via ProofWorkerManager', () => {
    const manager = createManager()
    const emit = vi.fn()
    const secretHex = 'deadbeef'.repeat(8)

    const result = manager.forwardDiagnosticToTelemetry(
      {
        level: 'warn',
        stage: 'verifying',
        errorCode: 'TIMEOUT',
        message: `Verification timed out with ${secretHex}`,
        context: { proof: PROOF, retryable: true },
      },
      { maxBytes: PROOF_WORKER_DIAGNOSTIC_MAX_BYTES, emit },
    )

    expect(emit).toHaveBeenCalledTimes(1)
    expect(emit).toHaveBeenCalledWith(
      'warn',
      'proof_worker.diagnostic',
      expect.objectContaining({
        stage: 'verifying',
        errorCode: 'TIMEOUT',
        truncated: false,
      }),
    )
    const emittedJson = JSON.stringify(emit.mock.calls[0])
    expect(emittedJson).not.toContain(secretHex)
    expect(emittedJson).not.toContain(PROOF)
    expect(result.byteLength).toBeLessThanOrEqual(PROOF_WORKER_DIAGNOSTIC_MAX_BYTES)
  })
})


describe('protocol version compatibility', () => {
  it('accepts the exact supported protocol version and rejects mismatched or non-integer versions without fallback parsing', async () => {
    const {
      PROOF_WORKER_PROTOCOL_VERSION,
      validateWorkerProtocolVersion,
    } = await import('./proof-worker-manager')

    expect(validateWorkerProtocolVersion(PROOF_WORKER_PROTOCOL_VERSION)).toEqual({
      compatible: true,
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
      reloadRequired: false,
    })

    // Mismatched integer versions (older/newer)
    expect(validateWorkerProtocolVersion(PROOF_WORKER_PROTOCOL_VERSION + 1)).toMatchObject({
      compatible: false,
      code: 'PROTOCOL_VERSION_MISMATCH',
      expectedVersion: PROOF_WORKER_PROTOCOL_VERSION,
      receivedVersion: PROOF_WORKER_PROTOCOL_VERSION + 1,
      reloadRequired: true,
      privacySafe: true,
    })

    // Boundary & malformed inputs: must fail closed without coercing strings/floats/zero
    for (const invalid of [undefined, null, 0, -1, 1.5, Number.NaN, '1', { version: 1 }]) {
      expect(validateWorkerProtocolVersion(invalid)).toMatchObject({
        compatible: false,
        code: 'PROTOCOL_VERSION_MISMATCH',
        expectedVersion: PROOF_WORKER_PROTOCOL_VERSION,
        receivedVersion: null,
        reloadRequired: true,
        privacySafe: true,
      })
    }
  })

  it('fails before accepting transferred buffers and returns a reload-required response on mismatch', async () => {
    vi.useFakeTimers()
    const { PROOF_WORKER_PROTOCOL_VERSION } = await import('./proof-worker-manager')
    const manager = createManager()
    await manager.init()

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 1000)
    const [id] = [...internals(manager).messageHandlers.keys()]
    const acceptBuffers = vi.fn(() => [new ArrayBuffer(16)])

    const result = manager.handleWorkerMessage(
      {
        protocolVersion: PROOF_WORKER_PROTOCOL_VERSION + 1,
        type: 'success',
        id,
        data: { valid: true, result: { evidence: EVIDENCE, proof: PROOF } },
      },
      acceptBuffers,
    )

    expect(acceptBuffers).not.toHaveBeenCalled()
    expect(result).toMatchObject({
      type: 'error',
      id,
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
      error: {
        code: 'PROTOCOL_VERSION_MISMATCH',
        privacySafe: true,
        reloadRequired: true,
      },
    })
    expect(result.error?.message).toContain('Reload required')
    await expect(pending).resolves.toEqual(result)
    expect(internals(manager).messageHandlers.size).toBe(0)

    const text = loggedText()
    expect(text).not.toContain(EVIDENCE)
    expect(text).not.toContain(PROOF)
  })

  it('rejects stringified or missing protocol versions without unsafe fallback parsing or accepting buffers', async () => {
    const manager = createManager()
    await manager.init()
    const acceptBuffers = vi.fn(() => [new ArrayBuffer(8)])

    const missing = manager.handleWorkerMessage({ type: 'success', id: 'req-1' }, acceptBuffers)
    const stringified = manager.handleWorkerMessage(
      { protocolVersion: String(manager.getProtocolVersion()), type: 'success', id: 'req-2' },
      acceptBuffers,
    )
    const primitive = manager.handleWorkerMessage('not-an-object', acceptBuffers)

    expect(acceptBuffers).not.toHaveBeenCalled()
    for (const res of [missing, stringified, primitive]) {
      expect(res.type).toBe('error')
      expect(res.error?.code).toBe('PROTOCOL_VERSION_MISMATCH')
      expect(res.error?.reloadRequired).toBe(true)
      expect(res.error?.privacySafe).toBe(true)
    }
  })

  it('accepts transferred buffers and settles normally when protocolVersion matches', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 1000)
    const [id] = [...internals(manager).messageHandlers.keys()]
    const buffer = new ArrayBuffer(16)
    const acceptBuffers = vi.fn(() => [buffer])

    const response: ProofWorkerResponse = {
      protocolVersion: manager.getProtocolVersion(),
      type: 'success',
      id,
      data: { valid: true },
    }
    const handled = manager.handleWorkerMessage(response, acceptBuffers)

    expect(acceptBuffers).toHaveBeenCalledTimes(1)
    expect(handled).toEqual(response)
    await expect(pending).resolves.toEqual(response)
    expect(internals(manager).messageHandlers.size).toBe(0)
  })
})

describe('getResourceAdmissionDecision', () => {
  it('explains memory, thread, and concurrency decisions before proving starts', () => {
    const manager = createManager({ maxMemoryMB: 256 })
    const decision = manager.getResourceAdmissionDecision({
      crossOriginIsolated: true,
      hardwareConcurrency: 4,
      deviceMemoryGB: 8,
    })

    expect(decision.admitted).toBe(true)
    expect(decision.mode).toBe('multithreaded')
    expect(decision.threads.admitted).toBe(4)
    expect(decision.memory.maxMemoryBytes).toBe(256 * 1024 * 1024)
    expect(decision.concurrency.activeTasks).toBe(0)
    expect(decision.concurrency.maxConcurrentTasks).toBe(1)
    expect(decision.summary).toContain('Memory within budget')
    expect(decision.summary).toContain('4 threads')
    expect(decision.summary).toContain('0/1 active')
  })

  it('preserves a safe single-threaded fallback for constrained browsers', () => {
    const manager = createManager()
    const decision = manager.getResourceAdmissionDecision({
      crossOriginIsolated: false,
      hardwareConcurrency: 8,
      deviceMemoryGB: 2,
    })

    expect(decision.admitted).toBe(true)
    expect(decision.mode).toBe('single-threaded-fallback')
    expect(decision.fallbackApplied).toBe(true)
    expect(decision.threads.admitted).toBe(1)
    expect(decision.memory.constrained).toBe(true)
  })

  it('reflects live active tasks and rejects when concurrency limit is reached', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 100)
    const assertion = expect(pending).rejects.toThrow('Verification timed out')

    const busyDecision = manager.getResourceAdmissionDecision({
      crossOriginIsolated: true,
      hardwareConcurrency: 4,
    })
    expect(busyDecision.admitted).toBe(false)
    expect(busyDecision.mode).toBe('rejected')
    expect(busyDecision.reasonCodes).toContain('concurrency_limit_reached')
    expect(busyDecision.concurrency.activeTasks).toBe(1)
    expect(busyDecision.concurrency.availableSlots).toBe(0)

    await vi.advanceTimersByTimeAsync(100)
    await assertion

    const idleDecision = manager.getResourceAdmissionDecision({
      crossOriginIsolated: true,
      hardwareConcurrency: 4,
    })
    expect(idleDecision.admitted).toBe(true)
    expect(idleDecision.concurrency.activeTasks).toBe(0)
  })
})


describe('per-operation proof memory accounting', () => {
  it('accounts allocated and released buffer classes across verify lifecycle without exposing witness contents', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 1000)
    const [id] = [...internals(manager).messageHandlers.keys()]

    const activeReport = manager.getOperationMemoryReport(id)
    expect(activeReport).toBeDefined()
    expect(activeReport?.status).toBe('active')
    expect(activeReport?.precision).toBe('operation-buffer-estimate')
    expect(activeReport?.browserWidePrecision).toBe(false)
    expect(activeReport?.classes.witness.allocatedCount).toBe(1)
    expect(activeReport?.classes.witness.activeBytes).toBe(new TextEncoder().encode(EVIDENCE).byteLength)
    expect(activeReport?.classes.proof.allocatedCount).toBe(1)
    expect(activeReport?.classes.publicInput.allocatedCount).toBe(1)
    expect(activeReport?.totals.releasedBytes).toBe(0)

    const response: ProofWorkerResponse = {
      protocolVersion: manager.getProtocolVersion(),
      type: 'success',
      id,
      data: { valid: true },
    }
    manager.handleWorkerMessage(response, () => [new ArrayBuffer(32)])
    await expect(pending).resolves.toEqual(response)

    const completedReport = manager.getOperationMemoryReport(id)
    expect(completedReport?.status).toBe('completed')
    expect(completedReport?.classes.proof.allocatedCount).toBe(2)
    expect(completedReport?.classes.proof.releasedCount).toBe(2)
    expect(completedReport?.totals.activeBytes).toBe(0)
    expect(completedReport?.totals.allocatedBytes).toBe(completedReport?.totals.releasedBytes)

    const serialized = JSON.stringify(completedReport)
    expect(serialized).not.toContain(EVIDENCE)
    expect(serialized).not.toContain(PROOF)
    expect(serialized).not.toContain(CONTRACT)
  })

  it('releases buffers on timeout, protocol mismatch failure, and manager destroy', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    // Timeout path
    const timedOut = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 100)
    const [timeoutId] = [...internals(manager).messageHandlers.keys()]
    const timeoutAssertion = expect(timedOut).rejects.toThrow('Verification timed out')
    await vi.advanceTimersByTimeAsync(100)
    await timeoutAssertion
    expect(manager.getOperationMemoryReport(timeoutId)).toMatchObject({
      status: 'timed_out',
      totals: { activeBytes: 0 },
    })

    // Protocol mismatch path (no transferred buffers allocated)
    const mismatched = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 500)
    const [mismatchId] = [...internals(manager).messageHandlers.keys()]
    manager.handleWorkerMessage(
      { protocolVersion: manager.getProtocolVersion() + 1, type: 'success', id: mismatchId },
      () => [new ArrayBuffer(64)],
    )
    await mismatched
    const mismatchReport = manager.getOperationMemoryReport(mismatchId)
    expect(mismatchReport?.status).toBe('failed')
    expect(mismatchReport?.classes.proof.allocatedCount).toBe(1)
    expect(mismatchReport?.totals.activeBytes).toBe(0)

    // Destroy path
    const cancelled = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 500)
    const [cancelId] = [...internals(manager).messageHandlers.keys()]
    cancelled.catch(() => {})
    manager.destroy()
    expect(manager.getOperationMemoryReport(cancelId)).toMatchObject({
      status: 'cancelled',
      totals: { activeBytes: 0 },
    })
  })

  it('bounds tracked operation history and rejects oversized inputs fail-closed', async () => {
    vi.useFakeTimers()
    const { PROOF_MEMORY_ACCOUNTING_LIMITS } = await import('./proof-worker-manager')
    const { PROOF_WORKER_MEMORY_LIMITS } = await import('../proofWorkerMemory')
    const manager = createManager()
    await manager.init()

    const totalOps = PROOF_MEMORY_ACCOUNTING_LIMITS.maxTrackedOperations + 5
    for (let i = 0; i < totalOps; i++) {
      const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 50)
      const [id] = [...internals(manager).messageHandlers.keys()]
      manager.handleWorkerMessage({
        protocolVersion: manager.getProtocolVersion(),
        type: 'success',
        id,
        data: { valid: true },
      })
      await pending
    }

    const snapshot = manager.getMemoryAccountingSnapshot()
    expect(snapshot.length).toBe(PROOF_MEMORY_ACCOUNTING_LIMITS.maxTrackedOperations)

    const oversizedWitness = 'x'.repeat(PROOF_WORKER_MEMORY_LIMITS.maxWitnessBytes + 1)
    await expect(
      manager.verifyProof(oversizedWitness, PROOF, CONTRACT, 50),
    ).rejects.toThrow('proof_worker_memory_exceeded')
    expect(internals(manager).messageHandlers.size).toBe(0)
  })
})


describe('single ownership protocol and operation generations', () => {
  it('enforces single ownership and advances generation monotonically', async () => {
    const manager = createManager()
    await manager.init()

    const first = manager.acquireOwnership('op-1')
    expect(first).toEqual({ generation: 1, operationId: 'op-1' })
    expect(manager.getActiveOwner()).toEqual(first)
    expect(manager.getGeneration()).toBe(1)

    expect(() => manager.acquireOwnership('op-2')).toThrow('Worker ownership already held by an active operation')

    // Mismatched token cannot release ownership
    expect(manager.releaseOwnership({ generation: 99, operationId: 'op-1' })).toBe(false)
    expect(manager.releaseOwnership({ generation: 1, operationId: 'op-other' })).toBe(false)
    expect(manager.getActiveOwner()).toEqual(first)

    // Matching token releases ownership and allows the next owner
    expect(manager.releaseOwnership(first)).toBe(true)
    expect(manager.getActiveOwner()).toBeNull()

    const second = manager.acquireOwnership('op-2')
    expect(second).toEqual({ generation: 2, operationId: 'op-2' })
    expect(manager.getGeneration()).toBe(2)
  })

  it('tracks operation generations across worker replacement and restart', async () => {
    const manager = createManager()
    await manager.init()

    const worker1 = new FakeWorker()
    const worker2 = new FakeWorker()
    const worker3 = new FakeWorker()

    internals(manager).worker = worker1 as unknown as Worker
    const owner1 = manager.acquireOwnership('op-gen-1')
    expect(owner1.generation).toBe(1)

    const genAfterReplace = manager.replaceWorker(worker2 as unknown as Worker)
    expect(worker1.terminated).toBe(true)
    expect(worker2.terminated).toBe(false)
    expect(manager.getActiveOwner()).toBeNull()
    expect(genAfterReplace).toBe(2)
    expect(manager.getGeneration()).toBe(2)

    const owner2 = manager.acquireOwnership('op-gen-2')
    expect(owner2.generation).toBe(3)

    const genAfterRestart = manager.restartWorker(worker3 as unknown as Worker)
    expect(worker2.terminated).toBe(true)
    expect(worker3.terminated).toBe(false)
    expect(manager.getActiveOwner()).toBeNull()
    expect(genAfterRestart).toBe(4)
  })

  it('accepts progress and proof messages for the active owner generation', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const progressEvents: ProofWorkerResponse[] = []
    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 1000, (event) => {
      progressEvents.push(event)
    })
    const [messageId] = [...internals(manager).messageHandlers.keys()]
    const gen = manager.getGeneration()

    const progressResult = manager.dispatchWorkerMessage({
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
      type: 'progress',
      id: messageId,
      generation: gen,
      data: { stage: 'generating_proof', percent: 50 },
    })
    expect(progressResult).toEqual({ accepted: true, generation: gen, operationId: messageId })
    expect(progressEvents).toHaveLength(1)
    expect(progressEvents[0].data?.stage).toBe('generating_proof')

    const proofResponse: ProofWorkerResponse = {
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
      type: 'success',
      id: messageId,
      generation: gen,
      data: { valid: true },
    }
    const proofResult = manager.dispatchWorkerMessage(proofResponse)
    expect(proofResult).toEqual({ accepted: true, generation: gen, operationId: messageId })
    await expect(pending).resolves.toEqual(proofResponse)
  })

  it('rejects stale progress and proof messages after cancellation', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const progressEvents: ProofWorkerResponse[] = []
    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 500, (event) => {
      progressEvents.push(event)
    })
    const [messageId] = [...internals(manager).messageHandlers.keys()]
    const staleGen = manager.getGeneration()

    await manager.cancelProof()
    expect(manager.getGeneration()).toBeGreaterThan(staleGen)

    const staleProgress = manager.dispatchWorkerMessage({
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
      type: 'progress',
      id: messageId,
      generation: staleGen,
      data: { stage: 'executing_main', percent: 75 },
    })
    expect(staleProgress).toEqual({
      accepted: false,
      reason: 'cancelled',
      expectedGeneration: manager.getGeneration(),
      receivedGeneration: staleGen,
    })

    const staleProof = manager.dispatchWorkerMessage({
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
      type: 'success',
      id: messageId,
      generation: staleGen,
      data: { valid: true },
    })
    expect(staleProof).toEqual({
      accepted: false,
      reason: 'cancelled',
      expectedGeneration: manager.getGeneration(),
      receivedGeneration: staleGen,
    })
    expect(progressEvents).toHaveLength(0)

    const assertion = expect(pending).rejects.toThrow('Verification timed out')
    await vi.advanceTimersByTimeAsync(500)
    await assertion
  })

  it('rejects stale progress and proof messages after worker restart', async () => {
    const manager = createManager()
    await manager.init()

    const worker1 = new FakeWorker()
    const worker2 = new FakeWorker()
    internals(manager).worker = worker1 as unknown as Worker

    const oldOwner = manager.acquireOwnership('op-before-restart')
    manager.restartWorker(worker2 as unknown as Worker)
    const newOwner = manager.acquireOwnership('op-after-restart')

    // Stale progress from the replaced worker's generation is rejected
    const staleProgress = manager.dispatchWorkerMessage({
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
      type: 'progress',
      id: oldOwner.operationId,
      generation: oldOwner.generation,
      data: { stage: 'loading_circuits', percent: 20 },
    })
    expect(staleProgress).toEqual({
      accepted: false,
      reason: 'cancelled',
      expectedGeneration: newOwner.generation,
      receivedGeneration: oldOwner.generation,
    })

    // Stale proof result from the replaced worker's generation is rejected
    const staleProof = manager.dispatchWorkerMessage({
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
      type: 'success',
      id: oldOwner.operationId,
      generation: oldOwner.generation,
      data: { valid: true },
    })
    expect(staleProof).toEqual({
      accepted: false,
      reason: 'cancelled',
      expectedGeneration: newOwner.generation,
      receivedGeneration: oldOwner.generation,
    })

    // Active owner's generation is accepted
    const activeProgress = manager.dispatchWorkerMessage({
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
      type: 'progress',
      id: newOwner.operationId,
      generation: newOwner.generation,
      data: { stage: 'generating_proof', percent: 60 },
    })
    expect(activeProgress).toEqual({
      accepted: true,
      generation: newOwner.generation,
      operationId: newOwner.operationId,
    })
  })

  it('fails closed for uninitialized manager, missing generation, or unowned operation', async () => {
    const manager = createManager()

    expect(
      manager.dispatchWorkerMessage({
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION, type: 'progress', id: 'op-1', generation: 1 }),
    ).toEqual({
      accepted: false,
      reason: 'not_initialized',
      expectedGeneration: 0,
      receivedGeneration: 1,
    })

    await manager.init()
    const owner = manager.acquireOwnership('op-owned')

    expect(
      manager.dispatchWorkerMessage({
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION, type: 'progress', id: 'op-owned' }),
    ).toEqual({
      accepted: false,
      reason: 'stale_generation',
      expectedGeneration: owner.generation,
      receivedGeneration: undefined,
    })

    expect(
      manager.dispatchWorkerMessage({
      protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
        type: 'success',
        id: 'op-wrong',
        generation: owner.generation,
        data: { valid: true },
      }),
    ).toEqual({
      accepted: false,
      reason: 'unowned_operation',
      expectedGeneration: owner.generation,
      receivedGeneration: owner.generation,
    })
  })

  it('ignores a late result after timeout without accepting its buffers', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 100)
    const [messageId] = [...internals(manager).messageHandlers.keys()]
    const assertion = expect(pending).rejects.toThrow('Verification timed out')
    await vi.advanceTimersByTimeAsync(100)
    await assertion

    const acceptBuffers = vi.fn(() => [new ArrayBuffer(8)])
    const late = manager.dispatchWorkerMessage(
      { protocolVersion: PROOF_WORKER_PROTOCOL_VERSION, type: 'success', id: messageId, data: { valid: true } },
      acceptBuffers,
    )
    expect(late).toMatchObject({ accepted: false, reason: 'unowned_operation' })
    expect(acceptBuffers).not.toHaveBeenCalled()
  })

  it('never settles another job with a foreign or stale message', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 100)
    const [messageId] = [...internals(manager).messageHandlers.keys()]
    let settled = false
    pending.then(() => (settled = true), () => (settled = true))

    expect(
      manager.dispatchWorkerMessage({ protocolVersion: PROOF_WORKER_PROTOCOL_VERSION, type: 'success', id: 'foreign' }),
    ).toMatchObject({ accepted: false, reason: 'unowned_operation' })
    expect(
      manager.dispatchWorkerMessage({
        protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
        type: 'error',
        id: messageId,
        generation: manager.getGeneration() + 7,
      }),
    ).toMatchObject({ accepted: false, reason: 'stale_generation' })
    // A protocol mismatch from a foreign id must not reject the pending job either.
    manager.handleWorkerMessage({ protocolVersion: 999, type: 'success', id: 'foreign' })

    await Promise.resolve()
    expect(settled).toBe(false)
    expect(internals(manager).messageHandlers.has(messageId)).toBe(true)

    const assertion = expect(pending).rejects.toThrow('Verification timed out')
    await vi.advanceTimersByTimeAsync(100)
    await assertion
  })

  it('ignores messages from a terminated worker after destroy', async () => {
    const manager = createManager()
    await manager.init()
    internals(manager).worker = new FakeWorker() as unknown as Worker
    const owner = manager.acquireOwnership('op-before-destroy')
    manager.destroy()

    expect(
      manager.dispatchWorkerMessage({
        protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
        type: 'success',
        id: owner.operationId,
        generation: owner.generation,
      }),
    ).toMatchObject({ accepted: false })
  })
})

describe('explicit worker teardown acknowledgement', () => {
  it('confirms teardown when teardown_ack arrives within the bounded interval', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const fake = new FakeWorker()
    internals(manager).worker = fake as unknown as Worker
    const owner = manager.acquireOwnership('op-teardown-confirmed')

    const teardownPromise = manager.cancelAndTeardown({ timeoutMs: 250 })
    expect(fake.posted).toHaveLength(1)
    const cancelMsg = fake.posted[0] as ProofWorkerMessage
    expect(cancelMsg.type).toBe('cancel')
    expect(cancelMsg.protocolVersion).toBe(PROOF_WORKER_PROTOCOL_VERSION)
    expect(cancelMsg.id).toMatch(/^cancel_/)
    expect(cancelMsg.generation).toBe(owner.generation + 1)
    expect(fake.terminated).toBe(false)

    // Acknowledge before the bounded interval expires
    await vi.advanceTimersByTimeAsync(100)
    const dispatch = manager.dispatchWorkerMessage({
        protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
      type: 'teardown_ack',
      id: cancelMsg.id,
      generation: cancelMsg.generation,
      data: { message: 'Teardown acknowledged' },
    })
    expect(dispatch).toEqual({
      accepted: true,
      generation: cancelMsg.generation,
      operationId: cancelMsg.id,
    })

    const result = await teardownPromise
    expect(result).toEqual({
      status: 'confirmed',
      confirmed: true,
      forced: false,
      generation: cancelMsg.generation,
      cancelId: cancelMsg.id,
      timeoutMs: 250,
    })
    expect(manager.getLastTeardownResult()).toEqual(result)
    expect(fake.terminated).toBe(false)
    expect(vi.getTimerCount()).toBe(0)
  })

  it('forcibly terminates the worker when teardown_ack does not arrive within the bounded interval', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const fake = new FakeWorker()
    internals(manager).worker = fake as unknown as Worker
    const owner = manager.acquireOwnership('op-teardown-forced')

    const teardownPromise = manager.cancelAndTeardown({ timeoutMs: 300 })
    const cancelMsg = fake.posted[0] as ProofWorkerMessage

    await vi.advanceTimersByTimeAsync(299)
    expect(fake.terminated).toBe(false)

    await vi.advanceTimersByTimeAsync(1)
    const result = await teardownPromise
    expect(result).toEqual({
      status: 'forced',
      confirmed: false,
      forced: true,
      generation: owner.generation + 1,
      cancelId: cancelMsg.id,
      timeoutMs: 300,
    })
    expect(manager.getLastTeardownResult()).toEqual(result)
    expect(fake.terminated).toBe(true)
    expect(internals(manager).worker).toBeNull()
  })

  it('uses DEFAULT_TEARDOWN_TIMEOUT_MS when no timeoutMs option is provided', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const fake = new FakeWorker()
    internals(manager).worker = fake as unknown as Worker

    const teardownPromise = manager.cancelAndTeardown()
    await vi.advanceTimersByTimeAsync(DEFAULT_TEARDOWN_TIMEOUT_MS - 1)
    expect(fake.terminated).toBe(false)

    await vi.advanceTimersByTimeAsync(1)
    const result = await teardownPromise
    expect(result.status).toBe('forced')
    expect(result.timeoutMs).toBe(DEFAULT_TEARDOWN_TIMEOUT_MS)
    expect(fake.terminated).toBe(true)
  })

  it('fails closed on mismatched or unknown teardown_ack and rejects invalid inputs', async () => {
    vi.useFakeTimers()
    const uninitialized = createManager()
    await expect(uninitialized.cancelAndTeardown()).rejects.toThrow('Worker manager not initialized')

    const manager = createManager()
    await manager.init()
    await expect(manager.cancelAndTeardown({ timeoutMs: 0 })).rejects.toThrow('Invalid teardown timeoutMs')
    await expect(manager.cancelAndTeardown({ timeoutMs: -50 })).rejects.toThrow('Invalid teardown timeoutMs')
    await expect(manager.cancelAndTeardown({ timeoutMs: Number.NaN })).rejects.toThrow('Invalid teardown timeoutMs')

    const fake = new FakeWorker()
    internals(manager).worker = fake as unknown as Worker
    const teardownPromise = manager.cancelAndTeardown({ timeoutMs: 100 })
    const cancelMsg = fake.posted[0] as ProofWorkerMessage

    // Unknown cancelId is rejected
    expect(
      manager.dispatchWorkerMessage({
        protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
        type: 'teardown_ack',
        id: 'cancel_unknown',
        generation: cancelMsg.generation,
      }),
    ).toEqual({
      accepted: false,
      reason: 'unowned_operation',
      expectedGeneration: cancelMsg.generation,
      receivedGeneration: cancelMsg.generation,
    })

    // Mismatched generation is rejected and does not confirm teardown
    expect(
      manager.dispatchWorkerMessage({
        protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
        type: 'teardown_ack',
        id: cancelMsg.id,
        generation: (cancelMsg.generation ?? 0) + 99,
      }),
    ).toEqual({
      accepted: false,
      reason: 'stale_generation',
      expectedGeneration: cancelMsg.generation,
      receivedGeneration: (cancelMsg.generation ?? 0) + 99,
    })

    await vi.advanceTimersByTimeAsync(100)
    const result = await teardownPromise
    expect(result.status).toBe('forced')
    expect(result.forced).toBe(true)
    expect(fake.terminated).toBe(true)
  })

  it('settles pending teardown as forced if destroy() is called before timeout', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()

    const fake = new FakeWorker()
    internals(manager).worker = fake as unknown as Worker

    const teardownPromise = manager.cancelAndTeardown({ timeoutMs: 500 })
    manager.destroy()

    const result = await teardownPromise
    expect(result.status).toBe('forced')
    expect(result.confirmed).toBe(false)
    expect(result.forced).toBe(true)
    expect(fake.terminated).toBe(true)
    expect(vi.getTimerCount()).toBe(0)
  })

  it('never confirms teardown from a stale, unversioned, or superseded ack and leaves memory accounting alone', async () => {
    vi.useFakeTimers()
    const manager = createManager()
    await manager.init()
    const fake = new FakeWorker()
    internals(manager).worker = fake as unknown as Worker

    const teardownPromise = manager.cancelAndTeardown({ timeoutMs: 100 })
    const cancelMsg = fake.posted[0] as ProofWorkerMessage

    // An operation issued after the teardown request owns its own memory accounting.
    const pending = manager.verifyProof(EVIDENCE, PROOF, CONTRACT, 1000)
    pending.catch(() => {})
    const [opId] = [...internals(manager).messageHandlers.keys()]

    // Missing generation and protocol-mismatched acks are not accepted.
    expect(manager.acknowledgeTeardown(cancelMsg.id!, undefined as unknown as number)).toBe(false)
    manager.handleWorkerMessage({ protocolVersion: 999, type: 'teardown_ack', id: cancelMsg.id, generation: cancelMsg.generation })
    // An ack naming another operation's id cannot release that operation's accounting.
    expect(
      manager.dispatchWorkerMessage(
        { protocolVersion: PROOF_WORKER_PROTOCOL_VERSION, type: 'teardown_ack', id: opId, generation: cancelMsg.generation },
        () => [new ArrayBuffer(8)],
      ),
    ).toMatchObject({ accepted: false, reason: 'unowned_operation' })
    expect(manager.getOperationMemoryReport(opId)?.status).toBe('active')
    expect(internals(manager).messageHandlers.has(opId)).toBe(true)

    // A replacement worker supersedes the teardown generation: its ack is now stale.
    manager.replaceWorker(new FakeWorker() as unknown as Worker)
    expect(
      manager.dispatchWorkerMessage({
        protocolVersion: PROOF_WORKER_PROTOCOL_VERSION,
        type: 'teardown_ack',
        id: cancelMsg.id,
        generation: cancelMsg.generation,
      }),
    ).toMatchObject({ accepted: false, reason: 'stale_generation' })

    await vi.advanceTimersByTimeAsync(100)
    const result = await teardownPromise
    expect(result.status).toBe('forced')
    expect(manager.getLastTeardownResult()?.confirmed).toBe(false)
  })
})
