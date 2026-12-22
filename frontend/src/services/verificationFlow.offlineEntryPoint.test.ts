/**
 * Focused tests for the offline-verification entry point (issue #1137).
 *
 * Covers:
 * - validate_export_date_range: offline mode surfaces unavailable live checks
 * - runOfflineVerification: local pass is never reported as a chain-checked result
 * - explainVerificationTrust: skipped online checks are NEVER labelled passed
 * - resolveVerifiedStatementIdentity: correct identity resolution
 * - createVerificationRevisionGuard: revision sequencing
 */

import { describe, it, expect, vi } from 'vitest'
import { runOfflineVerification } from '../offlineVerification'
import {
  createVerificationRevisionGuard,
  explainVerificationTrust,
  resolveVerifiedStatementIdentity,
  buildVerificationExportPreview,
  type VerificationExportPreviewInput,
} from './verificationFlow'
import type { ChainProofRecord } from '../stellarTypes'
import type { ProofEvent } from '../types'

// ── helpers ──────────────────────────────────────────────────────────────

function makeChainProof(overrides: Partial<ChainProofRecord> = {}): ChainProofRecord {
  return {
    videoHash: 'a'.repeat(64),
    metadataHash: 'b'.repeat(64),
    proofId: 'pid-1',
    tier: 1,
    status: 1,
    createdAt: new Date().toISOString(),
    expiresAt: null,
    source: null,
    issuer: null,
    ...overrides,
  }
}

function makeEvent(overrides: Partial<ProofEvent> = {}): ProofEvent {
  return {
    id: 1,
    event_type: 'registered',
    video_hash: 'a'.repeat(64),
    proof_id: 'pid-1',
    tier: 'source',
    tx_hash: null,
    created_at: new Date().toISOString(),
    file_name: null,
    time_attestation: undefined,
    ...overrides,
  }
}

function makePreviewInput(
  overrides: Partial<VerificationExportPreviewInput> = {},
): VerificationExportPreviewInput {
  return {
    videoHash: 'a'.repeat(64),
    status: 'success',
    summary: 'Verified.',
    offline: false,
    events: [],
    chainProof: null,
    network: 'Test SDF Network ; September 2015',
    ...overrides,
  }
}

// ── runOfflineVerification ───────────────────────────────────────────────

describe('runOfflineVerification – portal entry point', () => {
  const file = () => new File([new Uint8Array([0, 1, 2])], 'evidence.mp4', { type: 'video/mp4' })

  it('reports a local pass as ok but never as chain-checked', async () => {
    const extractor = vi.fn(async () => ({
      protocol: 'harpocrates',
      version: 1,
      tier: 'silent',
      sourceHash: 'a'.repeat(64),
      proofId: 'b'.repeat(64),
      timestamp: '2026-01-01T00:00:00.000Z',
    }))
    const result = await runOfflineVerification(file(), { extractor })
    expect(result.ok).toBe(true)
    expect(result.chainChecked).toBe(false)
    expect(result.code).toBeNull()
    expect(result.videoHash).toMatch(/^[0-9a-f]{64}$/)
    expect(result.message).toMatch(/not checked/i)
  })

  it('maps rejected input to a failed result with a stable code', async () => {
    const result = await runOfflineVerification(new File([], 'empty.mp4', { type: 'video/mp4' }))
    expect(result.ok).toBe(false)
    expect(result.code).toBe('EMPTY_INPUT')
    expect(result.chainChecked).toBe(false)
  })

  it('never sends evidence over the network', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
    await runOfflineVerification(file(), { extractor: vi.fn(async () => null) })
    expect(fetchSpy).not.toHaveBeenCalled()
    fetchSpy.mockRestore()
  })
})

// ── explainVerificationTrust ─────────────────────────────────────────────

describe('explainVerificationTrust – offline mode', () => {
  it('reports offline as not checked, never as a positive trust result', () => {
    const result = explainVerificationTrust({ status: 'success', offline: true, errorCode: null, chainProof: null })
    expect(result?.code).toBe('OFFLINE_NOT_CHECKED')
    expect(result?.severity).not.toBe('positive')
    expect(`${result?.heading} ${result?.explanation}`.toLowerCase()).toMatch(/not checked|offline/)
  })

  it('stays not checked even with a loaded chain proof when offline', () => {
    const result = explainVerificationTrust({
      status: 'success',
      offline: true,
      errorCode: null,
      chainProof: makeChainProof({ status: 1, issuer: null }),
    })
    expect(result?.code).toBe('OFFLINE_NOT_CHECKED')
  })

  it('a local binding failure still wins over offline mode', () => {
    const result = explainVerificationTrust({
      status: 'error',
      offline: true,
      errorCode: 'METADATA_ENVELOPE_MISMATCH',
      chainProof: null,
    })
    expect(result?.code).toBe('INVALID_SIGNATURE')
    expect(result?.isAlert).toBe(true)
  })
})

// ── buildVerificationExportPreview – offline unresolvedChecks ────────────

describe('buildVerificationExportPreview – offline mode shows unavailable live checks', () => {
  it('populates unresolvedChecks for both Soroban and NeonDB when offline', () => {
    const preview = buildVerificationExportPreview(
      makePreviewInput({ offline: true, status: 'success' }),
    )
    const checks = preview.unresolvedChecks.join(' ')
    expect(checks).toMatch(/soroban/i)
    expect(checks).toMatch(/neondb/i)
  })

  it('sets mode to "offline" in includedFields', () => {
    const preview = buildVerificationExportPreview(
      makePreviewInput({ offline: true, status: 'success' }),
    )
    expect(preview.includedFields.mode).toBe('offline')
  })

  it('sets chainStatus to "not_checked" when offline', () => {
    const preview = buildVerificationExportPreview(
      makePreviewInput({ offline: true, status: 'success', chainProof: makeChainProof() }),
    )
    // Online revocation status must not be reported as confirmed when it was never checked.
    expect(preview.includedFields.chainStatus).toBe('not_checked')
  })

  it('sets freshness state to "unverified" when offline', () => {
    const preview = buildVerificationExportPreview(
      makePreviewInput({
        offline: true,
        status: 'success',
        capturedAt: new Date().toISOString(),
      }),
    )
    expect(preview.freshness.state).toBe('unverified')
  })

  it('online mode with confirmed chain proof is "confirmed" and "fresh"', () => {
    const preview = buildVerificationExportPreview(
      makePreviewInput({
        offline: false,
        status: 'success',
        chainProof: makeChainProof({ status: 1 }),
        capturedAt: new Date().toISOString(),
      }),
    )
    expect(preview.includedFields.chainStatus).toBe('confirmed')
    expect(preview.freshness.state).toBe('fresh')
  })
})

// ── resolveVerifiedStatementIdentity ─────────────────────────────────────

describe('resolveVerifiedStatementIdentity', () => {
  it('prefers verifyHash as statement digest', () => {
    const result = resolveVerifiedStatementIdentity({
      verifyHash: 'a'.repeat(64),
      videoHashInput: 'b'.repeat(64),
      proofIdInput: '',
      events: [],
      chainProof: null,
    })
    expect(result.statementDigest).toBe('a'.repeat(64))
  })

  it('does not adopt videoHashInput as the statement when verifyHash is empty', () => {
    const result = resolveVerifiedStatementIdentity({
      verifyHash: '',
      videoHashInput: 'c'.repeat(64),
      proofIdInput: '',
      events: [],
      chainProof: null,
    })
    // The statement identity only comes from the verified hash (#1628).
    expect(result.statementDigest).toBe('')
  })

  it('filters matchingEvents to those with the resolved digest', () => {
    const target = 'a'.repeat(64)
    const other = 'b'.repeat(64)
    const result = resolveVerifiedStatementIdentity({
      verifyHash: target,
      videoHashInput: '',
      proofIdInput: '',
      events: [makeEvent({ video_hash: target }), makeEvent({ video_hash: other, id: 2 })],
      chainProof: null,
    })
    expect(result.matchingEvents).toHaveLength(1)
    expect(result.matchingEvents[0].video_hash).toBe(target)
  })

  it('resolves metadataHash from chainProof', () => {
    const result = resolveVerifiedStatementIdentity({
      verifyHash: 'a'.repeat(64),
      videoHashInput: '',
      proofIdInput: '',
      events: [],
      chainProof: makeChainProof({ metadataHash: 'x'.repeat(64) }),
    })
    expect(result.metadataHash).toBe('x'.repeat(64))
  })
})

// ── createVerificationRevisionGuard ──────────────────────────────────────

describe('createVerificationRevisionGuard', () => {
  it('starts at revision 1 after first next()', () => {
    const guard = createVerificationRevisionGuard()
    expect(guard.next()).toBe(1)
  })

  it('isCurrent returns true for the latest revision', () => {
    const guard = createVerificationRevisionGuard()
    const rev = guard.next()
    expect(guard.isCurrent(rev)).toBe(true)
  })

  it('isCurrent returns false for a superseded revision', () => {
    const guard = createVerificationRevisionGuard()
    const old = guard.next()
    guard.next()
    expect(guard.isCurrent(old)).toBe(false)
  })

  it('invalidate() advances the sequence without returning a revision', () => {
    const guard = createVerificationRevisionGuard()
    const rev = guard.next()
    guard.invalidate()
    expect(guard.isCurrent(rev)).toBe(false)
  })
})
