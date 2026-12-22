/**
 * StudioView delegated registration (Tier 2 / Tier 3) tests.
 * Delegated registration must go through the review / "Confirm & register" step.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { StrKey } from '@stellar/stellar-sdk'

const { isDelegationActiveMock, getDelegationMock } = vi.hoisted(() => ({
  isDelegationActiveMock: vi.fn(),
  getDelegationMock: vi.fn(),
}))

vi.mock('../harpocratesRegistry', () => ({}))
vi.mock('../stellar', () => ({
  CONTRACT_NETWORK_PASSPHRASE: 'Test SDF Network ; September 2015',
  DELEGATION_SCOPE_REGISTER_SOURCE: 1,
  DELEGATION_SCOPE_REGISTER_SEAL: 2,
  getVerifierState: vi.fn().mockResolvedValue(null),
  isDelegationActive: isDelegationActiveMock,
  getDelegation: getDelegationMock,
}))

import { StudioView } from './StudioView'
import { buildProofPreparationPreview } from '../proofPreparationPreview'
import type { EvidenceReviewSnapshot, UseEvidenceReturn } from '../hooks/useEvidence'
import type { UseVerificationReturn } from '../hooks/useVerification'
import type { IdentityTier } from '../stellarTypes'

const DELEGATION_SCOPE_REGISTER_SOURCE = 1
const DELEGATION_SCOPE_REGISTER_SEAL = 2
const TEST_WALLET = StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 1))
const GRANTOR_ADDRESS = StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 2))

function makeVerification(): UseVerificationReturn {
  return {
    verifyHash: '',
    verifyResult: '',
    events: [],
    chainProof: null,
    status: 'idle',
    errorCode: null,
    isVerifying: false,
    verifyEvidence: vi.fn(),
    loadEvents: vi.fn(),
    cancel: vi.fn(),
    retry: vi.fn(),
    clear: vi.fn(),
  }
}

function makeEvidence(overrides: Partial<UseEvidenceReturn>): UseEvidenceReturn {
  return {
    selectedTier: 'silent',
    setSelectedTier: vi.fn(),
    selectedTierMeta: {
      id: 'silent',
      title: 'Silent Witness',
      label: 'Anonymous Credential',
      icon: vi.fn(),
      description: 'Noir ZK proof.',
    },
    stage: 'idle',
    hashProgress: null,
    file: null,
    proof: null,
    processedVideoUrl: '',
    credentialSeed: '',
    setCredentialSeed: vi.fn(),
    nullifierSeed: '',
    setNullifierSeed: vi.fn(),
    evidenceNotes: '',
    setEvidenceNotes: vi.fn(),
    message: 'Upload evidence to begin.',
    proofPreparation: buildProofPreparationPreview({ proof: null, tier: 'silent' }),
    acknowledgedSensitiveFields: [],
    acknowledgeSensitiveFields: vi.fn(),
    registration: null,
    networkMismatch: null,
    networkMismatchRecovery: null,
    isCancellable: false,
    admissionState: null,
    uploadErrorKind: 'none',
    isRejectedUpload: false,
    isInvalidEvidence: false,
    review: null,
    reviewInvalidatedReason: null,
    openReview: vi.fn(),
    closeReview: vi.fn(),
    handleEvidence: vi.fn(),
    retryUpload: vi.fn(),
    retryEvidence: vi.fn(),
    registerProof: vi.fn(),
    revalidateNetworkMismatch: vi.fn(),
    cancelEvidence: vi.fn(),
    cancelProving: vi.fn(),
    interruptedSession: { category: 'none', fileName: null, interruptedAt: null },
    resumeEvidence: vi.fn(),
    discardEvidence: vi.fn(),
    ...overrides,
  }
}

const TIER_META = {
  source: {
    id: 'source',
    title: 'Consistent Source',
    label: 'Persistent Identity',
    icon: vi.fn(),
    description: 'Public identity proof.',
  },
  seal: {
    id: 'seal',
    title: 'Public Seal',
    label: 'Public Seal',
    icon: vi.fn(),
    description: 'Official organization seal.',
  },
} as const

function makeTierEvidence(
  tier: 'source' | 'seal',
  overrides: Partial<UseEvidenceReturn> = {},
): UseEvidenceReturn {
  return makeEvidence({
    selectedTier: tier,
    selectedTierMeta: TIER_META[tier] as unknown as UseEvidenceReturn['selectedTierMeta'],
    stage: 'ready',
    proof: {
      fileName: 'clip.mp4',
      sourceHash: '1'.repeat(64),
      videoHash: '2'.repeat(64),
      metadataHash: '3'.repeat(64),
      proofId: '4'.repeat(64),
      timestamp: '2026-01-01T00:00:00.000Z',
      tier,
    },
    ...overrides,
  })
}

function makeReview(tier: IdentityTier, grantor: string | null): EvidenceReviewSnapshot {
  return {
    tier,
    tierTitle: tier === 'seal' ? 'Public Seal' : 'Consistent Source',
    tierLabel: tier === 'seal' ? 'Public Seal' : 'Persistent Identity',
    statementDigest: 'f'.repeat(64),
    networkName: 'Testnet',
    networkPassphrase: 'Test SDF Network ; September 2015',
    proofId: '4'.repeat(64),
    videoHash: '2'.repeat(64),
    metadataHash: '3'.repeat(64),
    sourceHash: '1'.repeat(64),
    grantor,
  }
}

function renderWith(evidence: UseEvidenceReturn) {
  return render(
    <StudioView
      wallet={TEST_WALLET}
      evidence={evidence}
      verification={makeVerification()}
      provenanceRecord={null}
    />,
  )
}

function rerenderWith(rerender: (ui: React.ReactElement) => void, evidence: UseEvidenceReturn) {
  rerender(
    <StudioView
      wallet={TEST_WALLET}
      evidence={evidence}
      verification={makeVerification()}
      provenanceRecord={null}
    />,
  )
}

function mockActiveGrant(scope: number) {
  isDelegationActiveMock.mockResolvedValue(true)
  getDelegationMock.mockResolvedValue({
    grantor: GRANTOR_ADDRESS,
    delegate: TEST_WALLET,
    scope,
    grantedAt: 1_700_000_000,
    expiresAt: 2_000_000_000,
  })
}

const reviewButton = () => screen.getByRole('button', { name: /review before registering/i })

describe('StudioView – delegated registration', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('leaves direct registration unchanged when no grantor address is entered', async () => {
    const user = userEvent.setup()
    const openReview = vi.fn()
    const registerProof = vi.fn()
    const { rerender } = renderWith(makeTierEvidence('source', { openReview, registerProof }))

    expect(reviewButton()).not.toBeDisabled()
    await user.click(reviewButton())
    expect(openReview).toHaveBeenCalledWith(undefined)
    expect(registerProof).not.toHaveBeenCalled()

    rerenderWith(rerender, makeTierEvidence('source', { registerProof, review: makeReview('source', null) }))
    expect(screen.getByTestId('review-registration-mode')).toHaveTextContent('Direct')
    await user.click(screen.getByRole('button', { name: 'Confirm & register proof' }))
    expect(registerProof).toHaveBeenCalledWith(TEST_WALLET, undefined)
  })

  it('routes an active Tier 2 delegation through the review and confirms on behalf of the grantor', async () => {
    const user = userEvent.setup()
    const openReview = vi.fn()
    const registerProof = vi.fn()
    mockActiveGrant(DELEGATION_SCOPE_REGISTER_SOURCE)
    const { rerender } = renderWith(makeTierEvidence('source', { openReview, registerProof }))

    await user.type(screen.getByPlaceholderText(/leave empty for direct registration/i), GRANTOR_ADDRESS)
    await waitFor(() => {
      expect(isDelegationActiveMock).toHaveBeenCalledWith(
        expect.any(String),
        GRANTOR_ADDRESS,
        TEST_WALLET,
        DELEGATION_SCOPE_REGISTER_SOURCE,
      )
    })
    expect(await screen.findByText(/Active delegation verified/i)).toBeInTheDocument()
    expect(
      screen.getByText(/Attribution: The registered proof will be attributed to grantor/i),
    ).toBeInTheDocument()

    // No registration path before the review is confirmed.
    expect(screen.queryByRole('button', { name: /register proof \(delegated\)/i })).not.toBeInTheDocument()
    await user.click(reviewButton())
    expect(openReview).toHaveBeenCalledWith(GRANTOR_ADDRESS)
    expect(registerProof).not.toHaveBeenCalled()

    rerenderWith(
      rerender,
      makeTierEvidence('source', { openReview, registerProof, review: makeReview('source', GRANTOR_ADDRESS) }),
    )
    const region = screen.getByRole('region', { name: 'Evidence processing review' })
    expect(region).toHaveTextContent('Delegated')
    expect(screen.getByTestId('review-grantor')).toHaveTextContent(GRANTOR_ADDRESS)
    expect(region).toHaveTextContent(TEST_WALLET)

    const confirm = screen.getByRole('button', { name: 'Confirm & register proof (delegated)' })
    expect(confirm).not.toBeDisabled()
    await user.click(confirm)
    expect(registerProof).toHaveBeenCalledTimes(1)
    expect(registerProof).toHaveBeenCalledWith(TEST_WALLET, GRANTOR_ADDRESS)
  })

  it('checks the seal scope for Tier 3 and opens the review for the grantor', async () => {
    const user = userEvent.setup()
    const openReview = vi.fn()
    mockActiveGrant(DELEGATION_SCOPE_REGISTER_SEAL)
    renderWith(makeTierEvidence('seal', { openReview }))

    await user.type(screen.getByPlaceholderText(/leave empty for direct registration/i), GRANTOR_ADDRESS)
    await waitFor(() => {
      expect(isDelegationActiveMock).toHaveBeenCalledWith(
        expect.any(String),
        GRANTOR_ADDRESS,
        TEST_WALLET,
        DELEGATION_SCOPE_REGISTER_SEAL,
      )
    })
    await screen.findByText(/Active delegation verified/i)
    await user.click(reviewButton())
    expect(openReview).toHaveBeenCalledWith(GRANTOR_ADDRESS)
  })

  it('blocks the review when the grant is missing', async () => {
    const user = userEvent.setup()
    isDelegationActiveMock.mockResolvedValue(false)
    getDelegationMock.mockResolvedValue(null)
    renderWith(makeTierEvidence('source'))

    await user.type(screen.getByPlaceholderText(/leave empty for direct registration/i), GRANTOR_ADDRESS)
    expect(
      await screen.findByText('No delegation grant found from this grantor to your wallet.'),
    ).toBeInTheDocument()
    expect(reviewButton()).toBeDisabled()
  })

  it('blocks the review when the grant is expired', async () => {
    const user = userEvent.setup()
    isDelegationActiveMock.mockResolvedValue(false)
    getDelegationMock.mockResolvedValue({
      grantor: GRANTOR_ADDRESS,
      delegate: TEST_WALLET,
      scope: DELEGATION_SCOPE_REGISTER_SOURCE,
      grantedAt: 1_500_000_000,
      expiresAt: 1_600_000_000,
    })
    renderWith(makeTierEvidence('source'))

    await user.type(screen.getByPlaceholderText(/leave empty for direct registration/i), GRANTOR_ADDRESS)
    expect(await screen.findByText(/Delegation has expired/i)).toBeInTheDocument()
    expect(reviewButton()).toBeDisabled()
  })

  it('blocks the review when the grant has the wrong scope', async () => {
    const user = userEvent.setup()
    isDelegationActiveMock.mockResolvedValue(false)
    getDelegationMock.mockResolvedValue({
      grantor: GRANTOR_ADDRESS,
      delegate: TEST_WALLET,
      scope: DELEGATION_SCOPE_REGISTER_SEAL,
      grantedAt: 1_700_000_000,
      expiresAt: 2_000_000_000,
    })
    renderWith(makeTierEvidence('source'))

    await user.type(screen.getByPlaceholderText(/leave empty for direct registration/i), GRANTOR_ADDRESS)
    expect(
      await screen.findByText('Delegation does not grant permission for Consistent Source registration.'),
    ).toBeInTheDocument()
    expect(reviewButton()).toBeDisabled()
  })

  it('blocks the review for an invalid grantor address without querying the registry', async () => {
    const user = userEvent.setup()
    renderWith(makeTierEvidence('source'))

    await user.type(screen.getByPlaceholderText(/leave empty for direct registration/i), 'invalid-stellar-address')
    expect(
      screen.getByText(/Grantor address must be a valid 56-character Stellar address/),
    ).toBeInTheDocument()
    expect(reviewButton()).toBeDisabled()
    expect(isDelegationActiveMock).not.toHaveBeenCalled()
  })

  it('blocks the review when the grantor is the connected wallet itself', async () => {
    const user = userEvent.setup()
    renderWith(makeTierEvidence('source'))

    await user.type(screen.getByPlaceholderText(/leave empty for direct registration/i), TEST_WALLET)
    expect(
      screen.getByText('Grantor cannot be your own wallet address. Use direct registration instead.'),
    ).toBeInTheDocument()
    expect(reviewButton()).toBeDisabled()
    expect(isDelegationActiveMock).not.toHaveBeenCalled()
  })

  it('does not display the grantor input when Silent tier is selected', () => {
    renderWith(makeEvidence({ selectedTier: 'silent' }))
    expect(screen.queryByPlaceholderText(/leave empty for direct registration/i)).not.toBeInTheDocument()
  })

  it('closes an open review and keeps Confirm disabled when the grantor no longer matches it', async () => {
    const user = userEvent.setup()
    const closeReview = vi.fn()
    const registerProof = vi.fn()
    mockActiveGrant(DELEGATION_SCOPE_REGISTER_SOURCE)
    renderWith(makeTierEvidence('source', { closeReview, registerProof, review: makeReview('source', null) }))

    await user.type(screen.getByPlaceholderText(/leave empty for direct registration/i), GRANTOR_ADDRESS)
    expect(closeReview).toHaveBeenCalled()
    await screen.findByText(/Active delegation verified/i)
    expect(screen.getByRole('button', { name: 'Confirm & register proof' })).toBeDisabled()
    expect(registerProof).not.toHaveBeenCalled()
  })

  it('keeps delegated Confirm & register blocked while a network mismatch is unresolved', async () => {
    const user = userEvent.setup()
    mockActiveGrant(DELEGATION_SCOPE_REGISTER_SOURCE)
    const { rerender } = renderWith(makeTierEvidence('source'))

    await user.type(screen.getByPlaceholderText(/leave empty for direct registration/i), GRANTOR_ADDRESS)
    await screen.findByText(/Active delegation verified/i)

    rerenderWith(
      rerender,
      makeTierEvidence('source', {
        review: makeReview('source', GRANTOR_ADDRESS),
        networkMismatch: 'Wallet is on Mainnet but the contract is deployed on Testnet.',
      }),
    )
    expect(screen.getByRole('button', { name: 'Confirm & register proof (delegated)' })).toBeDisabled()
  })
})
