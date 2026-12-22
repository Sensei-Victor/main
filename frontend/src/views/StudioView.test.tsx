/**
 * StudioView cancel-button tests.
 * Renders the Evidence Studio with fixture hook returns so the Cancel button
 * visibility, label, click, and keyboard activation are deterministic.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

vi.mock('../stellar', () => ({
  CONTRACT_NETWORK_PASSPHRASE: 'Test SDF Network ; September 2015',
  getVerifierState: vi.fn().mockResolvedValue(null),
  expireProof: vi.fn(),
  correctProof: vi.fn(),
}))

vi.mock('../harpocratesRegistry', () => ({
  CONTRACT_NETWORK_PASSPHRASE: 'Test SDF Network ; September 2015',
  getVerifierState: vi.fn().mockResolvedValue(null),
  getOpenDisputeCount: vi.fn().mockResolvedValue(0),
  getProofHistory: vi.fn().mockResolvedValue({ entries: [], total: 0 }),
  expireProof: vi.fn(),
  correctProof: vi.fn(),
}))

import { StudioView } from './StudioView'
import { buildProofPreparationPreview } from '../proofPreparationPreview'
import type { UseEvidenceReturn } from '../hooks/useEvidence'
import type { UseVerificationReturn } from '../hooks/useVerification'
import type { ProofPackage } from '../types'

vi.mock('../harpocratesRegistry', () => ({}))
vi.mock('../stellar', () => ({
  CONTRACT_NETWORK_PASSPHRASE: 'Test SDF Future Network ; October 2022',
  getVerifierState: vi.fn().mockResolvedValue({ currentSetHash: 'a'.repeat(64), count: 1, verifiers: [] }),
}))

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
    hashProgress: null,
    cancelProving: vi.fn(),
    cancelProving: vi.fn(),
    interruptedSession: { category: 'none', fileName: null, interruptedAt: null },
    resumeEvidence: vi.fn(),
    discardEvidence: vi.fn(),
    ...overrides,
  }
}

function renderStudio(evidence: UseEvidenceReturn) {
  return render(
    <StudioView wallet="GSOURCEGAUTH" evidence={evidence} verification={makeVerification()} provenanceRecord={null} />,
  )
}

let proof: ProofPackage
beforeEach(() => {
  proof = {
    fileName: 'harpocrates-clip.mp4',
    sourceHash: 'a'.repeat(64),
    videoHash: 'b'.repeat(64),
    metadataHash: 'c'.repeat(64),
    proofId: 'd'.repeat(64),
    timestamp: '2026-01-01T00:00:00.000Z',
    tier: 'silent',
  }
})

describe('StudioView – proof preparation preview', () => {
  it('shows canonical public inputs and the policy version before proving', () => {
    const preparation = buildProofPreparationPreview({
      proof,
      tier: 'silent',
      verifierScope: '0',
      epoch: 20_000,
    })

    renderStudio(makeEvidence({ stage: 'ready', proof, proofPreparation: preparation }))

    const region = screen.getByRole('region', {
      name: 'Read-only proof preparation preview',
    })
    expect(region).toHaveTextContent('silent_witness/input-v1')
    expect(region).toHaveTextContent(BigInt(`0x${'b'.repeat(32)}`).toString(10))
    expect(region).toHaveTextContent('20000')
    expect(region).toHaveTextContent('[REDACTED]')
    expect(within(region).queryAllByRole('button')).toHaveLength(0)
  })

  it('is hidden for identity tiers that do not generate a zero-knowledge proof', () => {
    const sourceMeta = {
      id: 'source' as const,
      title: 'Consistent Source',
      label: 'Pseudonymous Wallet',
      icon: vi.fn(),
      description: 'Freighter signature links evidence to a recurring Stellar source.',
    }

    renderStudio(
      makeEvidence({
        selectedTier: 'source',
        selectedTierMeta: sourceMeta,
        stage: 'ready',
        proof: { ...proof, tier: 'source' },
        proofPreparation: buildProofPreparationPreview({
          proof: { ...proof, tier: 'source' },
          tier: 'source',
        }),
      }),
    )

    expect(
      screen.queryByRole('region', { name: 'Read-only proof preparation preview' }),
    ).not.toBeInTheDocument()
  })
})

describe('StudioView – cancel button', () => {
  it('does not render a Cancel button outside busy stages', () => {
    renderStudio(makeEvidence({ stage: 'idle', proof }))
    expect(screen.queryByRole('button', { name: /cancel/i })).not.toBeInTheDocument()

    renderStudio(makeEvidence({ stage: 'ready', proof }))
    expect(screen.queryByRole('button', { name: /cancel/i })).not.toBeInTheDocument()
  })

  it('labels the button Cancel upload during the upload stage', () => {
    renderStudio(
      makeEvidence({ stage: 'embedding', isCancellable: true, proof, file: new File([], 'clip.mp4') }),
    )
    const cancel = screen.getByRole('button', { name: 'Cancel upload' })
    expect(cancel).toBeInTheDocument()
    expect(cancel).toHaveTextContent('Cancel upload')
  })

  it('labels the button Cancel proof generation during the proving stage', () => {
    renderStudio(makeEvidence({ stage: 'proving', isCancellable: true, proof }))
    const cancel = screen.getByRole('button', { name: 'Cancel proof generation' })
    expect(cancel).toBeInTheDocument()
    expect(cancel).toHaveTextContent('Cancel proof')
  })

  it('calls cancelEvidence on click', async () => {
    const user = userEvent.setup()
    const cancelEvidence = vi.fn()
    renderStudio(makeEvidence({ stage: 'embedding', isCancellable: true, proof, cancelEvidence }))

    await user.click(screen.getByRole('button', { name: 'Cancel upload' }))
    expect(cancelEvidence).toHaveBeenCalledTimes(1)
  })

  it('is keyboard-activatable', async () => {
    const user = userEvent.setup()
    const cancelEvidence = vi.fn()
    renderStudio(makeEvidence({ stage: 'proving', isCancellable: true, proof, cancelEvidence }))

    const cancel = screen.getByRole('button', { name: 'Cancel proof generation' })
    cancel.focus()
    await user.keyboard('{Enter}')
    expect(cancelEvidence).toHaveBeenCalledTimes(1)
  })
})

describe('StudioView – export privacy summary', () => {
  it('shows metadata classes and public identifiers and allows immediate export for baseline silent tier', () => {
    renderStudio(
      makeEvidence({
        stage: 'ready',
        proof,
        processedVideoUrl: 'blob:synthetic-evidence',
      }),
    )

    const summaryRegion = screen.getByRole('region', { name: 'Export privacy summary' })
    expect(summaryRegion).toHaveTextContent('Container & file metadata')
    expect(summaryRegion).toHaveTextContent('Cryptographic digests')
    expect(summaryRegion).toHaveTextContent('Ready to export')
    expect(within(summaryRegion).queryByRole('checkbox')).not.toBeInTheDocument()

    const downloadLink = screen.getByRole('link', { name: /Download harpocrates-clip\.mp4/i })
    expect(downloadLink).toHaveAttribute('href', 'blob:synthetic-evidence')
  })

  it('blocks export until newly exposed sensitive fields are explicitly acknowledged on source tier', async () => {
    const user = userEvent.setup()
    const acknowledgeSensitiveFields = vi.fn()
    const sourceProof: ProofPackage = { ...proof, tier: 'source' }

    const { rerender } = renderStudio(
      makeEvidence({
        selectedTier: 'source',
        stage: 'ready',
        proof: sourceProof,
        processedVideoUrl: 'blob:synthetic-source-evidence',
        acknowledgedSensitiveFields: [],
        acknowledgeSensitiveFields,
      }),
    )

    expect(
      screen.queryByRole('link', { name: /Download harpocrates-clip\.mp4/i }),
    ).not.toBeInTheDocument()
    const blockedButton = screen.getByRole('button', {
      name: /Download harpocrates-clip\.mp4 \(acknowledge newly exposed sensitive fields first\)/i,
    })
    expect(blockedButton).toBeDisabled()

    const checkbox = screen.getByRole('checkbox')
    await user.click(checkbox)
    expect(acknowledgeSensitiveFields).toHaveBeenCalledWith(['publicIdentity'])

    rerender(
      <StudioView
        wallet="GSOURCEGAUTH"
        evidence={makeEvidence({
          selectedTier: 'source',
          stage: 'ready',
          proof: sourceProof,
          processedVideoUrl: 'blob:synthetic-source-evidence',
          acknowledgedSensitiveFields: ['publicIdentity'],
          acknowledgeSensitiveFields,
        })}
        verification={makeVerification()}
        provenanceRecord={null}
      />,
    )

    const downloadLink = screen.getByRole('link', { name: /Download harpocrates-clip\.mp4/i })
    expect(downloadLink).toHaveAttribute('href', 'blob:synthetic-source-evidence')
  })
})

describe('StudioView – guided network mismatch recovery', () => {
  it('shows required and current wallet networks, blocks registration, and triggers fresh re-validation', async () => {
    const user = userEvent.setup()
    const revalidateNetworkMismatch = vi.fn().mockResolvedValue(true)

    renderStudio(
      makeEvidence({
        stage: 'ready',
        proof,
        networkMismatch:
          'Wallet is on Mainnet but the contract is deployed on Testnet. Open Freighter, switch to Testnet, then reconnect your wallet.',
        networkMismatchRecovery: {
          requiredNetwork: 'Testnet',
          currentWalletNetwork: 'Mainnet',
          reason: 'Wallet is on Mainnet but the contract is deployed on Testnet.',
          remediation: 'Open Freighter, switch to Testnet, then reconnect your wallet.',
          isValidating: false,
          intent: {
            proofId: proof.proofId,
            tier: 'silent',
            videoHash: proof.videoHash,
          },
          validationError: null,
        },
        revalidateNetworkMismatch,
      }),
    )

    const alert = screen.getByRole('alert', { name: 'Guided network mismatch recovery' })
    expect(alert).toHaveTextContent('Required network')
    expect(alert).toHaveTextContent('Testnet')
    expect(alert).toHaveTextContent('Current wallet network')
    expect(alert).toHaveTextContent('Mainnet')
    expect(alert).not.toHaveTextContent('GSOURCEGAUTH')

    expect(screen.getByRole('button', { name: /review before registering/i })).toBeDisabled()

    await user.click(screen.getByRole('button', { name: /re-validate & resume/i }))
    expect(revalidateNetworkMismatch).toHaveBeenCalledWith('GSOURCEGAUTH')
  })

  it('displays validation errors and keeps registration blocked until fresh validation clears the mismatch', () => {
    const { rerender } = renderStudio(
      makeEvidence({
        stage: 'ready',
        proof,
        networkMismatch: 'Wallet is on Mainnet but the contract is deployed on Testnet.',
        networkMismatchRecovery: {
          requiredNetwork: 'Testnet',
          currentWalletNetwork: 'Mainnet',
          reason: 'Wallet is on Mainnet but the contract is deployed on Testnet.',
          remediation: 'Open Freighter, switch to Testnet, then reconnect your wallet.',
          isValidating: false,
          intent: {
            proofId: proof.proofId,
            tier: 'silent',
            videoHash: proof.videoHash,
          },
          validationError:
            'Selected identity tier changed since evidence preparation. Re-upload or switch back to the prepared tier before resuming.',
        },
      }),
    )

    const alert = screen.getByRole('alert', { name: 'Guided network mismatch recovery' })
    expect(alert).toHaveTextContent(/Selected identity tier changed since evidence preparation/i)
    expect(screen.getByRole('button', { name: /review before registering/i })).toBeDisabled()

    rerender(
      <StudioView
        wallet="GSOURCEGAUTH"
        evidence={makeEvidence({
          stage: 'ready',
          proof,
          networkMismatch: null,
          networkMismatchRecovery: null,
        })}
        verification={makeVerification()}
        provenanceRecord={null}
      />,
    )

    expect(
      screen.queryByRole('alert', { name: 'Guided network mismatch recovery' }),
    ).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /review before registering/i })).not.toBeDisabled()
  })
})

describe('StudioView – upload admission and queue state', () => {
  it('renders admission queue banner when upload is rejected by queue limits', () => {
    renderStudio(
      makeEvidence({
        stage: 'error',
        isRejectedUpload: true,
        admissionState: {
          status: 'rejected',
          reason: 'queue_full',
          message: 'Upload queue is full. Try again in 5s.',
          retryAfter: 5,
          retryable: true,
          actionHint: 'retry',
        },
      }),
    )

    expect(screen.getByTestId('admission-queue-banner')).toBeInTheDocument()
    expect(screen.getByTestId('admission-queue-title')).toHaveTextContent(/Rejected \(queue full\)/i)
    expect(screen.getByTestId('admission-queue-message')).toHaveTextContent('Upload queue is full. Try again in 5s.')
    expect(screen.getByTestId('admission-queue-retry-hint')).toHaveTextContent('5s')
    expect(screen.getByRole('button', { name: 'Retry upload' })).toBeInTheDocument()
    expect(screen.getByTestId('admission-state-value')).toHaveTextContent('REJECTED (queue_full)')
  })

  it('triggers retryUpload when Retry Upload button is clicked', async () => {
    const user = userEvent.setup()
    const retryUpload = vi.fn()
    renderStudio(
      makeEvidence({
        stage: 'error',
        isRejectedUpload: true,
        retryUpload,
        admissionState: {
          status: 'rejected',
          reason: 'identity_limit',
          message: 'Concurrent upload limit reached for tier.',
          retryAfter: 10,
          retryable: true,
          actionHint: 'retry',
        },
      }),
    )

    await user.click(screen.getByRole('button', { name: 'Retry upload' }))
    expect(retryUpload).toHaveBeenCalledTimes(1)
  })

  it('renders invalid evidence banner distinct from admission rejection', () => {
    renderStudio(
      makeEvidence({
        stage: 'error',
        isInvalidEvidence: true,
        isRejectedUpload: false,
        admissionState: null,
        message: 'Unsupported video container format.',
      }),
    )

    expect(screen.getByTestId('invalid-evidence-banner')).toBeInTheDocument()
    expect(screen.getByTestId('invalid-evidence-message')).toHaveTextContent('Unsupported video container format.')
    expect(screen.queryByTestId('admission-queue-banner')).not.toBeInTheDocument()
    expect(screen.getByTestId('admission-state-value')).toHaveTextContent('IDLE')
  })

  it('renders ADMITTED in data list when evidence proof is ready', () => {
    renderStudio(
      makeEvidence({
        stage: 'ready',
        proof,
        admissionState: {
          status: 'admitted',
          reason: null,
          message: 'Upload admitted and processed successfully.',
          retryAfter: null,
          retryable: false,
          actionHint: 'none',
        },
      }),
    )

    expect(screen.getByTestId('admission-state-value')).toHaveTextContent('ADMITTED')
  })
})

describe('StudioView – evidence notes and recoverable failure retry', () => {
  it('renders the evidence notes textarea with current value and invokes setEvidenceNotes on edit', async () => {
    const user = userEvent.setup()
    const setEvidenceNotes = vi.fn()
    renderStudio(
      makeEvidence({
        evidenceNotes: 'Initial witness note',
        setEvidenceNotes,
      }),
    )

    const textarea = screen.getByRole('textbox', { name: 'Evidence notes' })
    expect(textarea).toBeInTheDocument()
    expect(textarea).toHaveValue('Initial witness note')

    await user.type(textarea, ' - additional detail')
    expect(setEvidenceNotes).toHaveBeenCalled()
  })

  it('renders a retry button when in error stage and invokes retryEvidence on click', async () => {
    const user = userEvent.setup()
    const retryEvidence = vi.fn()
    renderStudio(
      makeEvidence({
        stage: 'error',
        message: 'Steganography service did not accept the video.',
        retryEvidence,
      }),
    )

    const retryBtn = screen.getByRole('button', { name: 'Retry evidence processing' })
    expect(retryBtn).toBeInTheDocument()
    expect(retryBtn).toHaveTextContent('Retry evidence processing')

    await user.click(retryBtn)
    expect(retryEvidence).toHaveBeenCalledTimes(1)
  })

  it('does not render a retry button during non-error stages', () => {
    renderStudio(makeEvidence({ stage: 'ready' }))
    expect(screen.queryByRole('button', { name: 'Retry evidence processing' })).not.toBeInTheDocument()

    renderStudio(makeEvidence({ stage: 'idle' }))
    expect(screen.queryByRole('button', { name: 'Retry evidence processing' })).not.toBeInTheDocument()
  })

  it('renders evidence notes in the data list when proof includes notes', () => {
    const proofWithNotes: ProofPackage = {
      fileName: 'evidence.mp4',
      sourceHash: 'a'.repeat(64),
      videoHash: 'b'.repeat(64),
      metadataHash: 'c'.repeat(64),
      proofId: 'd'.repeat(64),
      timestamp: '2026-01-01T00:00:00.000Z',
      tier: 'silent',
      evidenceNotes: 'Observed at 14:00 UTC',
    }
    renderStudio(makeEvidence({ stage: 'ready', proof: proofWithNotes }))
    expect(screen.getByText('Observed at 14:00 UTC')).toBeInTheDocument()
  })
})

describe('StudioView – evidence processing review', () => {
  it('shows Review before registering button and opens review on click', async () => {
    const user = userEvent.setup()
    const openReview = vi.fn()
    renderStudio(makeEvidence({ stage: 'ready', proof, openReview }))

    const reviewBtn = screen.getByRole('button', { name: /review before registering/i })
    expect(reviewBtn).toBeEnabled()
    await user.click(reviewBtn)
    expect(openReview).toHaveBeenCalledTimes(1)
  })

  it('renders identity tier, statement digest, and network in the review screen', async () => {
    const user = userEvent.setup()
    const registerProof = vi.fn()
    const closeReview = vi.fn()
    const digest = 'f'.repeat(64)

    renderStudio(
      makeEvidence({
        stage: 'ready',
        proof,
        registerProof,
        closeReview,
        review: {
          tier: 'silent',
          tierTitle: 'Silent Witness',
          tierLabel: 'Anonymous Credential',
          statementDigest: digest,
          networkName: 'Testnet',
          networkPassphrase: 'Test SDF Network ; September 2015',
          proofId: proof.proofId,
          videoHash: proof.videoHash,
          metadataHash: proof.metadataHash,
          sourceHash: proof.sourceHash,
        },
      }),
    )

    const region = screen.getByRole('region', { name: 'Evidence processing review' })
    expect(region).toBeInTheDocument()
    expect(region).toHaveTextContent('Silent Witness (Anonymous Credential)')
    expect(screen.getByTestId('review-statement-digest')).toHaveTextContent(digest)
    expect(region).toHaveTextContent('Testnet')
    expect(region).toHaveTextContent('Test SDF Network ; September 2015')

    await user.click(screen.getByRole('button', { name: /confirm & register proof/i }))
    expect(registerProof).toHaveBeenCalledWith('GSOURCEGAUTH', undefined)

    await user.click(screen.getByRole('button', { name: 'Back' }))
    expect(closeReview).toHaveBeenCalledTimes(1)
  })

  it('keeps Confirm & register disabled while a network mismatch is unresolved', () => {
    const registerProof = vi.fn()
    renderStudio(
      makeEvidence({
        stage: 'ready',
        proof,
        registerProof,
        networkMismatch: 'Wallet is on Mainnet but the contract is deployed on Testnet.',
        review: {
          tier: 'silent',
          tierTitle: 'Silent Witness',
          tierLabel: 'Anonymous Credential',
          statementDigest: 'f'.repeat(64),
          networkName: 'Testnet',
          networkPassphrase: 'Test SDF Network ; September 2015',
          proofId: proof.proofId,
          videoHash: proof.videoHash,
          metadataHash: proof.metadataHash,
          sourceHash: proof.sourceHash,
        },
      }),
    )

    expect(screen.getByRole('button', { name: /confirm & register proof/i })).toBeDisabled()
    expect(screen.queryByRole('button', { name: /review before registering/i })).not.toBeInTheDocument()
  })

  it('displays an invalidation alert when reviewInvalidatedReason is set', () => {
    renderStudio(
      makeEvidence({
        stage: 'ready',
        proof,
        review: null,
        reviewInvalidatedReason:
          'Review invalidated because the identity tier changed. Review again before registering.',
      }),
    )

    expect(screen.getByRole('alert')).toHaveTextContent(/identity tier changed/i)
    expect(screen.queryByRole('region', { name: 'Evidence processing review' })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /review before registering/i })).toBeInTheDocument()
  })
})
