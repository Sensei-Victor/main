import { render, screen, fireEvent } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { VerifyView } from './VerifyView'
import type { UseVerificationReturn } from '../hooks/useVerification'
import { useIssuerTrust } from '../hooks/useIssuerTrust'
import { STELLAR_STRKEY_LENGTH, type IssuerTrust } from '../provenance/issuerTrust'
import type { ChainProofRecord } from '../stellarTypes'

vi.mock('../hooks/useIssuerTrust', () => ({
  useIssuerTrust: vi.fn(),
}))

const mockedUseIssuerTrust = vi.mocked(useIssuerTrust)

function issuerTrustStub(overrides: Partial<IssuerTrust> = {}): IssuerTrust {
  return {
    state: 'unsupported',
    label: 'No issuer',
    description: 'This identity tier does not carry an issuer address.',
    severity: 'neutral',
    issuer: null,
    ...overrides,
  }
}

beforeEach(() => {
  mockedUseIssuerTrust.mockReset()
  mockedUseIssuerTrust.mockReturnValue(issuerTrustStub())
})

vi.mock('../stellar', () => ({
  CONTRACT_NETWORK_PASSPHRASE: 'Test SDF Future Network ; October 2022',
  getProofByVideoHash: vi.fn(),
  WatchWalletChanges: vi.fn(),
  connectFreighter: vi.fn(),
  getWalletNetwork: vi.fn(),
}))

vi.mock('../components/ChainProofPanel', () => ({
  ChainProofPanel: () => <div data-testid="chain-proof-panel" />,
  formatProofExpiry: () => 'Never',
}))

vi.mock('../components/DisputePanel', () => ({
  DisputePanel: () => <div data-testid="dispute-panel" />,
}))

vi.mock('../components/VerifierSetStatusPanel', () => ({
  VerifierSetStatusPanel: () => <div data-testid="verifier-set-status-panel" />,
}))

vi.mock('../provenance/ProvenanceCard', () => ({
  default: () => <div data-testid="provenance-card" />,
}))

function makeHook(overrides: Partial<UseVerificationReturn> = {}): UseVerificationReturn {
  const base: UseVerificationReturn = {
    verifyHash: '',
    verifyResult: '',
    events: [],
    chainProof: null,
    status: 'idle',
    errorCode: null,
    isVerifying: false,
    offline: false,
    setOffline: vi.fn(),
    verifyEvidence: vi.fn(),
    loadEvents: vi.fn(),
    loadSharedVerification: vi.fn(),
    cancel: vi.fn(),
    retry: vi.fn(),
    clear: vi.fn(),
  }
  return { ...base, ...overrides }
}

function renderView(overrides: Partial<UseVerificationReturn> = {}) {
  const verification = makeHook(overrides)
  return {
    verification,
    ...render(
      <VerifyView
        wallet=""
        networkMismatch={null}
        verification={verification}
        provenanceRecord={null}
      />,
    ),
  }
}

describe('VerifyView – offline local verification mode', () => {
  it('renders a mode toggle defaulting to online', () => {
    renderView()
    const toggle = screen.getByRole('button', { name: /offline local check/i })
    expect(toggle).toHaveAttribute('aria-pressed', 'false')
    expect(screen.getByText(/backend api, the neondb event feed/i)).toBeInTheDocument()
  })

  it('toggling calls setOffline with the opposite value', async () => {
    const user = userEvent.setup()
    const { verification } = renderView()
    await user.click(screen.getByRole('button', { name: /offline local check/i }))
    expect(verification.setOffline).toHaveBeenCalledWith(true)
  })

  it('disables the toggle while verifying', () => {
    renderView({ isVerifying: true })
    expect(screen.getByRole('button', { name: /offline local check/i })).toBeDisabled()
  })

  it('offline mode surfaces not-checked chain and events without network controls', () => {
    renderView({ offline: true })
    expect(screen.getByText(/runs fully local/i)).toBeInTheDocument()
    expect(screen.getByText(/not checked \(offline\)/i)).toBeInTheDocument()
    expect(screen.getByText(/on-chain status was not checked in offline mode/i)).toBeInTheDocument()
    expect(screen.getByText(/neondb events were not queried in offline mode/i)).toBeInTheDocument()
    // Online-only controls are hidden in offline mode
    expect(screen.queryByRole('button', { name: /refresh recent proofs/i })).not.toBeInTheDocument()
  })

  it('offline success shows the local result and hides the share link', () => {
    renderView({
      offline: true,
      status: 'success',
      verifyHash: 'a'.repeat(64),
      verifyResult: 'Locally verified: the artifact carries a valid Harpocrates metadata envelope.',
    })

    expect(screen.getByText(/locally verified/i)).toBeInTheDocument()
    expect(screen.getByText(/offline mode produces no shareable verification link/i)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /copy shareable verification link/i })).not.toBeInTheDocument()
  })

  it('online success still offers the share link', () => {
    renderView({ status: 'success' })
    // share link is present but disabled when public fields are unavailable
    expect(screen.getByRole('button', { name: /copy shareable verification link/i })).toBeInTheDocument()
  })
})

// ─── Keyboard accessibility – dropzone (issue #288) ─────────────────────────

describe('VerifyView – dropzone keyboard accessibility', () => {
  it('dropzone label is rendered with role=button and tabIndex=0 when idle', () => {
    renderView()
    const dropzone = screen.getByRole('button', {
      name: /Drop or choose a received video/i,
    })
    expect(dropzone).toHaveAttribute('tabindex', '0')
  })

  it('dropzone aria-label includes keyboard instruction', () => {
    renderView()
    const dropzone = screen.getByRole('button', {
      name: /Drop or choose a received video/i,
    })
    expect(dropzone.getAttribute('aria-label')).toMatch(/press enter or space/i)
  })

  it('hidden file input has tabIndex=-1', () => {
    renderView()
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement
    expect(fileInput).not.toBeNull()
    expect(fileInput.tabIndex).toBe(-1)
  })

  it('pressing Enter on the dropzone fires a click on the hidden input', () => {
    renderView()
    const dropzone = screen.getByRole('button', {
      name: /Drop or choose a received video/i,
    })
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement
    let clicked = false
    fileInput.addEventListener('click', () => { clicked = true })

    fireEvent.keyDown(dropzone, { key: 'Enter', code: 'Enter' })

    expect(clicked).toBe(true)
  })

  it('pressing Space on the dropzone fires a click on the hidden input', () => {
    renderView()
    const dropzone = screen.getByRole('button', {
      name: /Drop or choose a received video/i,
    })
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement
    let clicked = false
    fileInput.addEventListener('click', () => { clicked = true })

    fireEvent.keyDown(dropzone, { key: ' ', code: 'Space' })

    expect(clicked).toBe(true)
  })

  it('dropzone is not keyboard-focusable while verifying (tabIndex=-1)', () => {
    renderView({ isVerifying: true, status: 'verifying' })
    const dropzone = screen.getByRole('button', { name: /inspecting evidence/i })
    expect(dropzone).toHaveAttribute('tabindex', '-1')
  })

  it('dropzone has aria-disabled=true while verifying', () => {
    renderView({ isVerifying: true, status: 'verifying' })
    const dropzone = screen.getByRole('button', { name: /inspecting evidence/i })
    expect(dropzone).toHaveAttribute('aria-disabled', 'true')
  })

  it('Enter key is blocked while verifying (no click on input)', () => {
    renderView({ isVerifying: true, status: 'verifying' })
    const dropzone = screen.getByRole('button', { name: /inspecting evidence/i })
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement
    let clicked = false
    fileInput.addEventListener('click', () => { clicked = true })

    fireEvent.keyDown(dropzone, { key: 'Enter', code: 'Enter' })

    expect(clicked).toBe(false)
  })
})

// ─── Portable Proof Manifest Loading ────────────────────────────────────────

describe('VerifyView – portable proof manifest loading', () => {
  const VALID_MANIFEST = {
    protocol: 'harpocrates',
    version: 2,
    proofId: '0x' + 'a'.repeat(64),
    tier: 'silent',
    network: 'Test SDF Network ; September 2015',
    contractId: 'CAAAAAAAAABCD1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890',
    transactionRef: '0x' + 'b'.repeat(64),
    videoHash: '1111222233334444555566667777888811112222333344445555666677778888',
    metadataHash: 'aaaa222233334444555566667777888811112222333344445555666677778888',
    sourceHash: 'bbbb222233334444555566667777888811112222333344445555666677778888',
    timestamp: '2026-10-19T00:00:00Z',
    verifierScope: '0',
    epoch: 0,
  }

  const LEGACY_MANIFEST = {
    protocol: 'harpocrates',
    version: 1,
    proofId: '0x' + 'f'.repeat(64),
    tier: 'source',
    network: 'Test SDF Network ; September 2015',
    contractId: 'CBBBBBBBBABCD1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890',
    transactionRef: '0x' + 'e'.repeat(64),
    videoHash: '2222333344445555666677778888999922223333444455556666777788889999',
    metadataHash: 'cccc222233334444555566667777888811112222333344445555666677778888',
    sourceHash: 'dddd222233334444555566667777888811112222333344445555666677778888',
    timestamp: '2025-01-01T00:00:00Z',
  }

  it('renders manifest dropzone and verification form inputs', () => {
    renderView()
    expect(screen.getByRole('button', { name: /proof manifest json upload/i })).toBeInTheDocument()
    expect(screen.getByLabelText(/video hash/i)).toBeInTheDocument()
    expect(screen.getByLabelText(/proof id/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /verify on-chain/i })).toBeInTheDocument()
  })

  it('valid v2 manifest populates the form and starts chain verification', async () => {
    const { verification } = renderView()
    const manifestFile = new File(
      [JSON.stringify(VALID_MANIFEST)],
      'proof-manifest.json',
      { type: 'application/json' },
    )

    const manifestInput = screen.getByLabelText(/drop or choose a proof manifest json/i) as HTMLInputElement
    fireEvent.change(manifestInput, { target: { files: [manifestFile] } })

    // Await async parsing
    await screen.findByDisplayValue(VALID_MANIFEST.videoHash)
    expect(screen.getByDisplayValue(VALID_MANIFEST.proofId)).toBeInTheDocument()
    expect(verification.loadSharedVerification).toHaveBeenCalledWith(
      expect.objectContaining({
        videoHash: VALID_MANIFEST.videoHash,
        proofId: VALID_MANIFEST.proofId,
      }),
    )
  })

  it('legacy v1 manifest populates the form and starts chain verification', async () => {
    const { verification } = renderView()
    const manifestFile = new File(
      [JSON.stringify(LEGACY_MANIFEST)],
      'legacy-receipt.json',
      { type: 'application/json' },
    )

    const manifestInput = screen.getByLabelText(/drop or choose a proof manifest json/i) as HTMLInputElement
    fireEvent.change(manifestInput, { target: { files: [manifestFile] } })

    await screen.findByDisplayValue(LEGACY_MANIFEST.videoHash)
    expect(screen.getByDisplayValue(LEGACY_MANIFEST.proofId)).toBeInTheDocument()
    expect(verification.loadSharedVerification).toHaveBeenCalledWith(
      expect.objectContaining({
        videoHash: LEGACY_MANIFEST.videoHash,
        proofId: LEGACY_MANIFEST.proofId,
      }),
    )
  })

  it('malformed JSON manifest shows clear error and does not start verification', async () => {
    const { verification } = renderView()
    const malformedFile = new File(['not valid json {{{'], 'bad.json', {
      type: 'application/json',
    })

    const manifestInput = screen.getByLabelText(/drop or choose a proof manifest json/i) as HTMLInputElement
    fireEvent.change(manifestInput, { target: { files: [malformedFile] } })

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(/invalid or malformed proof manifest json/i)
    expect(verification.loadSharedVerification).not.toHaveBeenCalled()
  })

  it('JSON with missing required protocol/hashes shows clear error', async () => {
    const { verification } = renderView()
    const invalidJson = JSON.stringify({ protocol: 'unknown', version: 1 })
    const invalidFile = new File([invalidJson], 'invalid.json', {
      type: 'application/json',
    })

    const manifestInput = screen.getByLabelText(/drop or choose a proof manifest json/i) as HTMLInputElement
    fireEvent.change(manifestInput, { target: { files: [invalidFile] } })

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(/invalid or malformed proof manifest json/i)
    expect(verification.loadSharedVerification).not.toHaveBeenCalled()
  })

  it('oversize manifest (>64 KB) shows clear error and does not parse', async () => {
    const { verification } = renderView()
    // Create payload larger than 64 KB (65536 bytes)
    const largeContent = 'x'.repeat(65 * 1024)
    const oversizeFile = new File([largeContent], 'oversized.json', {
      type: 'application/json',
    })

    const manifestInput = screen.getByLabelText(/drop or choose a proof manifest json/i) as HTMLInputElement
    fireEvent.change(manifestInput, { target: { files: [oversizeFile] } })

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(/exceeds the 64 KB size limit/i)
    expect(verification.loadSharedVerification).not.toHaveBeenCalled()
  })

  it('dropping a valid manifest onto the drop target populates the form', async () => {
    const { verification } = renderView()
    const manifestFile = new File(
      [JSON.stringify(VALID_MANIFEST)],
      'manifest.json',
      { type: 'application/json' },
    )

    const dropTarget = screen.getByRole('button', { name: /proof manifest json upload/i })
    fireEvent.drop(dropTarget, {
      dataTransfer: {
        files: [manifestFile],
      },
    })

    await screen.findByDisplayValue(VALID_MANIFEST.videoHash)
    expect(verification.loadSharedVerification).toHaveBeenCalled()
  })

  it('dropping a manifest onto the video dropzone delegates to manifest handler', async () => {
    const { verification } = renderView()
    const manifestFile = new File(
      [JSON.stringify(VALID_MANIFEST)],
      'manifest.json',
      { type: 'application/json' },
    )

    const videoDropzone = screen.getByRole('button', { name: /drop or choose a received video/i })
    fireEvent.drop(videoDropzone, {
      dataTransfer: {
        files: [manifestFile],
      },
    })

    await screen.findByDisplayValue(VALID_MANIFEST.videoHash)
    expect(verification.loadSharedVerification).toHaveBeenCalled()
  })

  describe('manifest dropzone keyboard accessibility', () => {
    it('manifest dropzone label has role=button and tabIndex=0 when idle', () => {
      renderView()
      const dropzone = screen.getByRole('button', {
        name: /proof manifest json upload/i,
      })
      expect(dropzone).toHaveAttribute('tabindex', '0')
    })

    it('manifest dropzone hidden input has tabIndex=-1', () => {
      renderView()
      const input = screen.getByLabelText(/drop or choose a proof manifest json/i) as HTMLInputElement
      expect(input.tabIndex).toBe(-1)
    })

    it('pressing Enter on manifest dropzone fires click on hidden input', () => {
      renderView()
      const dropzone = screen.getByRole('button', {
        name: /proof manifest json upload/i,
      })
      const input = screen.getByLabelText(/drop or choose a proof manifest json/i) as HTMLInputElement
      let clicked = false
      input.addEventListener('click', () => { clicked = true })

      fireEvent.keyDown(dropzone, { key: 'Enter', code: 'Enter' })
      expect(clicked).toBe(true)
    })

    it('pressing Space on manifest dropzone fires click on hidden input', () => {
      renderView()
      const dropzone = screen.getByRole('button', {
        name: /proof manifest json upload/i,
      })
      const input = screen.getByLabelText(/drop or choose a proof manifest json/i) as HTMLInputElement
      let clicked = false
      input.addEventListener('click', () => { clicked = true })

      fireEvent.keyDown(dropzone, { key: ' ', code: 'Space' })
      expect(clicked).toBe(true)
    })

    it('manifest dropzone is disabled and not focusable while verifying', () => {
      renderView({ isVerifying: true, status: 'verifying' })
      const dropzone = screen.getByRole('button', {
        name: /manifest upload disabled during verification/i,
      })
      expect(dropzone).toHaveAttribute('tabindex', '-1')
      expect(dropzone).toHaveAttribute('aria-disabled', 'true')
    })

    it('Enter key is blocked on manifest dropzone while verifying', () => {
      renderView({ isVerifying: true, status: 'verifying' })
      const dropzone = screen.getByRole('button', {
        name: /manifest upload disabled during verification/i,
      })
      const input = screen.getByLabelText(/drop or choose a proof manifest json/i) as HTMLInputElement
      let clicked = false
      input.addEventListener('click', () => { clicked = true })

      fireEvent.keyDown(dropzone, { key: 'Enter', code: 'Enter' })
      expect(clicked).toBe(false)
    })
  })
})

// ─── Structured Trust Dimensions ────────────────────────────────────────────

describe('VerifyView – structured trust dimensions', () => {
  it('renders all four independent trust dimensions on a confirmed verification', () => {
    renderView({
      status: 'success',
      verifyHash: 'a'.repeat(64),
      verifyResult:
        'Confirmed: embedded Harpocrates metadata is corroborated by database and active chain records.',
      chainProof: {
        videoHash: 'a'.repeat(64),
        metadataHash: 'b'.repeat(64),
        tier: 1,
        status: 1,
        createdAt: '2026-01-01T00:00:00Z',
        expiresAt: 0,
        source: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF',
        issuer: null,
      },
    })

    const section = screen.getByRole('region', { name: /verification trust dimensions/i })
    expect(section).toHaveAttribute('data-overall-verdict', 'verified')
    expect(screen.getByText('Content Integrity')).toBeInTheDocument()
    expect(screen.getByText('Chain Registration')).toBeInTheDocument()
    expect(screen.getByText('Issuer Trust')).toBeInTheDocument()
    expect(screen.getByText('Freshness')).toBeInTheDocument()
  })

  it('surfaces a failed dimension without allowing successful dimensions to mask it', () => {
    renderView({
      status: 'error',
      errorCode: 'EXPIRED_EVIDENCE',
      verifyHash: 'a'.repeat(64),
      verifyResult:
        'Expired: the chain record for this artifact has expired. Do not treat it as valid evidence.',
      chainProof: {
        videoHash: 'a'.repeat(64),
        metadataHash: 'b'.repeat(64),
        tier: 1,
        status: 3,
        createdAt: '2025-01-01T00:00:00Z',
        expiresAt: 1_700_000_000,
        source: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF',
        issuer: null,
      },
    })

    const section = screen.getByRole('region', { name: /verification trust dimensions/i })
    expect(section).toHaveAttribute('data-overall-verdict', 'failed')
    expect(
      screen.getByText(/successful dimensions do not override failures/i),
    ).toBeInTheDocument()
    expect(section.querySelector('[data-dimension="chainRegistration"]')).toHaveAttribute(
      'data-state',
      'verified',
    )
    expect(section.querySelector('[data-dimension="freshness"]')).toHaveAttribute(
      'data-state',
      'failed',
    )
  })
})

describe('VerifyView – stale verification link cache guard', () => {
  it('suppresses a cached success banner after editing the video hash and requires a fresh result', async () => {
    const user = userEvent.setup()
    const initialHook = makeHook({
      status: 'success',
      verifyHash: 'a'.repeat(64),
      verifyResult: 'Public verification record loaded. Confirm the embedded artifact before treating it as authentic.',
    })
    const { rerender } = render(
      <VerifyView
        wallet=""
        networkMismatch={null}
        verification={initialHook}
        provenanceRecord={null}
      />,
    )

    expect(
      screen.getByText(/public verification record loaded/i),
    ).toBeInTheDocument()

    const hashInput = screen.getByLabelText(/video hash/i)
    await user.clear(hashInput)
    await user.type(hashInput, 'f'.repeat(64))

    expect(
      screen.queryByText(/public verification record loaded/i),
    ).not.toBeInTheDocument()
    expect(
      screen.getByText(/verification context changed\. run a fresh verification/i),
    ).toBeInTheDocument()

    // A fresh explicit verification result for the new hash restores the banner
    rerender(
      <VerifyView
        wallet=""
        networkMismatch={null}
        verification={makeHook({
          status: 'success',
          verifyHash: 'f'.repeat(64),
          verifyResult: 'Confirmed: embedded Harpocrates metadata is corroborated by database and active chain records.',
        })}
        provenanceRecord={null}
      />,
    )

    expect(
      screen.getByText(/confirmed: embedded harpocrates metadata/i),
    ).toBeInTheDocument()
  })

  it('suppresses a cached success banner when offline mode or network mismatch changes the trust snapshot', () => {
    const baseHook = makeHook({
      status: 'success',
      verifyHash: 'a'.repeat(64),
      verifyResult: 'Confirmed: embedded Harpocrates metadata is corroborated by database and active chain records.',
      offline: false,
    })

    const { rerender } = render(
      <VerifyView
        wallet=""
        networkMismatch={null}
        verification={baseHook}
        provenanceRecord={null}
      />,
    )

    expect(screen.getByText(/confirmed: embedded harpocrates metadata/i)).toBeInTheDocument()

    // Switching trust snapshot to offline invalidates the cached online success banner
    rerender(
      <VerifyView
        wallet=""
        networkMismatch={null}
        verification={{ ...baseHook, offline: true }}
        provenanceRecord={null}
      />,
    )
    expect(screen.queryByText(/confirmed: embedded harpocrates metadata/i)).not.toBeInTheDocument()
    expect(screen.getByText(/verification context changed/i)).toBeInTheDocument()

    // An active network mismatch also blocks the cached success banner
    rerender(
      <VerifyView
        wallet=""
        networkMismatch="Wallet is connected to Mainnet instead of Testnet."
        verification={baseHook}
        provenanceRecord={null}
      />,
    )
    expect(screen.queryByText(/confirmed: embedded harpocrates metadata/i)).not.toBeInTheDocument()
    expect(screen.getByText(/resolve the network mismatch and run a fresh verification/i)).toBeInTheDocument()
  })
})

// ─── Verification Detail Explorer ──────────────────────────────────────────

describe('VerifyView – verification detail explorer', () => {
  it('renders the verification detail explorer with meaningful headings and 3 expandable sections', () => {
    renderView()

    expect(screen.getByRole('heading', { level: 3, name: /verification detail explorer/i })).toBeInTheDocument()

    const sectionButtons = [
      screen.getByRole('button', { name: /public-input checks/i }),
      screen.getByRole('button', { name: /chain observations/i }),
      screen.getByRole('button', { name: /trust reasons/i }),
    ]

    for (const btn of sectionButtons) {
      expect(btn).toBeInTheDocument()
      expect(btn).toHaveAttribute('aria-expanded', 'true')
      expect(btn).toHaveAttribute('aria-controls')
    }
  })

  it('exposes public inputs, chain observations, and trust reasons for confirmed proof', () => {
    const validHash = 'a'.repeat(64)
    const mockChainProof = {
      videoHash: validHash,
      metadataHash: 'b'.repeat(64),
      status: 1,
      tier: 1,
      createdAt: '1700000000',
      expiresAt: 0,
      issuer: 'GBISSUER123',
      source: 'GBSOURCE123',
    }
    const mockEvent = {
      id: 1,
      event_type: 'registered',
      file_name: 'test.mp4',
      video_hash: validHash,
      proof_id: '0x' + 'c'.repeat(64),
      tier: 'silent',
      created_at: '2026-10-19T00:00:00Z',
    }

    renderView({
      status: 'success',
      verifyHash: validHash,
      chainProof: mockChainProof,
      events: [mockEvent],
    })

    expect(screen.getByText('Video Hash Encoding')).toBeInTheDocument()
    expect(screen.getByText(/canonical 32-byte sha-256 evidence fingerprint/i)).toBeInTheDocument()
    expect(screen.getByText('Registry Status')).toBeInTheDocument()
    expect(screen.getByText('Confirmed (Active)')).toBeInTheDocument()
    expect(screen.getByText('Full Corroboration Confirmed')).toBeInTheDocument()
  })

  it('reflects offline boundary mode in detail explorer', () => {
    renderView({
      offline: true,
      verifyHash: 'd'.repeat(64),
    })

    expect(screen.getByText('Not checked (offline mode)')).toBeInTheDocument()
    expect(screen.getByText('Not queried (offline mode)')).toBeInTheDocument()
    expect(screen.getByText('Local Inspection Only')).toBeInTheDocument()
  })

  it('allows keyboard toggling of detail sections', async () => {
    const user = userEvent.setup()
    renderView()

    const publicBtn = screen.getByRole('button', { name: /public-input checks/i })
    expect(publicBtn).toHaveAttribute('aria-expanded', 'true')

    await user.click(publicBtn)
    expect(publicBtn).toHaveAttribute('aria-expanded', 'false')
  })
})

// ─── Unknown Issuer Trust vs Invalid Signature ──────────────────────────────

describe('VerifyView – unknown issuer trust vs invalid signature', () => {
  const ISSUER_ADDRESS = `G${'B'.repeat(STELLAR_STRKEY_LENGTH - 1)}`
  const SEAL_CHAIN_PROOF: ChainProofRecord = {
    videoHash: 'a'.repeat(64),
    metadataHash: 'b'.repeat(64),
    tier: 3,
    status: 1,
    createdAt: '1700000000',
    expiresAt: 0,
    source: null,
    issuer: ISSUER_ADDRESS,
  }

  it('explains UNKNOWN_ISSUER separately from an invalid signature while keeping the underlying proof result visible', () => {
    mockedUseIssuerTrust.mockReturnValue(
      issuerTrustStub({
        state: 'unknown',
        label: 'Issuer unknown',
        description: 'The registry has no issuer record for this address.',
        severity: 'caution',
        issuer: ISSUER_ADDRESS,
      }),
    )

    renderView({
      status: 'success',
      verifyHash: 'a'.repeat(64),
      verifyResult:
        'Confirmed: embedded Harpocrates metadata is corroborated by database and active chain records.',
      chainProof: SEAL_CHAIN_PROOF,
    })

    // Underlying proof result remains visible
    expect(
      screen.getByText(
        /Confirmed: embedded Harpocrates metadata is corroborated by database and active chain records\./i,
      ),
    ).toBeInTheDocument()

    // Dedicated trust explanation separates unknown issuer from invalid signature
    const explanation = screen.getByTestId('issuer-trust-explanation')
    expect(explanation).toHaveAttribute('data-trust-code', 'UNKNOWN_ISSUER')
    expect(explanation).toHaveAttribute('data-severity', 'caution')
    expect(explanation).toHaveTextContent(/Unknown issuer \(not in trust registry\)/i)
    expect(explanation).toHaveTextContent(/UNKNOWN_ISSUER/)
    expect(explanation).toHaveTextContent(/not an invalid signature/i)
  })

  it('explains INVALID_SIGNATURE separately from unknown issuer trust and keeps the failure result visible', () => {
    mockedUseIssuerTrust.mockReturnValue(
      issuerTrustStub({
        state: 'unknown',
        label: 'Issuer unknown',
        severity: 'caution',
        issuer: ISSUER_ADDRESS,
      }),
    )

    renderView({
      status: 'error',
      errorCode: 'INVALID_EVIDENCE',
      verifyHash: 'a'.repeat(64),
      verifyResult: 'Invalid evidence: the file could not be verified as Harpocrates evidence.',
      chainProof: SEAL_CHAIN_PROOF,
    })

    // Underlying proof failure and error code remain visible
    expect(
      screen.getByText(/Invalid evidence: the file could not be verified as Harpocrates evidence\./i),
    ).toBeInTheDocument()
    expect(screen.getByText(/Code: INVALID_EVIDENCE/i)).toBeInTheDocument()

    // Trust explanation stays fail-closed as INVALID_SIGNATURE, not UNKNOWN_ISSUER
    const explanation = screen.getByTestId('issuer-trust-explanation')
    expect(explanation).toHaveAttribute('data-trust-code', 'INVALID_SIGNATURE')
    expect(explanation).toHaveAttribute('data-severity', 'critical')
    expect(explanation).toHaveTextContent(/Invalid signature or proof binding/i)
    expect(explanation).toHaveTextContent(/cryptographic verification failure/i)
  })

  it('explains METADATA_ENVELOPE_MISMATCH as INVALID_SIGNATURE while keeping the mismatch message visible', () => {
    renderView({
      status: 'error',
      errorCode: 'METADATA_ENVELOPE_MISMATCH',
      verifyHash: 'a'.repeat(64),
      verifyResult:
        'Metadata mismatch: the embedded metadata hash does not match the on-chain envelope bound to this proof. Treat this artifact as tampered with.',
      chainProof: SEAL_CHAIN_PROOF,
    })

    // HEAD also echoes the message in the trust dimensions panel.
    expect(screen.getAllByText(/Metadata mismatch:/i).length).toBeGreaterThan(0)
    expect(screen.getByText(/Code: METADATA_ENVELOPE_MISMATCH/i)).toBeInTheDocument()
    expect(screen.getByTestId('issuer-trust-explanation')).toHaveAttribute(
      'data-trust-code',
      'INVALID_SIGNATURE',
    )
  })

  it('handles ISSUER_LOOKUP_UNAVAILABLE fail-closed without conflating it with unknown issuer or invalid signature', () => {
    mockedUseIssuerTrust.mockReturnValue(
      issuerTrustStub({
        state: 'unavailable',
        label: 'Issuer lookup unavailable',
        severity: 'caution',
        issuer: ISSUER_ADDRESS,
      }),
    )

    renderView({
      status: 'success',
      verifyHash: 'a'.repeat(64),
      verifyResult:
        'Confirmed: embedded Harpocrates metadata is corroborated by database and active chain records.',
      chainProof: SEAL_CHAIN_PROOF,
    })

    expect(screen.getByText(/Confirmed: embedded Harpocrates metadata/i)).toBeInTheDocument()
    const explanation = screen.getByTestId('issuer-trust-explanation')
    expect(explanation).toHaveAttribute('data-trust-code', 'ISSUER_LOOKUP_UNAVAILABLE')
    expect(explanation).toHaveTextContent(/neither an unknown issuer nor an invalid signature/i)
  })

  it('preserves identity tier separation for Tier 1 proofs without an institutional issuer', () => {
    mockedUseIssuerTrust.mockReturnValue(issuerTrustStub({ state: 'unsupported', issuer: null }))

    renderView({
      status: 'success',
      verifyHash: 'a'.repeat(64),
      verifyResult:
        'Confirmed: embedded Harpocrates metadata is corroborated by database and active chain records.',
      chainProof: { ...SEAL_CHAIN_PROOF, tier: 1, issuer: null },
    })

    expect(screen.getByText(/Confirmed: embedded Harpocrates metadata/i)).toBeInTheDocument()
    expect(screen.getByTestId('issuer-trust-explanation')).toHaveAttribute(
      'data-trust-code',
      'NO_ISSUER_REQUIRED',
    )
  })

  it('does not render a trust explanation in idle state before any verification run', () => {
    renderView({ status: 'idle', chainProof: null, errorCode: null })
    expect(screen.queryByTestId('issuer-trust-explanation')).not.toBeInTheDocument()
  })
})

describe('VerifyView – receipt comparison view', () => {
  it('toggles the receipt comparison view on and off', async () => {
    const user = userEvent.setup()
    renderView()

    const toggle = screen.getByRole('button', { name: /compare two receipts/i })
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByRole('heading', { name: /compare verification receipts/i })).not.toBeInTheDocument()

    await user.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByRole('heading', { name: /compare verification receipts/i })).toBeInTheDocument()

    await user.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByRole('heading', { name: /compare verification receipts/i })).not.toBeInTheDocument()
  })
})

// ─── Verification export preview ────────────────────────────────────────────

describe('VerifyView – verification export preview', () => {
  it('hides Preview Export while idle or verifying', () => {
    const { rerender } = renderView({ status: 'idle' })
    expect(screen.queryByRole('button', { name: /preview verification export/i })).not.toBeInTheDocument()

    const verifyingHook = makeHook({ status: 'verifying', isVerifying: true, verifyHash: 'a'.repeat(64) })
    rerender(
      <VerifyView
        wallet=""
        networkMismatch={null}
        verification={verifyingHook}
        provenanceRecord={null}
      />,
    )
    expect(screen.queryByRole('button', { name: /preview verification export/i })).not.toBeInTheDocument()
  })

  it('opens export preview showing included fields, freshness, and unresolved checks, and copies exact JSON without refreshing trust context', async () => {
    const user = userEvent.setup()
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    })

    const hash = 'a'.repeat(64)
    const metaHash = 'b'.repeat(64)
    const proofId = 'c'.repeat(64)

    const { verification } = renderView({
      status: 'success',
      verifyHash: hash,
      verifyResult: 'Confirmed: embedded Harpocrates metadata is corroborated by database and active chain records.',
      chainProof: {
        videoHash: hash,
        metadataHash: metaHash,
        tier: 1,
        status: 1,
        createdAt: '2026-11-19T12:00:00.000Z',
        expiresAt: 0,
      },
      events: [
        {
          id: 1,
          event_type: 'proof_registered',
          file_name: null,
          video_hash: hash,
          proof_id: proofId,
          tier: 'source',
          tx_hash: 'tx123',
          tx_status: 'confirmed',
          created_at: '2026-11-19T12:01:00.000Z',
        },
      ],
    })

    await user.click(screen.getByRole('button', { name: /preview verification export/i }))

    const previewRegion = screen.getByRole('region', { name: /verification export preview/i })
    expect(previewRegion).toBeInTheDocument()
    expect(previewRegion).toHaveTextContent(/freshness/i)
    expect(previewRegion).toHaveTextContent(/included fields/i)
    expect(previewRegion).toHaveTextContent(/unresolved checks/i)
    expect(previewRegion).toHaveTextContent(/all checks resolved/i)
    expect(previewRegion).toHaveTextContent(hash)
    expect(previewRegion).toHaveTextContent(proofId)

    await user.click(screen.getByRole('button', { name: /copy reviewed verification json/i }))

    expect(writeText).toHaveBeenCalledTimes(1)
    const exported = JSON.parse(writeText.mock.calls[0][0])
    expect(exported.schema).toBe('harpocrates-verification-export-preview')
    expect(exported.trustContextRefreshedOnExport).toBe(false)
    expect(exported.includedFields.videoHash).toBe(hash)
    // HEAD canonicalises the resolved statement proof ID (0x-prefixed).
    expect(exported.includedFields.proofId).toBe(`0x${proofId}`)
    expect(exported.includedFields.chainStatus).toBe('confirmed')
    expect(exported.unresolvedChecks).toEqual([])

    // Must never silently refresh trust context on preview or export
    expect(verification.verifyEvidence).not.toHaveBeenCalled()
    expect(verification.loadEvents).not.toHaveBeenCalled()
    expect(verification.loadSharedVerification).not.toHaveBeenCalled()
    expect(verification.retry).not.toHaveBeenCalled()
  })

  it('lists offline unresolved checks in the export preview', async () => {
    const user = userEvent.setup()
    renderView({
      offline: true,
      status: 'success',
      verifyHash: 'd'.repeat(64),
      verifyResult: 'Locally verified: the artifact carries a valid Harpocrates metadata envelope.',
    })

    await user.click(screen.getByRole('button', { name: /preview verification export/i }))

    const previewRegion = screen.getByRole('region', { name: /verification export preview/i })
    expect(previewRegion).toHaveTextContent(/on-chain soroban registry status was not checked \(offline mode\)/i)
    expect(previewRegion).toHaveTextContent(/backend neondb event feed was not queried \(offline mode\)/i)
  })

  it('renders a distinct mismatch alert instead of a success banner on SHARE_LINK_MISMATCH', () => {
    renderView({
      status: 'error',
      errorCode: 'SHARE_LINK_MISMATCH',
      verifyHash: 'a'.repeat(64),
      verifyResult:
        "Shared verification link mismatch: the link's network and contract ID do not match this deployment. Do not treat this artifact as confirmed.",
    })

    const mismatchBanner = screen
      .getAllByRole('alert')
      .find((el) => el.getAttribute('data-mismatch') === 'true')
    expect(mismatchBanner).toBeDefined()
    expect(mismatchBanner).toHaveClass('verify-error', 'verify-mismatch')
    expect(mismatchBanner).toHaveTextContent(/shared verification link mismatch/i)
    expect(mismatchBanner).toHaveTextContent(/Code: SHARE_LINK_MISMATCH/i)
    expect(
      screen.getByRole('button', { name: /copy shareable verification link/i }),
    ).toBeDisabled()
  })
})
