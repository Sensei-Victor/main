import { useEffect, useMemo, useRef, useState } from 'react'
import { BadgeCheck, CheckCircle2, Loader2, RefreshCw, RotateCcw, Trash2, Upload, XCircle } from 'lucide-react'
import type { UseEvidenceReturn } from '../hooks/useEvidence'
import { EVIDENCE_REPLACED_MESSAGE, TIERS } from '../hooks/useEvidence'
import type { UseVerificationReturn } from '../hooks/useVerification'
import { ChainProofPanel } from '../components/ChainProofPanel'
import { EventList } from '../components/EventList'
import { PauseBanner } from '../components/PauseBanner'
import { ShareVerificationLink } from '../components/ShareVerificationLink'
import { VerifierSetStatusPanel } from '../components/VerifierSetStatusPanel'
import { shortHash } from '../utils'
import { useA11yStage, useStageFocus } from '../hooks/useA11y'
import { useRegistrationPause } from '../hooks/useRegistrationPause'
import ProvenanceCard from '../provenance/ProvenanceCard'
import type { ProvenanceRecord } from '../provenance/provenanceModel'
import { RedactionPreview } from '../components/RedactionPreview'
import { ProofPreparationPreview } from '../components/ProofPreparationPreview'
import { ExportPrivacySummary } from '../components/ExportPrivacySummary'
import { buildExportPrivacySummary } from '../exportPrivacySummary'
import {
  CONTRACT_NETWORK_PASSPHRASE,
  DELEGATION_SCOPE_REGISTER_SEAL,
  DELEGATION_SCOPE_REGISTER_SOURCE,
  getDelegation,
  isDelegationActive,
} from '../stellar'
import type { VerificationShareLinkInput } from '../verificationShareLink'
import {
  RECOVERY_CATEGORY_LABELS,
  RECOVERY_CATEGORY_DESCRIPTIONS,
  type InterruptedUploadSession,
} from '../interruptedUpload'

const CONTRACT_ID = import.meta.env.VITE_HARPOCRATES_REGISTRY_ID ?? ''
const STELLAR_STRKEY = /^[GC][A-Z2-7]{55}$/

// ---------------------------------------------------------------------------
// RecoveryBanner – persists interrupted-upload choices across navigation
// ---------------------------------------------------------------------------

type RecoveryBannerProps = {
  session: InterruptedUploadSession
  onResume: () => void
  onDiscard: () => void
}

/**
 * Shown when the user returns to the studio after an interrupted upload.
 * The banner survives navigation because useEvidence lives in App, not in
 * StudioView — the hook's state is never torn down when the view unmounts.
 *
 * Recovery choices:
 *   resumable      → Resume + Discard buttons
 *   source-changed → Discard only (auto-retry would use the wrong source hash)
 *   expired        → Start over only (timestamp would be too old)
 *   unrecoverable  → Start over only (server rejected the payload)
 */
function RecoveryBanner({ session, onResume, onDiscard }: RecoveryBannerProps) {
  if (session.category === 'none') return null

  const label = RECOVERY_CATEGORY_LABELS[session.category]
  const description = RECOVERY_CATEGORY_DESCRIPTIONS[session.category]
  const isResumable = session.category === 'resumable'

  return (
    <div
      className="recovery-banner"
      role="region"
      aria-label="Interrupted upload recovery"
      aria-live="polite"
      aria-atomic="true"
    >
      <div className="recovery-banner__content">
        <strong className="recovery-banner__heading">{label}</strong>
        {session.fileName ? (
          <span className="recovery-banner__filename" aria-label={`File: ${session.fileName}`}>
            {session.fileName}
          </span>
        ) : null}
        <p className="recovery-banner__description">{description}</p>
      </div>
      <div className="recovery-banner__actions" role="group" aria-label="Recovery actions">
        {isResumable ? (
          <button
            type="button"
            className="recovery-banner__resume"
            onClick={onResume}
            aria-label={`Resume upload${session.fileName ? ` of ${session.fileName}` : ''}`}
          >
            <RefreshCw size={14} aria-hidden="true" />
            Resume
          </button>
        ) : null}
        <button
          type="button"
          className="recovery-banner__discard"
          onClick={onDiscard}
          aria-label="Discard interrupted session and start over"
        >
          <Trash2 size={14} aria-hidden="true" />
          {isResumable ? 'Discard' : 'Start over'}
        </button>
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// StudioView
// ---------------------------------------------------------------------------

type Props = {
  wallet: string
  evidence: UseEvidenceReturn
  verification: UseVerificationReturn
  provenanceRecord: ProvenanceRecord | null
}

export function StudioView({ wallet, evidence, verification, provenanceRecord }: Props) {
  const {
    selectedTier,
    setSelectedTier,
    selectedTierMeta,
    stage,
    hashProgress,
    file,
    proof,
    processedVideoUrl,
    credentialSeed,
    setCredentialSeed,
    nullifierSeed,
    setNullifierSeed,
    evidenceNotes,
    setEvidenceNotes,
    message,
    proofPreparation,
    acknowledgedSensitiveFields = [],
    acknowledgeSensitiveFields,
    evidenceChangeNotice = null,
    clearEvidenceChangeNotice,
    registration,
    networkMismatch,
    networkMismatchRecovery = null,
    isCancellable,
    admissionState,
    isRejectedUpload = false,
    isInvalidEvidence = false,
    retryUpload = async () => {},
    review,
    reviewInvalidatedReason,
    openReview,
    closeReview,
    handleEvidence,
    retryEvidence,
    registerProof,
    revalidateNetworkMismatch,
    cancelEvidence,
    cancelProving,
    interruptedSession,
    resumeEvidence,
    discardEvidence,
  } = evidence

  const {
    verifyHash,
    verifyResult,
    events,
    chainProof,
    status: verifyStatus,
    verifyEvidence,
    loadEvents,
    clear: clearVerification,
  } = verification

  const [verificationCleared, setVerificationCleared] = useState(false)
  const [verificationClearedNotice, setVerificationClearedNotice] = useState<string | null>(null)
  const [clearedRegistrationHash, setClearedRegistrationHash] = useState<string | null>(null)

  const effectiveVerifyHash = verificationCleared ? '' : verifyHash
  const effectiveVerifyResult = verificationCleared ? '' : verifyResult
  const effectiveChainProof = verificationCleared ? null : chainProof
  const effectiveEvents = verificationCleared ? [] : events
  const effectiveProvenanceRecord =
    verificationCleared && provenanceRecord?.ledger.status !== null ? null : provenanceRecord

  const hasFreshRegistration =
    stage === 'registered' &&
    Boolean(registration?.hash) &&
    registration?.hash !== clearedRegistrationHash

  const stateChangeExplanation = hasFreshRegistration
    ? null
    : (verificationClearedNotice ?? evidenceChangeNotice ?? null)

  const { pause: registrationPause, refresh: refreshRegistrationPause } = useRegistrationPause()
  const { statusLabel, isBusy } = useA11yStage(stage)
  const isProving = stage === 'proving'
  const revocationProofId =
    effectiveEvents.find((event) => event.video_hash === effectiveVerifyHash && event.proof_id)?.proof_id ?? null

  const studioInputRef = useRef<HTMLInputElement | null>(null)
  const stageHeadingRef = useRef<HTMLHeadingElement | null>(null)
  const registerActionRef = useRef<HTMLButtonElement | null>(null)

  const [grantorAddress, setGrantorAddress] = useState('')
  const [delegationStatus, setDelegationStatus] = useState<
    'idle' | 'checking' | 'active' | 'expired' | 'wrong_scope' | 'missing' | 'invalid_address' | 'self_delegation' | 'error'
  >('idle')
  const [delegationExpiry, setDelegationExpiry] = useState<number | null>(null)
  const [delegationError, setDelegationError] = useState<string | null>(null)

  const trimmedGrantor = grantorAddress.trim()
  // Delegation only applies to Tier 2/3; it must be confirmed in the review and stay active until submission.
  const delegatedGrantor = selectedTier !== 'silent' && trimmedGrantor ? trimmedGrantor : undefined
  const delegationBlocked = Boolean(delegatedGrantor) && delegationStatus !== 'active'

  useEffect(() => {
    if (selectedTier === 'silent' || !trimmedGrantor) {
      setDelegationStatus('idle')
      setDelegationExpiry(null)
      setDelegationError(null)
      return
    }

    if (!STELLAR_STRKEY.test(trimmedGrantor)) {
      setDelegationStatus('invalid_address')
      setDelegationExpiry(null)
      setDelegationError('Grantor address must be a valid 56-character Stellar address (starting with G or C).')
      return
    }

    if (wallet && trimmedGrantor.toUpperCase() === wallet.toUpperCase()) {
      setDelegationStatus('self_delegation')
      setDelegationExpiry(null)
      setDelegationError('Grantor cannot be your own wallet address. Use direct registration instead.')
      return
    }

    let isMounted = true
    const requiredScope =
      selectedTier === 'seal'
        ? DELEGATION_SCOPE_REGISTER_SEAL
        : DELEGATION_SCOPE_REGISTER_SOURCE

    setDelegationStatus('checking')
    setDelegationError(null)

    async function checkDelegation() {
      try {
        const [active, record] = await Promise.all([
          isDelegationActive(CONTRACT_ID, trimmedGrantor, wallet, requiredScope),
          getDelegation(CONTRACT_ID, trimmedGrantor, wallet),
        ])

        if (!isMounted) return

        if (!record) {
          setDelegationStatus('missing')
          setDelegationExpiry(null)
          return
        }

        setDelegationExpiry(record.expiresAt)

        if (active) {
          setDelegationStatus('active')
        } else {
          const nowSeconds = Math.floor(Date.now() / 1000)
          if (record.expiresAt <= nowSeconds) {
            setDelegationStatus('expired')
          } else if ((record.scope & requiredScope) !== requiredScope) {
            setDelegationStatus('wrong_scope')
          } else {
            setDelegationStatus('missing')
          }
        }
      } catch (err) {
        if (!isMounted) return
        setDelegationStatus('error')
        setDelegationError(err instanceof Error ? err.message : 'Error checking delegation.')
      }
    }

    void checkDelegation()

    return () => {
      isMounted = false
    }
  }, [trimmedGrantor, wallet, selectedTier])

  useStageFocus(stage, stageHeadingRef, registerActionRef)

  function handleStudioFileChange(nextFile: File | null) {
    if (!nextFile) return

    const hadVerificationState = Boolean(
      !verificationCleared &&
        (verifyHash || verifyResult || chainProof || events.length > 0 || verifyStatus !== 'idle'),
    )
    const hadPriorEvidence = Boolean(file || proof || registration)

    if (hadVerificationState) {
      clearVerification()
      setVerificationCleared(true)
      setClearedRegistrationHash(registration?.hash ?? null)
      setVerificationClearedNotice(EVIDENCE_REPLACED_MESSAGE)
    } else if (hadPriorEvidence) {
      setClearedRegistrationHash(registration?.hash ?? null)
      setVerificationClearedNotice(EVIDENCE_REPLACED_MESSAGE)
    } else {
      setClearedRegistrationHash(null)
      setVerificationClearedNotice(null)
    }

    void handleEvidence(nextFile)
  }

  function handleQuickVerifyChange(nextFile: File | null) {
    if (nextFile) {
      setVerificationCleared(false)
      setClearedRegistrationHash(null)
      setVerificationClearedNotice(null)
      clearEvidenceChangeNotice?.()
    }
    void verifyEvidence(nextFile, wallet || undefined)
  }

  const shareLinkInput = useMemo((): VerificationShareLinkInput | null => {
    if (!proof?.videoHash || !proof.proofId || !proof.metadataHash || !CONTRACT_ID) return null
    return {
      videoHash: proof.videoHash,
      proofId: proof.proofId,
      metadataHash: proof.metadataHash,
      network: CONTRACT_NETWORK_PASSPHRASE,
      contractId: CONTRACT_ID,
      transactionRef: registration?.hash || undefined,
      tier: proof.tier,
    }
  }, [proof, registration?.hash])

  const exportPrivacySummary = useMemo(
    () =>
      buildExportPrivacySummary({
        proof,
        wallet,
        acknowledgedSensitiveKeys: acknowledgedSensitiveFields,
      }),
    [proof, wallet, acknowledgedSensitiveFields],
  )
  const canExportArtifact =
    exportPrivacySummary.ok && !exportPrivacySummary.requiresAcknowledgement

  return (
    <section className="workspace app-page" id="studio" aria-busy={isBusy || undefined} aria-label="Evidence Studio workspace">
      <div className="studio">
        <header className="page-header">
          <h2 id="studio-heading" tabIndex={-1}>Evidence Studio</h2>
          <p id="studio-status" role="status" aria-live="polite" aria-atomic="true">{message}</p>
          <h3
            id="studio-stage-heading"
            ref={stageHeadingRef}
            tabIndex={-1}
            className="sr-only"
            aria-live="polite"
            aria-atomic="true"
          >
            {statusLabel}
          </h3>
        </header>

        {networkMismatchRecovery ? (
          <div
            className="network-mismatch-banner network-mismatch-recovery"
            role="alert"
            aria-label="Guided network mismatch recovery"
          >
            <span className="network-mismatch-icon" aria-hidden="true">⚠</span>
            <div className="network-mismatch-recovery__body">
              <strong className="network-mismatch-recovery__title">
                Network mismatch — switch wallet network to resume
              </strong>
              <p className="network-mismatch-recovery__reason">{networkMismatchRecovery.reason}</p>
              <dl className="network-mismatch-recovery__details">
                <div>
                  <dt>Required network</dt>
                  <dd>{networkMismatchRecovery.requiredNetwork}</dd>
                </div>
                <div>
                  <dt>Current wallet network</dt>
                  <dd>{networkMismatchRecovery.currentWalletNetwork}</dd>
                </div>
              </dl>
              <ol className="network-mismatch-recovery__steps">
                <li>{networkMismatchRecovery.remediation}</li>
                <li>
                  Run fresh validation of your wallet network and selected evidence intent before
                  resuming registration.
                </li>
              </ol>
              {networkMismatchRecovery.validationError ? (
                <p className="network-mismatch-recovery__error">
                  {networkMismatchRecovery.validationError}
                </p>
              ) : null}
              <div className="network-mismatch-recovery__actions">
                <button
                  type="button"
                  className="secondary-action network-mismatch-recovery__action"
                  disabled={
                    networkMismatchRecovery.isValidating || isBusy || !revalidateNetworkMismatch
                  }
                  aria-busy={networkMismatchRecovery.isValidating || undefined}
                  onClick={() => {
                    if (revalidateNetworkMismatch) {
                      void revalidateNetworkMismatch(wallet)
                    }
                  }}
                >
                  {networkMismatchRecovery.isValidating
                    ? 'Validating network...'
                    : 'Re-validate & resume'}
                </button>
              </div>
            </div>
          </div>
        ) : networkMismatch ? (
          <div className="network-mismatch-banner" role="alert">
            <span className="network-mismatch-icon" aria-hidden="true">⚠</span>
            <span>{networkMismatch}</span>
          </div>
        ) : null}

        {stateChangeExplanation ? (
          <div
            className="studio-state-notice"
            role="status"
            aria-live="polite"
            aria-atomic="true"
            data-testid="studio-evidence-change-notice"
          >
            <p>{stateChangeExplanation}</p>
          </div>
        ) : null}

        {isRejectedUpload && admissionState ? (
          <div className="admission-queue-banner" role="alert" data-testid="admission-queue-banner">
            <div className="admission-queue-header">
              <span className="admission-queue-icon" aria-hidden="true">⏳</span>
              <strong data-testid="admission-queue-title">
                Upload Queue & Admission State: Rejected ({admissionState.reason ? admissionState.reason.replace('_', ' ') : 'Capacity Limit'})
              </strong>
            </div>
            <p className="admission-queue-message" data-testid="admission-queue-message">{admissionState.message}</p>
            {admissionState.retryAfter != null ? (
              <p className="admission-queue-retry-hint" data-testid="admission-queue-retry-hint">
                Estimated queue wait: <strong>{admissionState.retryAfter}s</strong>.
              </p>
            ) : null}
            {admissionState.retryable ? (
              <button
                type="button"
                className="retry-upload-btn hero-secondary"
                onClick={() => void retryUpload()}
                aria-label="Retry upload"
                data-testid="retry-upload-btn"
              >
                Retry Upload
              </button>
            ) : null}
          </div>
        ) : null}

        {isInvalidEvidence ? (
          <div className="invalid-evidence-banner" role="alert" data-testid="invalid-evidence-banner">
            <div className="invalid-evidence-header">
              <span className="invalid-evidence-icon" aria-hidden="true">⚠</span>
              <strong>Invalid Evidence Payload</strong>
            </div>
            <p className="invalid-evidence-message" data-testid="invalid-evidence-message">{message}</p>
          </div>
        ) : null}

        {/* Recovery banner — visible whenever the user returns to the studio
            after an interrupted, cancelled, or failed upload.  It survives
            navigation because useEvidence state lives in App. */}
        <RecoveryBanner
          session={interruptedSession}
          onResume={() => void resumeEvidence()}
          onDiscard={discardEvidence}
        />

        <PauseBanner
          paused={registrationPause.paused}
          expiresAt={registrationPause.expiresAt}
          onRefresh={refreshRegistrationPause}
        />

        {/* Dropzone — keyboard: Tab focuses the label, Enter/Space opens the file picker */}
        <label
          className="dropzone"
          role="button"
          tabIndex={0}
          aria-label={file ? `Evidence file: ${file.name}. Press Enter or Space to choose a different file` : 'Drop or choose a video file. Press Enter or Space to open file picker'}
          aria-disabled={isBusy}
          htmlFor="studio-evidence-input"
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault()
              if (!isBusy) studioInputRef.current?.click()
            }
          }}
        >
          <Upload size={20} aria-hidden="true" />
          <span aria-hidden="true">{file ? file.name : 'Drop or choose a video file'}</span>
        </label>
        <input
          ref={studioInputRef}
          id="studio-evidence-input"
          type="file"
          accept="video/*"
          tabIndex={-1}
          aria-hidden="true"
          onChange={(event) => handleStudioFileChange(event.target.files?.[0] ?? null)}
        />

        {stage === 'hashing' && hashProgress ? (
          <div className="hash-progress">
            <div className="hash-progress-row">
              <Loader2 size={14} className="spin" aria-hidden="true" />
              <span>
                Hashing {hashProgress.percentage}% ({hashProgress.processedBytes.toLocaleString()} /{' '}
                {hashProgress.totalBytes.toLocaleString()} bytes)
              </span>
            </div>
            <progress
              value={hashProgress.processedBytes}
              max={Math.max(hashProgress.totalBytes, 1)}
              aria-label="File hashing progress"
            />
          </div>
        ) : null}

        <div className="tier-tabs" role="group" aria-label="Identity tier">
          {TIERS.map((tier) => {
            const Icon = tier.icon
            return (
              <button
                className={tier.id === selectedTier ? 'tier-tab active' : 'tier-tab'}
                aria-pressed={tier.id === selectedTier}
                key={tier.id}
                type="button"
                onClick={() => setSelectedTier(tier.id)}
              >
                <Icon size={14} aria-hidden="true" />
                {tier.title}
              </button>
            )
          })}
        </div>

        {selectedTier === 'silent' ? (
          <div className="secret-grid">
            <label>
              <span>Credential Seed</span>
              <input
                type="password"
                value={credentialSeed}
                onChange={(event) => setCredentialSeed(event.target.value)}
                autoComplete="off"
              />
            </label>
            <label>
              <span>Nullifier Seed</span>
              <input
                type="password"
                value={nullifierSeed}
                onChange={(event) => setNullifierSeed(event.target.value)}
                autoComplete="off"
              />
            </label>
          </div>
        ) : (
          <div className="delegation-box" style={{ margin: '0 0 20px', padding: '14px', border: '1px solid rgba(255, 255, 255, 0.08)', borderRadius: '8px', background: 'rgba(255, 255, 255, 0.02)' }}>
            <label style={{ display: 'grid', gap: '7px' }}>
              <span style={{ color: 'rgba(255, 255, 255, 0.6)', fontFamily: 'var(--mono)', fontSize: '11px', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Grantor Address (Optional – Delegated Registration)
              </span>
              <input
                type="text"
                placeholder="G... or C... (leave empty for direct registration)"
                value={grantorAddress}
                onChange={(e) => {
                  setGrantorAddress(e.target.value)
                  // The open review was confirmed for the previous grantor.
                  if (review) closeReview()
                }}
                style={{
                  width: '100%',
                  minHeight: '38px',
                  padding: '0 12px',
                  border: '1px solid rgba(255, 255, 255, 0.1)',
                  borderRadius: '6px',
                  color: 'var(--text-primary)',
                  background: 'rgba(18, 18, 20, 0.7)',
                  fontFamily: 'var(--mono)',
                  fontSize: '12px',
                  outline: 'none',
                }}
              />
            </label>
            {trimmedGrantor ? (
              <div style={{ marginTop: '10px', fontSize: '12px', lineHeight: 1.5 }}>
                <p style={{ margin: '0 0 6px', color: 'rgba(255, 255, 255, 0.7)' }}>
                  Attribution: The registered proof will be attributed to grantor{' '}
                  <strong style={{ color: 'var(--text-primary)', wordBreak: 'break-all' }}>{trimmedGrantor}</strong>.
                  Your wallet acts as the authorized delegate.
                </p>
                {delegationStatus === 'checking' ? (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', color: 'rgba(255, 255, 255, 0.5)' }}>
                    <Loader2 size={12} className="spin" aria-hidden="true" />
                    <span>Checking delegation status...</span>
                  </div>
                ) : null}
                {delegationStatus === 'active' ? (
                  <p role="status" style={{ margin: 0, color: '#4ade80' }}>
                    Active delegation verified. Expiry: {delegationExpiry ? new Date(delegationExpiry * 1000).toISOString() : 'Never'}
                  </p>
                ) : null}
                {delegationStatus === 'expired' ? (
                  <p role="alert" style={{ margin: 0, color: '#f87171' }}>
                    Delegation has expired ({delegationExpiry ? new Date(delegationExpiry * 1000).toISOString() : 'Expired'}). Submission blocked.
                  </p>
                ) : null}
                {delegationStatus === 'wrong_scope' ? (
                  <p role="alert" style={{ margin: 0, color: '#f87171' }}>
                    Delegation does not grant permission for {selectedTier === 'seal' ? 'Public Seal' : 'Consistent Source'} registration.
                  </p>
                ) : null}
                {delegationStatus === 'missing' ? (
                  <p role="alert" style={{ margin: 0, color: '#f87171' }}>
                    No delegation grant found from this grantor to your wallet.
                  </p>
                ) : null}
                {delegationStatus === 'invalid_address' ? (
                  <p role="alert" style={{ margin: 0, color: '#f87171' }}>
                    Grantor address must be a valid 56-character Stellar address (starting with G or C).
                  </p>
                ) : null}
                {delegationStatus === 'self_delegation' ? (
                  <p role="alert" style={{ margin: 0, color: '#f87171' }}>
                    Grantor cannot be your own wallet address. Use direct registration instead.
                  </p>
                ) : null}
                {delegationStatus === 'error' ? (
                  <p role="alert" style={{ margin: 0, color: '#f87171' }}>
                    {delegationError || 'Could not verify delegation with the registry.'}
                  </p>
                ) : null}
              </div>
            ) : null}
          </div>
        )}

        {stage === 'error' ? (
          <div className="verify-actions" role="group" aria-label="Evidence studio error actions">
            <button
              type="button"
              className="hero-secondary retry-action-btn"
              onClick={() => void retryEvidence()}
              aria-label="Retry evidence processing"
            >
              <RotateCcw size={14} aria-hidden="true" />
              Retry evidence processing
            </button>
          </div>
        ) : null}

        {isCancellable ? (
          <div className="verify-actions" role="group" aria-label="Evidence studio actions">
            <button
              type="button"
              className="hero-secondary verify-action-btn"
              onClick={cancelEvidence}
              aria-label={stage === 'proving' ? 'Cancel proof generation' : 'Cancel upload'}
            >
              <XCircle size={14} aria-hidden="true" />
              {stage === 'proving' ? 'Cancel proof' : 'Cancel upload'}
            </button>
          </div>
        ) : null}

        <div className="evidence-notes-panel">
          <label htmlFor="evidence-notes">
            <span>Evidence Notes</span>
            <textarea
              id="evidence-notes"
              aria-label="Evidence notes"
              placeholder="Enter notes or context for this evidence…"
              value={evidenceNotes}
              onChange={(event) => setEvidenceNotes(event.target.value)}
              rows={3}
            />
          </label>
        </div>

        <dl className="data-list" aria-label="Evidence data">
          <div>
            <dt>Admission State</dt>
            <dd data-testid="admission-state-value">
              {admissionState
                ? `${admissionState.status.toUpperCase()}${admissionState.reason ? ` (${admissionState.reason})` : ''}`
                : proof
                  ? 'ADMITTED'
                  : 'IDLE'}
            </dd>
          </div>
          <div>
            <dt>Source Hash</dt>
            <dd>{shortHash(proof?.sourceHash ?? '')}</dd>
          </div>
          <div>
            <dt>Video Hash</dt>
            <dd>{shortHash(proof?.videoHash ?? '')}</dd>
          </div>
          <div>
            <dt>Metadata Hash</dt>
            <dd>{shortHash(proof?.metadataHash ?? '')}</dd>
          </div>
          <div>
            <dt>Proof ID</dt>
            <dd>{shortHash(proof?.proofId ?? '')}</dd>
          </div>
          <div>
            <dt>Tier</dt>
            <dd>{selectedTierMeta.title}</dd>
          </div>
          {trimmedGrantor && selectedTier !== 'silent' ? (
            <div>
              <dt>Grantor</dt>
              <dd title={trimmedGrantor}>{shortHash(trimmedGrantor)}</dd>
            </div>
          ) : null}
          <div>
            <dt>Nullifier</dt>
            <dd>{shortHash(proof?.silentWitness?.nullifier ?? '')}</dd>
          </div>
          <div>
            <dt>Credential Root</dt>
            <dd>{shortHash(proof?.silentWitness?.credentialRoot ?? '')}</dd>
          </div>
          <div>
            <dt>Stellar Tx</dt>
            <dd>{shortHash(registration?.hash ?? '')}</dd>
          </div>
          <div>
            <dt>Tx Status</dt>
            <dd>{registration?.status ?? 'Not submitted'}</dd>
          </div>
          {proof?.evidenceNotes ? (
            <div>
              <dt>Evidence Notes</dt>
              <dd>{proof.evidenceNotes}</dd>
            </div>
          ) : null}
        </dl>

        {selectedTier === 'silent' && proof ? (
          <ProofPreparationPreview preparation={proofPreparation} />
        ) : null}

        <RedactionPreview
          proof={proof}
          secrets={{
            credentialSeed: credentialSeed || undefined,
            nullifierSeed: nullifierSeed || undefined,
            mediaObjectUrl: processedVideoUrl || undefined,
          }}
        />

        {proof ? (
          <ExportPrivacySummary
            summary={exportPrivacySummary}
            onAcknowledgeSensitiveFields={acknowledgeSensitiveFields}
          />
        ) : null}

        {processedVideoUrl ? (
          canExportArtifact ? (
            <a
              className="download-link"
              href={processedVideoUrl}
              download={proof?.fileName ?? 'harpocrates-evidence.mp4'}
              aria-label={`Download ${proof?.fileName ?? 'evidence video'}`}
            >
              Download embedded evidence video
            </a>
          ) : (
            <button
              type="button"
              className="download-link download-link--blocked"
              disabled
              aria-disabled="true"
              aria-label={`Download ${proof?.fileName ?? 'evidence video'} (acknowledge newly exposed sensitive fields first)`}
            >
              Download embedded evidence video
            </button>
          )
        ) : null}

        {reviewInvalidatedReason ? (
          <div className="review-invalidated-banner" role="alert">
            <span>{reviewInvalidatedReason}</span>
          </div>
        ) : null}

        {review ? (
          <section
            className="evidence-review"
            role="region"
            aria-label="Evidence processing review"
          >
            <header className="evidence-review__header">
              <BadgeCheck size={16} aria-hidden="true" />
              <h3>Evidence Processing Review</h3>
            </header>
            <p className="evidence-review__summary">
              Confirm the identity tier, statement digest, and target network before submitting to Stellar.
            </p>
            <dl className="evidence-review__list" aria-label="Registration review details">
              <div className="evidence-review__row">
                <dt className="evidence-review__label">Identity Tier</dt>
                <dd className="evidence-review__value">
                  {review.tierTitle} ({review.tierLabel})
                </dd>
              </div>
              <div className="evidence-review__row">
                <dt className="evidence-review__label">Statement Digest</dt>
                <dd className="evidence-review__value">
                  <code data-testid="review-statement-digest">{review.statementDigest}</code>
                </dd>
              </div>
              <div className="evidence-review__row">
                <dt className="evidence-review__label">Network</dt>
                <dd className="evidence-review__value">
                  <span>{review.networkName}</span>{' '}
                  <code>{review.networkPassphrase}</code>
                </dd>
              </div>
              <div className="evidence-review__row">
                <dt className="evidence-review__label">Video Hash</dt>
                <dd className="evidence-review__value">
                  <code>{shortHash(review.videoHash)}</code>
                </dd>
              </div>
              <div className="evidence-review__row">
                <dt className="evidence-review__label">Metadata Hash</dt>
                <dd className="evidence-review__value">
                  <code>{shortHash(review.metadataHash)}</code>
                </dd>
              </div>
              <div className="evidence-review__row">
                <dt className="evidence-review__label">Proof ID</dt>
                <dd className="evidence-review__value">
                  <code>{shortHash(review.proofId)}</code>
                </dd>
              </div>
              <div className="evidence-review__row">
                <dt className="evidence-review__label">Registration</dt>
                <dd className="evidence-review__value" data-testid="review-registration-mode">
                  {review.grantor ? 'Delegated' : 'Direct'}
                </dd>
              </div>
              {review.grantor ? (
                <>
                  <div className="evidence-review__row">
                    <dt className="evidence-review__label">On behalf of (grantor)</dt>
                    <dd className="evidence-review__value">
                      <code data-testid="review-grantor">{review.grantor}</code>
                    </dd>
                  </div>
                  <div className="evidence-review__row">
                    <dt className="evidence-review__label">Delegate wallet</dt>
                    <dd className="evidence-review__value">
                      <code>{wallet || 'Not connected'}</code>
                    </dd>
                  </div>
                </>
              ) : null}
            </dl>
            <p className="evidence-review__footnote muted">
              Private seeds, witness proofs, and raw media remain local to this browser.
            </p>
            <div className="action-row" style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
              <button
                ref={registerActionRef}
                className="primary-action"
                type="button"
                disabled={
                  !proof ||
                  !!networkMismatch ||
                  !!networkMismatchRecovery ||
                  isBusy ||
                  delegationBlocked ||
                  (review.grantor ?? undefined) !== delegatedGrantor
                }
                aria-busy={isBusy || undefined}
                onClick={() => void registerProof(wallet, review.grantor ?? undefined)}
              >
                {isBusy ? (
                  <Loader2 className="spin" size={18} aria-hidden="true" />
                ) : (
                  <BadgeCheck size={18} aria-hidden="true" />
                )}
                {review.grantor ? 'Confirm & register proof (delegated)' : 'Confirm & register proof'}
              </button>
              <button
                className="secondary-action"
                type="button"
                disabled={isBusy}
                onClick={closeReview}
              >
                Back
              </button>
            </div>
          </section>
        ) : (
          <div className="action-row" style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
            <button
              ref={registerActionRef}
              className="primary-action"
              type="button"
              disabled={!proof || !!networkMismatch || !!networkMismatchRecovery || isBusy || delegationBlocked}
              aria-busy={isBusy || undefined}
              onClick={() => void openReview(delegatedGrantor)}
            >
              {isBusy ? (
                <Loader2 className="spin" size={18} aria-hidden="true" />
              ) : (
                <BadgeCheck size={18} aria-hidden="true" />
              )}
              Review before registering
            </button>

            {isProving ? (
              <button
                className="secondary-action"
                type="button"
                onClick={() => cancelProving()}
                aria-label="Cancel proving"
              >
                <XCircle size={18} aria-hidden="true" />
                Cancel proving
              </button>
            ) : null}
          </div>
        )}

        <ShareVerificationLink input={shareLinkInput} />
      </div>

      <aside className="side-rail">
        <div className="rail-block">
          <h3>{selectedTierMeta.title}</h3>
          <p>{selectedTierMeta.description}</p>
        </div>

        <div className="rail-block">
          <h3>Quick Verify</h3>
          <label className="verify-input">
            <input
              type="file"
              accept="video/*"
              onChange={(event) => handleQuickVerifyChange(event.target.files?.[0] ?? null)}
            />
            <span>Choose received video</span>
          </label>
          <div className="verify-result">
            {effectiveVerifyResult && verifyStatus === 'success' ? (
              <CheckCircle2 size={14} aria-hidden="true" />
            ) : null}
            <p>{effectiveVerifyResult || 'No verification run yet.'}</p>
          </div>
          <code>{shortHash(effectiveVerifyHash)}</code>
        </div>

        <div className="rail-block">
          <h3>Chain Registry</h3>
          <ChainProofPanel
            chainProof={effectiveChainProof}
            proofId={revocationProofId}
            sourceAddress={wallet || undefined}
          />
          <h4 style={{ marginTop: '1rem', fontSize: '0.8rem', color: 'var(--text-muted)' }}>Verifier Set Status</h4>
          <VerifierSetStatusPanel />
          {effectiveProvenanceRecord ? <ProvenanceCard provenance={effectiveProvenanceRecord} /> : null}
        </div>

        <div className="rail-block">
          <h3>Events</h3>
          <EventList events={effectiveEvents} onRefresh={() => void loadEvents()} />
        </div>
      </aside>
    </section>
  )
}
