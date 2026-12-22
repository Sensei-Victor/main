import { Suspense, lazy, useEffect, useMemo, useRef, useState } from "react";
import { Wallet, X } from "lucide-react";
import EvilEye from "./components/EvilEye";
import { LazyFallback } from "./components/LazyFallback";
import { LandingView } from "./views/LandingView";
import { VerifyView } from "./views/VerifyView";
import { useWallet } from "./hooks/useWallet";
import { useEvidence } from "./hooks/useEvidence";
import { useVerification } from "./hooks/useVerification";
import { useLiveRegion, useA11yStage, useSkipLink } from "./hooks/useA11y";
import { useOpenDisputeCount } from "./hooks/useOpenDisputeCount";
import type { IdentityTier } from "./types";
import type { View } from "./types";
import { createProofManifest } from "./proofManifest";
import { CONTRACT_NETWORK_PASSPHRASE } from "./stellar";
import { buildProvenanceRecord } from "./provenance/provenanceModel";
import {
  parseVerificationShareLink,
  type ShareLinkErrorCode,
  type VerificationSharePayload,
} from "./verificationShareLink";
import {
  checkReleaseCompatibility,
  type ReleaseCompatibilityResult,
} from "./releaseCompatibility";
import { appConfig } from "./config";
import "./App.css";

const API_BASE = appConfig.apiBase;
const CONTRACT_ID = appConfig.harpocratesRegistryId;
const RPC_URL = appConfig.stellarRpcUrl;

const StudioView = lazy(() =>
  import("./views/StudioView").then(({ StudioView }) => ({
    default: StudioView,
  })),
);
const BatchVerificationWorkspace = lazy(() =>
  import("./components/BatchVerificationWorkspace").then(
    ({ default: BatchVerificationWorkspace }) => ({
      default: BatchVerificationWorkspace,
    }),
  ),
);

type AppView = View | "batch";

const VIEW_TITLES: Record<AppView, string> = {
  landing: "Harpocrates",
  studio: "Evidence Studio - Harpocrates",
  verify: "Verify evidence - Harpocrates",
  batch: "Batch Workspace - Harpocrates",
};

function methodForTier(tier: IdentityTier) {
  if (tier === "silent") return "register_anonymous_verified";
  if (tier === "seal") return "register_seal";
  return "register_source";
}

function initialView(): AppView {
  const hash = window.location.hash.replace("#", "");
  const view = hash.split("?")[0];
  return view === "studio" || view === "verify" || view === "batch"
    ? view
    : "landing";
}

type InitialShareLinkState = {
  payload: VerificationSharePayload | null;
  error: { code: ShareLinkErrorCode; message: string } | null;
};

function initialShareLinkState(): InitialShareLinkState {
  const parsed = parseVerificationShareLink(window.location.href);
  if (parsed.ok) {
    return { payload: parsed.payload, error: null };
  }
  if (parsed.code === "MISSING_PAYLOAD") {
    return { payload: null, error: null };
  }
  return {
    payload: null,
    error: { code: parsed.code, message: parsed.message },
  };
}

function App() {
  const [initialShare] = useState<InitialShareLinkState>(initialShareLinkState);
  const [currentView, setCurrentView] = useState<AppView>(() =>
    initialShare.payload || initialShare.error ? "verify" : initialView(),
  );
  const currentViewRef = useRef(currentView);
  const sharePayload = initialShare.payload;
  const [shareLinkError, setShareLinkError] = useState<{
    code: ShareLinkErrorCode;
    message: string;
  } | null>(initialShare.error);
  const [isScrolled, setIsScrolled] = useState(false);
  const [releaseCompatibility] = useState<ReleaseCompatibilityResult>(() =>
    checkReleaseCompatibility(),
  );
  const [releaseCompatibilityDismissed, setReleaseCompatibilityDismissed] =
    useState(false);

  useEffect(() => {
    document.title = VIEW_TITLES[currentView];
  }, [currentView]);

  const {
    wallet,
    networkMismatch: walletNetworkMismatch,
    connectWallet,
  } = useWallet();
  const evidence = useEvidence();
  const verification = useVerification();

  useEffect(() => {
    const syncViewFromLocation = () => {
      const nextView = initialView();
      if (nextView === currentViewRef.current) return;

      evidence.cancelProving();
      currentViewRef.current = nextView;
      setCurrentView(nextView);
    };

    window.addEventListener("popstate", syncViewFromLocation);
    window.addEventListener("hashchange", syncViewFromLocation);
    return () => {
      window.removeEventListener("popstate", syncViewFromLocation);
      window.removeEventListener("hashchange", syncViewFromLocation);
    };
  }, [evidence.cancelProving]);

  useEffect(() => {
    if (!sharePayload) return;
    void verification.loadSharedVerification(sharePayload);
  }, [sharePayload, verification.loadSharedVerification]);

  const liveStatus = useLiveRegion();
  const liveAlert = useLiveRegion();
  const { statusLabel } = useA11yStage(evidence.stage);
  const { mainRef, handleSkip } = useSkipLink();

  const prevStageRef = useRef(evidence.stage);
  useEffect(() => {
    if (evidence.stage === prevStageRef.current) return;
    prevStageRef.current = evidence.stage;

    if (evidence.stage === "error") {
      liveAlert.announce(evidence.message);
    } else if (evidence.stage !== "idle") {
      liveStatus.announce(statusLabel);
    }
  }, [evidence.stage, evidence.message, statusLabel, liveAlert, liveStatus]);

  const viewHeadingId =
    currentView === "studio"
      ? "studio-heading"
      : currentView === "verify"
        ? "verify-heading"
        : null;

  useEffect(() => {
    if (!viewHeadingId) return;
    const timer = setTimeout(() => {
      document.getElementById(viewHeadingId)?.focus();
    }, 50);
    return () => clearTimeout(timer);
  }, [viewHeadingId]);

  const openDisputeCount = useOpenDisputeCount({
    proofId: evidence.proof?.proofId ?? null,
    sourceAddress: wallet || undefined,
    contractId: CONTRACT_ID,
  });

  const provenanceRecord = useMemo(() => {
    if (!evidence.proof) return null;

    return buildProvenanceRecord({
      manifest: createProofManifest({
        proofId: evidence.proof.proofId,
        tier: evidence.proof.tier,
        network: CONTRACT_NETWORK_PASSPHRASE,
        contractId: CONTRACT_ID,
        transactionRef: evidence.registration?.hash ?? "",
        videoHash: evidence.proof.videoHash,
        metadataHash: evidence.proof.metadataHash,
        sourceHash: evidence.proof.sourceHash,
        timestamp: evidence.proof.timestamp,
      }),
      chainProof: verification.chainProof,
      rpcUrl: RPC_URL,
      transactionHash: evidence.registration?.hash ?? null,
      method: methodForTier(evidence.proof.tier),
      openDisputeCount,
    });
  }, [
    evidence.proof,
    evidence.registration?.hash,
    verification.chainProof,
    openDisputeCount,
  ]);

  useEffect(() => {
    const updateScrollState = () => setIsScrolled(window.scrollY > 36);
    updateScrollState();
    window.addEventListener("scroll", updateScrollState, { passive: true });
    return () => window.removeEventListener("scroll", updateScrollState);
  }, []);

  function openView(view: AppView) {
    const changed = view !== currentViewRef.current;
    if (changed) {
      evidence.cancelProving();
      currentViewRef.current = view;
      setCurrentView(view);
    }
    const nextHash =
      view === "landing"
        ? window.location.pathname
        : `${window.location.pathname}#${view}`;
    if (changed) {
      window.history.pushState(null, "", nextHash);
    } else if (window.location.pathname + window.location.hash !== nextHash) {
      window.history.replaceState(null, "", nextHash);
    }
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  return (
    <>
      <a href="#main-content" className="skip-link" onClick={handleSkip}>
        Skip to main content
      </a>

      <div
        role="status"
        aria-live="polite"
        aria-atomic="true"
        className="sr-only"
      >
        {liveStatus.message}
      </div>
      <div
        role="alert"
        aria-live="assertive"
        aria-atomic="true"
        className="sr-only"
      >
        {liveAlert.message}
      </div>

      <main className="app-shell" ref={mainRef} id="main-content" tabIndex={-1}>
        <div className="signal-background" aria-hidden="true">
          <EvilEye
            eyeColor="#c8ceff"
            intensity={0.9}
            pupilSize={0.55}
            irisWidth={0.22}
            glowIntensity={0.28}
            scale={0.72}
            noiseScale={0.85}
            pupilFollow={0.7}
            flameSpeed={0.38}
            backgroundColor="#030305"
          />
          <div className="prismatic-veil" />
        </div>

        <nav
          className={isScrolled ? "topbar scrolled" : "topbar"}
          aria-label="Site navigation"
        >
          <button
            className="brand"
            type="button"
            onClick={() => openView("landing")}
            title="Home"
          >
            Harpocrates
          </button>
          <div className="navlinks" role="group" aria-label="Primary">
            <button
              className={currentView === "studio" ? "active" : ""}
              aria-current={currentView === "studio" ? "page" : undefined}
              type="button"
              onClick={() => openView("studio")}
            >
              Evidence
            </button>
            <button
              className={currentView === "verify" ? "active" : ""}
              aria-current={currentView === "verify" ? "page" : undefined}
              type="button"
              onClick={() => openView("verify")}
            >
              Verify
            </button>
            <button
              className={currentView === "batch" ? "active" : ""}
              aria-current={currentView === "batch" ? "page" : undefined}
              type="button"
              onClick={() => openView("batch")}
            >
              Batch Workspace
            </button>
          </div>
          <div className="network-pill">Stellar Testnet</div>
          <button
            className={`icon-button${walletNetworkMismatch ? " wallet-mismatch" : ""}`}
            type="button"
            onClick={() => void connectWallet().catch(() => {})}
            title={
              walletNetworkMismatch
                ? "Wallet network mismatch — click to reconnect"
                : "Connect wallet"
            }
            aria-describedby={
              walletNetworkMismatch ? "navbar-network-mismatch" : undefined
            }
          >
            <Wallet size={18} aria-hidden="true" />
            <span>
              {wallet
                ? `${wallet.slice(0, 5)}...${wallet.slice(-4)}`
                : "Connect"}
            </span>
          </button>
        </nav>

        {walletNetworkMismatch ? (
          <div
            id="navbar-network-mismatch"
            className="network-mismatch-banner network-mismatch-banner--global"
            role="alert"
            aria-live="assertive"
            aria-atomic="true"
          >
            <span className="network-mismatch-icon" aria-hidden="true">
              ⚠
            </span>
            <span>{walletNetworkMismatch}</span>
          </div>
        ) : null}

        {shareLinkError ? (
          <div
            id="share-link-error-banner"
            className="network-mismatch-banner network-mismatch-banner--global share-link-error-banner"
            role="alert"
            aria-live="assertive"
            aria-atomic="true"
            data-error-code={shareLinkError.code}
          >
            <span className="network-mismatch-icon" aria-hidden="true">
              ⚠
            </span>
            <span>
              <strong>Invalid verification link:</strong>{" "}
              {shareLinkError.message} (<code>{shareLinkError.code}</code>)
            </span>
            <button
              type="button"
              className="release-compatibility-banner__dismiss"
              onClick={() => setShareLinkError(null)}
              aria-label="Dismiss verification link error"
            >
              <X size={16} aria-hidden="true" />
            </button>
          </div>
        ) : null}

        {!releaseCompatibility.compatible && !releaseCompatibilityDismissed ? (
          <div
            id="release-compatibility-banner"
            className="network-mismatch-banner network-mismatch-banner--global release-compatibility-banner"
            role="alert"
            aria-live="assertive"
            aria-atomic="true"
            aria-label="Incompatible release configuration"
          >
            <span className="network-mismatch-icon" aria-hidden="true">
              ⚠
            </span>
            <div className="release-compatibility-banner__content">
              <strong>Incompatible Release Configuration:</strong> Expected
              release <code>{releaseCompatibility.expectedReleaseId}</code> on
              network <code>{releaseCompatibility.expectedNetwork}</code>, but
              configured with release{" "}
              <code>{releaseCompatibility.configuredReleaseId}</code> on network{" "}
              <code>{releaseCompatibility.configuredNetwork}</code>.
            </div>
            <button
              type="button"
              className="release-compatibility-banner__dismiss"
              onClick={() => setReleaseCompatibilityDismissed(true)}
              aria-label="Dismiss compatibility banner"
            >
              <X size={16} aria-hidden="true" />
            </button>
          </div>
        ) : null}

        {currentView === "landing" ? (
          <LandingView
            onOpenStudio={() => openView("studio")}
            onOpenVerify={() => openView("verify")}
          />
        ) : null}

        {currentView === "studio" ? (
          <Suspense fallback={<LazyFallback label="Studio" />}>
            <StudioView
              wallet={wallet}
              evidence={evidence}
              verification={verification}
              provenanceRecord={provenanceRecord}
            />
          </Suspense>
        ) : null}

        {currentView === "verify" ? (
          <VerifyView
            wallet={wallet}
            networkMismatch={walletNetworkMismatch}
            verification={verification}
            provenanceRecord={provenanceRecord}
          />
        ) : null}

        {currentView === "batch" ? (
          <section className="workspace app-page verify-page" id="batch">
            <Suspense fallback={<LazyFallback label="Batch workspace" />}>
              <BatchVerificationWorkspace
                apiBase={API_BASE}
                contractId={CONTRACT_ID}
                wallet={wallet || undefined}
              />
            </Suspense>
          </section>
        ) : null}
      </main>
    </>
  );
}

export default App;
