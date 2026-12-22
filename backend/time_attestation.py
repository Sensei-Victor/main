"""
Time attestation envelope for Harpocrates evidence protocol.

Implements versioned time-attestation envelopes supporting:
- Claimed capture time (from device/user)
- Observed registration time (backend timestamp)
- Independent anchors: Stellar ledger timestamps and RFC 3161 TSA tokens

Designed to prevent backdating, detect digest substitution, and provide
graduated trust levels without breaking privacy guarantees.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any, Literal
from datetime import datetime, timezone
from urllib.parse import urlsplit

try:
    from rfc3161_chain import (
        TrustStore,
        validate_rfc3161_certificate_chain,
        trust_store_from_b64_roots,
    )
except ImportError:  # pragma: no cover - package layout / optional path
    TrustStore = None  # type: ignore[misc, assignment]
    validate_rfc3161_certificate_chain = None  # type: ignore[misc, assignment]
    trust_store_from_b64_roots = None  # type: ignore[misc, assignment]

# ── Constants ──────────────────────────────────────────────────────────────


PROFILE_ID = "harpocrates-time-attestation/v1"
SUPPORTED_VERSIONS = {1}

# Extension keys understood by this implementation. Any extension key that is
# marked critical (prefixed with "!") but not listed here MUST cause rejection.
SUPPORTED_CRITICAL_EXTENSIONS: frozenset[str] = frozenset()
CRITICAL_EXTENSION_PREFIX = "!"

# Maximum allowed future drift: 5 minutes (accounts for clock skew)
MAX_FUTURE_DRIFT_SECONDS = 300

# Maximum resource consumption bounds
MAX_TIMESTAMP_TOKEN_SIZE = 10_000  # 10 KB for RFC 3161 token
MAX_ANCHOR_COUNT = 10  # Maximum independent time sources per envelope

# Time source types
TimeSourceType = Literal["claimed", "observed", "stellar_ledger", "rfc3161_tsa"]

# Verification status
VerificationStatus = Literal["valid", "invalid", "unverified", "expired", "untrusted"]

# Time bound semantics for explicit boundary interpretation
TimeBoundType = Literal["inclusive", "exclusive"]

# Canonical parent-child statement binding profile. The parent statement digest
# is bound to the child evidence digest via a domain-separated SHA-256 over the
# canonical JSON of the binding payload.
STATEMENT_BINDING_PROFILE = "harpocrates-statement-binding/v1"
STATEMENT_BINDING_DOMAIN = b"harpocrates/statement-binding/v1\x00"


# ── Data model ─────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class ClaimedTime:
    """Time claimed by the capture device or user."""
    
    unix_ms: int
    source_label: str  # e.g., "device_clock", "manual_entry"
    uncertainty_ms: int = 0  # Clock uncertainty estimate


@dataclass(frozen=True)
class ObservedTime:
    """Time observed by the registration backend."""
    
    unix_ms: int
    source_label: str  # e.g., "backend_ntp_synced", "backend_system_clock"


@dataclass(frozen=True)
class StellarAnchor:
    """Stellar ledger timestamp anchor."""
    
    ledger_sequence: int
    ledger_timestamp: int  # Unix seconds from Stellar ledger
    transaction_hash: str  # 64-char hex
    network_passphrase: str  # e.g., "Test SDF Network ; September 2015"


@dataclass(frozen=True)
class RFC3161Anchor:
    """RFC 3161 timestamp token anchor."""
    
    token_bytes: str  # Base64-encoded DER token
    tsa_url: str
    gen_time: int  # Unix milliseconds from parsed GeneralizedTime
    policy_oid: str | None = None
    cert_fingerprint: str | None = None  # SHA-256 of TSA signing cert
    verification_status: VerificationStatus = "unverified"
    verification_error: str | None = None
    # Optional leaf-first base64 DER TSA certificate chain for offline validation.
    # Absence keeps the historical "unverified" protocol state (lower assurance).
    certificate_chain: list[str] | None = None


@dataclass(frozen=True)
class TimeAttestation:
    """Complete time attestation envelope."""
    
    version: int
    protocol: str
    evidence_digest: str  # 64-char hex SHA-256 of canonical evidence
    
    claimed_time: ClaimedTime | None = None
    observed_time: ObservedTime | None = None
    stellar_anchors: list[StellarAnchor] = field(default_factory=list)
    rfc3161_anchors: list[RFC3161Anchor] = field(default_factory=list)
    # Optional extension fields preserved verbatim across round trips.
    extensions: dict[str, Any] = field(default_factory=dict)
    # Optional canonical parent-child statement binding. When present, the
    # parent statement digest MUST bind to evidence_digest via the canonical
    # binding digest. Absence keeps historical behavior (no binding declared).
    parent_statement_digest: str | None = None
    statement_binding_digest: str | None = None


# ── Encoding ───────────────────────────────────────────────────────────────

def encode_time_attestation(attestation: TimeAttestation) -> dict[str, Any]:
    """Encode a time attestation to canonical JSON-safe dictionary."""
    
    if attestation.version not in SUPPORTED_VERSIONS:
        raise ValueError(f"Unsupported time attestation version: {attestation.version}")
    
    if attestation.protocol != PROFILE_ID:
        raise ValueError(f"Protocol mismatch: expected {PROFILE_ID}, got {attestation.protocol}")
    
    if not _is_valid_hex(attestation.evidence_digest, 64):
        raise ValueError("evidence_digest must be 64-character hex string")
    
    if len(attestation.stellar_anchors) + len(attestation.rfc3161_anchors) > MAX_ANCHOR_COUNT:
        raise ValueError(f"Total anchor count exceeds maximum of {MAX_ANCHOR_COUNT}")
    
    obj: dict[str, Any] = {
        "version": attestation.version,
        "protocol": attestation.protocol,
        "evidenceDigest": attestation.evidence_digest,
    }

    if attestation.parent_statement_digest is not None or attestation.statement_binding_digest is not None:
        obj["statementBinding"] = {
            "parentStatementDigest": attestation.parent_statement_digest,
            "bindingDigest": attestation.statement_binding_digest,
        }
    
    time_bounds: dict[str, TimeBoundType] = {}
    
    if attestation.claimed_time:
        obj["claimedTime"] = {
            "unixMs": attestation.claimed_time.unix_ms,
            "sourceLabel": attestation.claimed_time.source_label,
            "uncertaintyMs": attestation.claimed_time.uncertainty_ms,
        }
        # Claimed time represents a point estimate with uncertainty - bounds are inclusive
        time_bounds["claimedTime"] = "inclusive"
    
    if attestation.observed_time:
        obj["observedTime"] = {
            "unixMs": attestation.observed_time.unix_ms,
            "sourceLabel": attestation.observed_time.source_label,
        }
        # Observed time is a concrete registration timestamp - bounds are inclusive
        time_bounds["observedTime"] = "inclusive"
    
    if attestation.stellar_anchors:
        obj["stellarAnchors"] = [
            {
                "ledgerSequence": anchor.ledger_sequence,
                "ledgerTimestamp": anchor.ledger_timestamp,
                "transactionHash": anchor.transaction_hash,
                "networkPassphrase": anchor.network_passphrase,
            }
            for anchor in attestation.stellar_anchors
        ]
        # Stellar ledger timestamps are inclusive bounds (ledger closed at this time)
        time_bounds["stellarAnchors"] = "inclusive"
    
    if attestation.rfc3161_anchors:
        obj["rfc3161Anchors"] = []
        for anchor in attestation.rfc3161_anchors:
            entry = {
                "tokenBytes": anchor.token_bytes,
                "tsaUrl": anchor.tsa_url,
                "genTime": anchor.gen_time,
                "policyOid": anchor.policy_oid,
                "certFingerprint": anchor.cert_fingerprint,
                "verificationStatus": anchor.verification_status,
                "verificationError": anchor.verification_error,
            }
            if anchor.certificate_chain is not None:
                entry["certificateChain"] = list(anchor.certificate_chain)
            obj["rfc3161Anchors"].append(entry)
        # RFC 3161 generation times are inclusive bounds (token generated at this time)
        time_bounds["rfc3161Anchors"] = "inclusive"
    
    # Add explicit time bounds for cross-API/offline tool normalization
    if time_bounds:
        obj["timeBounds"] = time_bounds
    
    for key, value in attestation.extensions.items():
        obj[key] = value
    
    return obj


def decode_time_attestation(obj: dict[str, Any]) -> TimeAttestation:
    """Decode and validate a time attestation dictionary."""
    
    _validate_time_attestation_obj(obj)
    
    extensions = _extract_extensions(obj)

    parent_statement_digest = None
    statement_binding_digest = None
    if "statementBinding" in obj:
        sb = obj["statementBinding"]
        parent_statement_digest = sb.get("parentStatementDigest")
        statement_binding_digest = sb.get("bindingDigest")
    
    claimed_time = None
    if "claimedTime" in obj:
        ct = obj["claimedTime"]
        claimed_time = ClaimedTime(
            unix_ms=ct["unixMs"],
            source_label=ct["sourceLabel"],
            uncertainty_ms=ct.get("uncertaintyMs", 0),
        )
    
    observed_time = None
    if "observedTime" in obj:
        ot = obj["observedTime"]
        observed_time = ObservedTime(
            unix_ms=ot["unixMs"],
            source_label=ot["sourceLabel"],
        )
    
    stellar_anchors = []
    for anchor_obj in obj.get("stellarAnchors", []):
        stellar_anchors.append(
            StellarAnchor(
                ledger_sequence=anchor_obj["ledgerSequence"],
                ledger_timestamp=anchor_obj["ledgerTimestamp"],
                transaction_hash=anchor_obj["transactionHash"],
                network_passphrase=anchor_obj["networkPassphrase"],
            )
        )
    
    rfc3161_anchors = []
    for anchor_obj in obj.get("rfc3161Anchors", []):
        rfc3161_anchors.append(
            RFC3161Anchor(
                token_bytes=anchor_obj["tokenBytes"],
                tsa_url=anchor_obj["tsaUrl"],
                gen_time=anchor_obj["genTime"],
                policy_oid=anchor_obj.get("policyOid"),
                cert_fingerprint=anchor_obj.get("certFingerprint"),
                verification_status=anchor_obj.get("verificationStatus", "unverified"),
                verification_error=anchor_obj.get("verificationError"),
                certificate_chain=anchor_obj.get("certificateChain"),
            )
        )
    
    return TimeAttestation(
        version=obj["version"],
        protocol=obj["protocol"],
        evidence_digest=obj["evidenceDigest"],
        claimed_time=claimed_time,
        observed_time=observed_time,
        stellar_anchors=stellar_anchors,
        rfc3161_anchors=rfc3161_anchors,
        extensions=extensions,
        parent_statement_digest=parent_statement_digest,
        statement_binding_digest=statement_binding_digest,
    )


def canonical_time_attestation_hash(attestation: TimeAttestation) -> str:
    """Compute the canonical SHA-256 hash of a time attestation."""
    encoded = encode_time_attestation(attestation)
    canonical = _canonical_json(encoded)
    return hashlib.sha256(canonical).hexdigest()


# ── Validation ─────────────────────────────────────────────────────────────

def validate_time_attestation(attestation: TimeAttestation, evidence_digest: str) -> list[str]:
    """
    Validate a time attestation envelope.
    
    Returns a list of validation errors. Empty list means valid.
    """
    errors: list[str] = []
    
    # Verify evidence digest binding
    if attestation.evidence_digest != evidence_digest:
        errors.append(
            f"Evidence digest mismatch: expected {evidence_digest}, "
            f"got {attestation.evidence_digest}"
        )
    
    # Validate canonical parent-child statement binding (fail-closed).
    if attestation.parent_statement_digest is not None or attestation.statement_binding_digest is not None:
        if attestation.parent_statement_digest is None:
            errors.append("Statement binding: parentStatementDigest is required when bindingDigest is present")
        elif not _is_valid_hex(attestation.parent_statement_digest, 64):
            errors.append("Statement binding: parentStatementDigest must be 64-character hex string")
        if attestation.statement_binding_digest is None:
            errors.append("Statement binding: bindingDigest is required when parentStatementDigest is present")
        elif not _is_valid_hex(attestation.statement_binding_digest, 64):
            errors.append("Statement binding: bindingDigest must be 64-character hex string")
        if (
            attestation.parent_statement_digest is not None
            and attestation.statement_binding_digest is not None
            and _is_valid_hex(attestation.parent_statement_digest, 64)
            and _is_valid_hex(attestation.statement_binding_digest, 64)
        ):
            expected_binding = compute_statement_binding_digest(
                attestation.parent_statement_digest,
                attestation.evidence_digest,
            )
            if not hmac.compare_digest(expected_binding, attestation.statement_binding_digest):
                errors.append(
                    "Statement binding: bindingDigest does not match canonical parent-child binding"
                )

    current_time_ms = int(time.time() * 1000)
    
    # Validate claimed time
    if attestation.claimed_time:
        claimed_ms = attestation.claimed_time.unix_ms
        if claimed_ms > current_time_ms + (MAX_FUTURE_DRIFT_SECONDS * 1000):
            errors.append(
                f"Claimed time {claimed_ms} is too far in the future "
                f"(current: {current_time_ms})"
            )
        if claimed_ms < 0:
            errors.append(f"Claimed time {claimed_ms} is negative")
    
    # Validate observed time
    if attestation.observed_time:
        observed_ms = attestation.observed_time.unix_ms
        if observed_ms > current_time_ms + (MAX_FUTURE_DRIFT_SECONDS * 1000):
            errors.append(
                f"Observed time {observed_ms} is too far in the future "
                f"(current: {current_time_ms})"
            )
        if observed_ms < 0:
            errors.append(f"Observed time {observed_ms} is negative")
    
    # Validate Stellar anchors
    for i, anchor in enumerate(attestation.stellar_anchors):
        if not _is_valid_hex(anchor.transaction_hash, 64):
            errors.append(
                f"Stellar anchor {i}: transaction_hash must be 64-char hex"
            )
        if anchor.ledger_sequence < 0:
            errors.append(
                f"Stellar anchor {i}: ledger_sequence must be non-negative"
            )
        if anchor.ledger_timestamp < 0:
            errors.append(
                f"Stellar anchor {i}: ledger_timestamp must be non-negative"
            )
    
    # Validate RFC 3161 anchors
    for i, anchor in enumerate(attestation.rfc3161_anchors):
        if len(anchor.token_bytes) > MAX_TIMESTAMP_TOKEN_SIZE:
            errors.append(
                f"RFC 3161 anchor {i}: token exceeds {MAX_TIMESTAMP_TOKEN_SIZE} bytes"
            )
        if anchor.gen_time < 0:
            errors.append(
                f"RFC 3161 anchor {i}: genTime must be non-negative"
            )
        if anchor.gen_time > current_time_ms + (MAX_FUTURE_DRIFT_SECONDS * 1000):
            errors.append(
                f"RFC 3161 anchor {i}: genTime is too far in the future"
            )
    
    # Validate at least one time source exists
    has_time_source = (
        attestation.claimed_time is not None
        or attestation.observed_time is not None
        or attestation.stellar_anchors
        or attestation.rfc3161_anchors
    )
    if not has_time_source:
        errors.append("At least one time source is required")
    
    return errors


def check_backdating_risk(attestation: TimeAttestation) -> dict[str, Any]:
    """
    Analyze backdating risk based on available time sources.
    
    Returns a risk assessment with:
    - risk_level: "none", "low", "medium", "high"
    - reasons: list of contributing factors
    - recommendations: suggested actions
    """
    risk_level = "none"
    reasons: list[str] = []
    recommendations: list[str] = []
    
    has_independent_anchor = bool(
        attestation.stellar_anchors or attestation.rfc3161_anchors
    )
    
    if not has_independent_anchor:
        risk_level = "medium"
        reasons.append("No independent timestamp anchor (Stellar/RFC 3161)")
        recommendations.append("Add Stellar ledger timestamp from transaction")
    
    if attestation.claimed_time and attestation.observed_time:
        claimed_ms = attestation.claimed_time.unix_ms
        observed_ms = attestation.observed_time.unix_ms
        drift_seconds = abs(claimed_ms - observed_ms) / 1000
        
        if drift_seconds > 86400:  # 1 day
            if risk_level == "none":
                risk_level = "low"
            elif risk_level == "medium":
                risk_level = "high"
            reasons.append(
                f"Large drift between claimed and observed time: "
                f"{drift_seconds:.0f} seconds"
            )
        
        if claimed_ms < observed_ms - 3600000:  # Claimed > 1 hour before observed
            if risk_level in ("none", "low"):
                risk_level = "medium"
            elif risk_level == "medium":
                risk_level = "high"
            reasons.append("Claimed time significantly predates observed time")
    
    if not attestation.observed_time:
        if risk_level == "none":
            risk_level = "low"
        reasons.append("No observed registration time recorded")
    
    if not reasons:
        reasons.append("All time sources align within acceptable bounds")
    
    if not recommendations:
        recommendations.append("Time attestation appears robust")
    
    return {
        "risk_level": risk_level,
        "reasons": reasons,
        "recommendations": recommendations,
    }


# ── Factory functions ──────────────────────────────────────────────────────

def create_time_attestation(
    evidence_digest: str,
    claimed_time_ms: int | None = None,
    claimed_source_label: str = "device_clock",
    uncertainty_ms: int = 0,
) -> TimeAttestation:
    """
    Create a new time attestation with observed time.
    
    Automatically captures the current backend time as observed_time.
    Stellar and RFC 3161 anchors should be added separately after
    transaction confirmation or TSA response.
    """
    if not _is_valid_hex(evidence_digest, 64):
        raise ValueError("evidence_digest must be 64-character hex string")
    
    observed_ms = int(time.time() * 1000)
    
    claimed_time = None
    if claimed_time_ms is not None:
        claimed_time = ClaimedTime(
            unix_ms=claimed_time_ms,
            source_label=claimed_source_label,
            uncertainty_ms=uncertainty_ms,
        )
    
    observed_time = ObservedTime(
        unix_ms=observed_ms,
        source_label="backend_system_clock",
    )
    
    return TimeAttestation(
        version=1,
        protocol=PROFILE_ID,
        evidence_digest=evidence_digest,
        claimed_time=claimed_time,
        observed_time=observed_time,
    )


def add_stellar_anchor(
    attestation: TimeAttestation,
    ledger_sequence: int,
    ledger_timestamp: int,
    transaction_hash: str,
    network_passphrase: str,
) -> TimeAttestation:
    """Add a Stellar ledger timestamp anchor to an existing attestation."""
    if len(attestation.stellar_anchors) + len(attestation.rfc3161_anchors) >= MAX_ANCHOR_COUNT:
        raise ValueError(f"Maximum anchor count ({MAX_ANCHOR_COUNT}) reached")
    
    if not _is_valid_hex(transaction_hash, 64):
        raise ValueError("transaction_hash must be 64-character hex string")
    
    new_anchor = StellarAnchor(
        ledger_sequence=ledger_sequence,
        ledger_timestamp=ledger_timestamp,
        transaction_hash=transaction_hash,
        network_passphrase=network_passphrase,
    )
    
    return TimeAttestation(
        version=attestation.version,
        protocol=attestation.protocol,
        evidence_digest=attestation.evidence_digest,
        claimed_time=attestation.claimed_time,
        observed_time=attestation.observed_time,
        stellar_anchors=[*attestation.stellar_anchors, new_anchor],
        rfc3161_anchors=attestation.rfc3161_anchors,
        extensions=attestation.extensions,
        parent_statement_digest=attestation.parent_statement_digest,
        statement_binding_digest=attestation.statement_binding_digest,
    )


def add_rfc3161_anchor(
    attestation: TimeAttestation,
    token_bytes: str,
    tsa_url: str,
    gen_time: int,
    policy_oid: str | None = None,
    cert_fingerprint: str | None = None,
    verification_status: VerificationStatus = "unverified",
    verification_error: str | None = None,
    certificate_chain: list[str] | None = None,
) -> TimeAttestation:
    """Add an RFC 3161 timestamp token anchor to an existing attestation."""
    if len(attestation.stellar_anchors) + len(attestation.rfc3161_anchors) >= MAX_ANCHOR_COUNT:
        raise ValueError(f"Maximum anchor count ({MAX_ANCHOR_COUNT}) reached")
    
    if len(token_bytes) > MAX_TIMESTAMP_TOKEN_SIZE:
        raise ValueError(f"Timestamp token exceeds {MAX_TIMESTAMP_TOKEN_SIZE} bytes")
    
    new_anchor = RFC3161Anchor(
        token_bytes=token_bytes,
        tsa_url=tsa_url,
        gen_time=gen_time,
        policy_oid=policy_oid,
        cert_fingerprint=cert_fingerprint,
        verification_status=verification_status,
        verification_error=verification_error,
        certificate_chain=certificate_chain,
    )
    
    return TimeAttestation(
        version=attestation.version,
        protocol=attestation.protocol,
        evidence_digest=attestation.evidence_digest,
        claimed_time=attestation.claimed_time,
        observed_time=attestation.observed_time,
        stellar_anchors=attestation.stellar_anchors,
        rfc3161_anchors=[*attestation.rfc3161_anchors, new_anchor],
        extensions=attestation.extensions,
        parent_statement_digest=attestation.parent_statement_digest,
        statement_binding_digest=attestation.statement_binding_digest,
    )


def redact_tsa_url(raw_url: str) -> str:
    """Return only the validated HTTP(S) origin from an external TSA URL."""
    if any(char.isspace() or ord(char) < 32 for char in raw_url):
        return "[redacted-invalid-tsa-url]"
    try:
        parsed = urlsplit(raw_url)
        hostname = parsed.hostname
        port = parsed.port
        if parsed.scheme.lower() not in ("http", "https") or not hostname:
            raise ValueError("invalid TSA URL")
        if any(char.isspace() or ord(char) < 32 for char in hostname):
            raise ValueError("invalid TSA hostname")
        safe_host = hostname.encode("idna").decode("ascii").lower()
        if ":" in safe_host:
            safe_host = f"[{safe_host}]"
        authority = safe_host if port is None else f"{safe_host}:{port}"
    except (UnicodeError, ValueError):
        return "[redacted-invalid-tsa-url]"
    return f"{parsed.scheme.lower()}://{authority}"


def classify_tsa_error_category(
    error: object, verification_status: object = None
) -> str:
    """Map private verifier details to a stable, closed incident category."""
    message = str(error or "").lower()
    if not message:
        return "unverified_no_chain" if verification_status == "unverified" else "none"
    if "chain not provided" in message or "no chain" in message:
        return "unverified_no_chain"
    if "url" in message:
        return "malformed_tsa_url"
    if "depend" in message or "unavailable" in message:
        return "dependency_unavailable"
    if "malformed" in message or "parse" in message or "decode" in message:
        return "malformed_certificate_or_chain"
    if "algorithm" in message or "unsupported" in message:
        return "unsupported_algorithm"
    if "expir" in message or "not yet valid" in message:
        return "certificate_expired_or_not_yet_valid"
    if "revok" in message:
        return "certificate_revoked"
    if "untrust" in message or "root" in message:
        return "untrusted_root"
    if "signature" in message or "invalid" in message:
        return "signature_invalid"
    return "verification_failed"


def export_time_attestation_for_incident(
    attestation: TimeAttestation,
) -> dict[str, Any]:
    """Serialize time-attestation diagnostics without exposing TSA URL secrets."""
    exported = encode_time_attestation(attestation)
    for anchor in exported.get("rfc3161Anchors", []):
        safe_url = redact_tsa_url(anchor["tsaUrl"])
        anchor["tsaUrl"] = safe_url
        anchor["providerIdentity"] = (
            "unknown" if safe_url == "[redacted-invalid-tsa-url]" else safe_url
        )
        error = anchor.pop("verificationError", None)
        anchor["verificationErrorCategory"] = classify_tsa_error_category(
            error, anchor.get("verificationStatus")
        )
    return exported



def verify_rfc3161_anchor_chain(
    anchor: RFC3161Anchor,
    trust_store: "TrustStore | None" = None,
    trust_roots_b64: list[str] | None = None,
    revoked_serials_hex: list[str] | None = None,
) -> RFC3161Anchor:
    """Validate the TSA certificate chain for an RFC 3161 anchor.

    When no certificate_chain is present, returns the anchor unchanged with
    status "unverified" (valid protocol state, lower assurance).

    Failure statuses are stable and privacy-safe (no PEM/DER in error text).
    """
    if not anchor.certificate_chain:
        if anchor.verification_status == "unverified":
            return anchor
        return RFC3161Anchor(
            token_bytes=anchor.token_bytes,
            tsa_url=anchor.tsa_url,
            gen_time=anchor.gen_time,
            policy_oid=anchor.policy_oid,
            cert_fingerprint=anchor.cert_fingerprint,
            verification_status="unverified",
            verification_error=anchor.verification_error or "certificate chain not provided",
            certificate_chain=anchor.certificate_chain,
        )

    if validate_rfc3161_certificate_chain is None or TrustStore is None:
        return RFC3161Anchor(
            token_bytes=anchor.token_bytes,
            tsa_url=anchor.tsa_url,
            gen_time=anchor.gen_time,
            policy_oid=anchor.policy_oid,
            cert_fingerprint=anchor.cert_fingerprint,
            verification_status="unverified",
            verification_error="dependency_failure",
            certificate_chain=anchor.certificate_chain,
        )

    store = trust_store
    if store is None:
        assert trust_store_from_b64_roots is not None
        store = trust_store_from_b64_roots(trust_roots_b64 or [], revoked_serials_hex or [])

    at_time = datetime.fromtimestamp(anchor.gen_time / 1000.0, tz=timezone.utc)
    result = validate_rfc3161_certificate_chain(
        anchor.certificate_chain,
        trust_store=store,
        at_time=at_time,
    )

    status: VerificationStatus
    if result.status in ("valid", "invalid", "unverified", "expired", "untrusted"):
        status = result.status  # type: ignore[assignment]
    else:
        status = "invalid"

    return RFC3161Anchor(
        token_bytes=anchor.token_bytes,
        tsa_url=anchor.tsa_url,
        gen_time=anchor.gen_time,
        policy_oid=anchor.policy_oid,
        cert_fingerprint=result.leaf_fingerprint or anchor.cert_fingerprint,
        verification_status=status,
        verification_error=None if result.ok else (result.error_code or result.error_message),
        certificate_chain=anchor.certificate_chain,
    )


def verify_rfc3161_anchors(
    attestation: TimeAttestation,
    trust_store: "TrustStore | None" = None,
    trust_roots_b64: list[str] | None = None,
    revoked_serials_hex: list[str] | None = None,
) -> TimeAttestation:
    """Return a copy of attestation with RFC 3161 anchors chain-verified."""
    if not attestation.rfc3161_anchors:
        return attestation

    verified = [
        verify_rfc3161_anchor_chain(
            anchor,
            trust_store=trust_store,
            trust_roots_b64=trust_roots_b64,
            revoked_serials_hex=revoked_serials_hex,
        )
        for anchor in attestation.rfc3161_anchors
    ]
    return TimeAttestation(
        version=attestation.version,
        protocol=attestation.protocol,
        evidence_digest=attestation.evidence_digest,
        claimed_time=attestation.claimed_time,
        observed_time=attestation.observed_time,
        stellar_anchors=attestation.stellar_anchors,
        rfc3161_anchors=verified,
        extensions=attestation.extensions,
        parent_statement_digest=attestation.parent_statement_digest,
        statement_binding_digest=attestation.statement_binding_digest,
    )


# ── Internal helpers ───────────────────────────────────────────────────────


def compute_statement_binding_digest(parent_statement_digest: str, evidence_digest: str) -> str:
    """Compute the canonical parent-child statement binding digest.

    The binding is a domain-separated SHA-256 over the canonical JSON of the
    binding payload. Both inputs MUST be 64-character lowercase hex strings.
    """
    if not _is_valid_hex(parent_statement_digest, 64):
        raise ValueError("parent_statement_digest must be 64-character hex string")
    if not _is_valid_hex(evidence_digest, 64):
        raise ValueError("evidence_digest must be 64-character hex string")
    payload = {
        "profile": STATEMENT_BINDING_PROFILE,
        "parentStatementDigest": parent_statement_digest.lower(),
        "evidenceDigest": evidence_digest.lower(),
    }
    canonical = _canonical_json(payload)
    return hashlib.sha256(STATEMENT_BINDING_DOMAIN + canonical).hexdigest()


def bind_statement(
    attestation: TimeAttestation,
    parent_statement_digest: str,
) -> TimeAttestation:
    """Return a copy of attestation with canonical parent-child statement binding."""
    binding = compute_statement_binding_digest(parent_statement_digest, attestation.evidence_digest)
    return TimeAttestation(
        version=attestation.version,
        protocol=attestation.protocol,
        evidence_digest=attestation.evidence_digest,
        claimed_time=attestation.claimed_time,
        observed_time=attestation.observed_time,
        stellar_anchors=attestation.stellar_anchors,
        rfc3161_anchors=attestation.rfc3161_anchors,
        extensions=attestation.extensions,
        parent_statement_digest=parent_statement_digest,
        statement_binding_digest=binding,
    )


def _canonical_json(obj: dict[str, Any]) -> bytes:
    """Encode dictionary to canonical JSON bytes."""
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _is_valid_hex(value: str, expected_length: int) -> bool:
    """Check if value is a valid hex string of expected length."""
    if len(value) != expected_length:
        return False
    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def _validate_time_attestation_obj(obj: dict[str, Any]) -> None:
    """Validate structure of time attestation dictionary."""
    if not isinstance(obj, dict):
        raise TypeError("Time attestation must be a dictionary")
    
    required_fields = ["version", "protocol", "evidenceDigest"]
    for field in required_fields:
        if field not in obj:
            raise ValueError(f"Missing required field: {field}")
    
    if obj["version"] not in SUPPORTED_VERSIONS:
        raise ValueError(f"Unsupported version: {obj['version']}")
    
    if obj["protocol"] != PROFILE_ID:
        raise ValueError(f"Protocol mismatch: expected {PROFILE_ID}, got {obj['protocol']}")
    
    if not isinstance(obj["evidenceDigest"], str):
        raise TypeError("evidenceDigest must be a string")
    
    if not _is_valid_hex(obj["evidenceDigest"], 64):
        raise ValueError("evidenceDigest must be 64-character hex string")

    if "statementBinding" in obj:
        sb = obj["statementBinding"]
        if not isinstance(sb, dict):
            raise TypeError("statementBinding must be a dictionary")
        parent = sb.get("parentStatementDigest")
        binding = sb.get("bindingDigest")
        if parent is not None and (not isinstance(parent, str) or not _is_valid_hex(parent, 64)):
            raise ValueError("statementBinding.parentStatementDigest must be 64-character hex string")
        if binding is not None and (not isinstance(binding, str) or not _is_valid_hex(binding, 64)):
            raise ValueError("statementBinding.bindingDigest must be 64-character hex string")
        if parent is None and binding is None:
            raise ValueError("statementBinding must include parentStatementDigest and bindingDigest")
        if parent is None or binding is None:
            raise ValueError("statementBinding must include both parentStatementDigest and bindingDigest")


def _extract_extensions(obj: dict[str, Any]) -> dict[str, Any]:
    """Collect unknown top-level extension keys, failing closed on unknown critical ones."""
    known = {
        "version", "protocol", "evidenceDigest", "claimedTime", "observedTime",
        "stellarAnchors", "rfc3161Anchors",
        "statementBinding",
    }
    extensions: dict[str, Any] = {}
    for key, value in obj.items():
        if key in known:
            continue
        if key.startswith(CRITICAL_EXTENSION_PREFIX):
            if key not in SUPPORTED_CRITICAL_EXTENSIONS:
                raise ValueError(f"Unsupported critical extension: {key}")
            continue
        extensions[key] = value
    return extensions