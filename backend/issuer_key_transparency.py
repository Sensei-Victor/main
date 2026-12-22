"""Issuer key transparency and rotation history for Harpocrates.

Provides independently auditable institutional issuer identity and key history
with fail-closed freshness for high-assurance seals. Private organization
fields are never required in public directory artifacts — only opaque identity
hashes and key material hashes are published.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Literal

from capture_attestation import (
    VALID_INTEGRITY_CLAIMS,
    VALID_PRIVACY_SCOPES,
    VALID_TIME_SOURCES,
    VALID_TRUST_LEVELS,
    CaptureAttestation,
    canonical_attestation_hash,
)

PROTOCOL = "harpocrates-issuer-key-transparency"
SNAPSHOT_PROTOCOL = "harpocrates-issuer-trust-snapshot"
VERSION = 1
SUPPORTED_VERSIONS = {1}

MAX_ACTIVE_KEYS = 8
MAX_EVENTS = 10_000
DEFAULT_CONSISTENCY_MAX_EVENTS = 1_000
MAX_CONSISTENCY_EVENT_BYTES = 16_384
MAX_SIMULATION_ITEMS = 1_000
MAX_MANIFEST_BYTES = 8_192
MAX_CHECKPOINT_BYTES = 16_384
MAX_EXPLANATION_EVENTS = 16
MAX_EXPLANATION_BYTES = 4_096
MAX_SNAPSHOT_BYTES = 131_072
MAX_SNAPSHOT_MANIFESTS = 256
MAX_SNAPSHOT_CHECKPOINTS = 256
MAX_SNAPSHOT_POLICY_VERSIONS = 64
MAX_CONSISTENCY_BUNDLE_BYTES = 1_048_576
DEFAULT_FRESHNESS_SECONDS = 86_400  # 24h
HIGH_ASSURANCE_FRESHNESS_SECONDS = 3_600  # 1h fail-closed window

# Evidence-specific private identifiers and private org fields that must never
# appear in offline issuer trust snapshots.
FORBIDDEN_SNAPSHOT_FIELDS: frozenset[str] = frozenset(
    {
        "evidencedigestbinding",
        "capturenonce",
        "devicecommitment",
        "evidenceid",
        "evidencehash",
        "mediahash",
        "sealid",
        "proofid",
        "submissionid",
        "witnessid",
        "nullifier",
        "persessiondevicekey",
        "privatekey",
        "secret",
        "email",
        "legalname",
        "phone",
        "street",
        "employee",
    }
)


class KeyStatus(str, Enum):
    ACTIVE = "active"
    ROTATED = "rotated"
    COMPROMISED = "compromised"
    RETIRED = "retired"


class TrustState(str, Enum):
    TRUSTED = "trusted"
    HISTORICALLY_VALID = "historically_valid"
    UNTRUSTED = "untrusted"
    STALE = "stale"


class TrustChangeReason(str, Enum):
    UNCHANGED = "unchanged"
    ACTIVATED = "activated"
    KEY_ROTATED = "key_rotated"
    KEY_EXPIRED = "key_expired"
    KEY_RETIRED = "key_retired"
    KEY_COMPROMISED = "key_compromised"
    STALE_DIRECTORY = "stale_directory"
    DIRECTORY_INCONSISTENT = "directory_inconsistent"
    UNKNOWN_KEY = "unknown_key"
    NOT_YET_VALID = "not_yet_valid"


class EventType(str, Enum):
    ACTIVATION = "activation"
    ROTATION = "rotation"
    COMPROMISE = "compromise"
    RETIREMENT = "retirement"
    CHECKPOINT = "checkpoint"


class HistoricalValidityReason(str, Enum):
    """Stable reason codes for historical issuer-key validity explanations."""

    VALID_ACTIVE_KEY = "valid_active_key"
    VALID_BEFORE_ROTATION = "valid_before_rotation"
    VALID_BEFORE_RETIREMENT = "valid_before_retirement"
    VALID_BEFORE_COMPROMISE = "valid_before_compromise"
    UNKNOWN_KEY = "unknown_key"
    BEFORE_ACTIVATION = "before_activation"
    ROTATED_BEFORE_SIGNATURE_TIME = "rotated_before_signature_time"
    RETIRED_BEFORE_SIGNATURE_TIME = "retired_before_signature_time"
    COMPROMISED_AT_SIGNATURE_TIME = "compromised_at_signature_time"
    EXPIRED_BEFORE_SIGNATURE_TIME = "expired_before_signature_time"


class TransparencyError(ValueError):
    """Raised for protocol / consistency failures."""


class FreshnessError(TransparencyError):
    """Raised when a cached directory checkpoint is stale (fail-closed)."""


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode(
        "utf-8"
    )


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_hex(value: str, length: int = 64) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def _require_hex(name: str, value: str, length: int = 64) -> str:
    if not _is_hex(value, length):
        raise TransparencyError(f"{name} must be a {length}-char hex digest")
    return value.lower()


@dataclass(frozen=True)
class IssuerKey:
    """Public key entry in an issuer manifest (hash only — no private material)."""

    key_id: str
    public_key_hash: str
    algorithm: str
    valid_from: int
    valid_until: int | None = None
    status: KeyStatus = KeyStatus.ACTIVE

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "algorithm": self.algorithm,
            "keyId": self.key_id,
            "publicKeyHash": self.public_key_hash,
            "status": self.status.value,
            "validFrom": self.valid_from,
        }
        if self.valid_until is not None:
            d["validUntil"] = self.valid_until
        return d

    @staticmethod
    def from_dict(obj: dict[str, Any]) -> "IssuerKey":
        status = KeyStatus(str(obj.get("status", "active")))
        return IssuerKey(
            key_id=str(obj["keyId"]),
            public_key_hash=_require_hex("publicKeyHash", str(obj["publicKeyHash"])),
            algorithm=str(obj["algorithm"]),
            valid_from=int(obj["validFrom"]),
            valid_until=int(obj["validUntil"]) if obj.get("validUntil") is not None else None,
            status=status,
        )


@dataclass
class IssuerManifest:
    """Canonical signed issuer metadata (public fields only)."""

    organization_identity_hash: str
    issuer_address: str
    active_keys: list[IssuerKey]
    policy_hash: str
    valid_from: int
    valid_until: int | None = None
    predecessor_manifest_hash: str | None = None
    successor_manifest_hash: str | None = None
    signature_hash: str | None = None  # hash of detached signature bytes
    version: int = VERSION
    protocol: str = PROTOCOL

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "activeKeys": [k.to_dict() for k in self.active_keys],
            "issuerAddress": self.issuer_address,
            "organizationIdentityHash": self.organization_identity_hash,
            "policyHash": self.policy_hash,
            "protocol": self.protocol,
            "validFrom": self.valid_from,
            "version": self.version,
        }
        if self.valid_until is not None:
            d["validUntil"] = self.valid_until
        if self.predecessor_manifest_hash:
            d["predecessorManifestHash"] = self.predecessor_manifest_hash
        if self.successor_manifest_hash:
            d["successorManifestHash"] = self.successor_manifest_hash
        if self.signature_hash:
            d["signatureHash"] = self.signature_hash
        return d

    @staticmethod
    def from_dict(obj: dict[str, Any]) -> "IssuerManifest":
        if obj.get("protocol") != PROTOCOL:
            raise TransparencyError("unsupported issuer transparency protocol")
        raw_version = obj.get("version", 0)
        if (
            isinstance(raw_version, bool)
            or not isinstance(raw_version, int)
            or raw_version not in SUPPORTED_VERSIONS
        ):
            raise TransparencyError("unsupported issuer transparency version")
        # This manifest version understands no critical extensions. A non-empty
        # declaration must fail closed rather than being silently ignored.
        critical_extensions = obj.get("criticalExtensions")
        if critical_extensions is not None:
            if not isinstance(critical_extensions, list) or critical_extensions:
                raise TransparencyError(
                    "unsupported critical extension in issuer manifest"
                )
        keys = [IssuerKey.from_dict(k) for k in obj.get("activeKeys", [])]
        return IssuerManifest(
            organization_identity_hash=_require_hex(
                "organizationIdentityHash", str(obj["organizationIdentityHash"])
            ),
            issuer_address=str(obj["issuerAddress"]),
            active_keys=keys,
            policy_hash=_require_hex("policyHash", str(obj["policyHash"])),
            valid_from=int(obj["validFrom"]),
            valid_until=int(obj["validUntil"]) if obj.get("validUntil") is not None else None,
            predecessor_manifest_hash=(
                _require_hex("predecessorManifestHash", str(obj["predecessorManifestHash"]))
                if obj.get("predecessorManifestHash")
                else None
            ),
            successor_manifest_hash=(
                _require_hex("successorManifestHash", str(obj["successorManifestHash"]))
                if obj.get("successorManifestHash")
                else None
            ),
            signature_hash=(
                _require_hex("signatureHash", str(obj["signatureHash"]))
                if obj.get("signatureHash")
                else None
            ),
            version=int(obj["version"]),
            protocol=str(obj["protocol"]),
        )


def _validate_manifest_keys(active_keys: list[IssuerKey]) -> None:
    """Reject manifests with repeated key identifiers or conflicting key attributes."""
    seen: dict[str, IssuerKey] = {}
    for key in active_keys:
        if not key.key_id:
            raise TransparencyError("keyId is required")
        existing = seen.get(key.key_id)
        if existing is not None:
            if existing != key:
                raise TransparencyError(
                    f"conflicting attributes for repeated keyId: {key.key_id}"
                )
            raise TransparencyError(f"duplicate keyId in manifest: {key.key_id}")
        seen[key.key_id] = key


def canonicalize_manifest(manifest: IssuerManifest) -> str:
    """Deterministic JSON encoding used for hashing and signatures."""
    payload = manifest.to_dict()
    # Signature is over the unsigned body — exclude signatureHash from digest input.
    payload.pop("signatureHash", None)
    encoded = _canonical_json(payload)
    if len(encoded) > MAX_MANIFEST_BYTES:
        raise TransparencyError("issuer manifest exceeds size bound")
    if len(manifest.active_keys) > MAX_ACTIVE_KEYS:
        raise TransparencyError("active key count exceeds bound")
    if not manifest.issuer_address:
        raise TransparencyError("issuerAddress is required")
    _validate_manifest_keys(manifest.active_keys)
    return encoded.decode("utf-8")


def manifest_hash(manifest: IssuerManifest) -> str:
    return _sha256_hex(canonicalize_manifest(manifest).encode("utf-8"))


@dataclass(frozen=True)
class DirectoryEvent:
    """Append-only key lifecycle record."""

    event_type: EventType
    sequence: int
    timestamp: int
    organization_identity_hash: str
    key_id: str
    public_key_hash: str
    previous_event_hash: str | None = None
    related_key_id: str | None = None  # predecessor on rotation
    manifest_hash: str | None = None
    reason_hash: str | None = None  # opaque; never plain private text

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "eventType": self.event_type.value,
            "keyId": self.key_id,
            "organizationIdentityHash": self.organization_identity_hash,
            "publicKeyHash": self.public_key_hash,
            "sequence": self.sequence,
            "timestamp": self.timestamp,
        }
        if self.previous_event_hash:
            d["previousEventHash"] = self.previous_event_hash
        if self.related_key_id:
            d["relatedKeyId"] = self.related_key_id
        if self.manifest_hash:
            d["manifestHash"] = self.manifest_hash
        if self.reason_hash:
            d["reasonHash"] = self.reason_hash
        return d

    @staticmethod
    def from_dict(obj: dict[str, Any]) -> "DirectoryEvent":
        return DirectoryEvent(
            event_type=EventType(str(obj["eventType"])),
            sequence=int(obj["sequence"]),
            timestamp=int(obj["timestamp"]),
            organization_identity_hash=_require_hex(
                "organizationIdentityHash", str(obj["organizationIdentityHash"])
            ),
            key_id=str(obj["keyId"]),
            public_key_hash=_require_hex("publicKeyHash", str(obj["publicKeyHash"])),
            previous_event_hash=(
                _require_hex("previousEventHash", str(obj["previousEventHash"]))
                if obj.get("previousEventHash")
                else None
            ),
            related_key_id=str(obj["relatedKeyId"]) if obj.get("relatedKeyId") else None,
            manifest_hash=(
                _require_hex("manifestHash", str(obj["manifestHash"]))
                if obj.get("manifestHash")
                else None
            ),
            reason_hash=(
                _require_hex("reasonHash", str(obj["reasonHash"])) if obj.get("reasonHash") else None
            ),
        )


def event_hash(event: DirectoryEvent) -> str:
    return _sha256_hex(_canonical_json(event.to_dict()))


@dataclass
class DirectoryCheckpoint:
    """Signed directory consistency checkpoint."""

    tree_head_hash: str
    event_count: int
    timestamp: int
    organization_identity_hash: str
    manifest_hash: str
    signature_hash: str | None = None
    version: int = VERSION
    protocol: str = PROTOCOL

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "eventCount": self.event_count,
            "manifestHash": self.manifest_hash,
            "organizationIdentityHash": self.organization_identity_hash,
            "protocol": self.protocol,
            "timestamp": self.timestamp,
            "treeHeadHash": self.tree_head_hash,
            "version": self.version,
        }
        if self.signature_hash:
            d["signatureHash"] = self.signature_hash
        return d

    @staticmethod
    def from_dict(obj: dict[str, Any]) -> "DirectoryCheckpoint":
        if obj.get("protocol") != PROTOCOL:
            raise TransparencyError("unsupported checkpoint protocol")
        return DirectoryCheckpoint(
            tree_head_hash=_require_hex("treeHeadHash", str(obj["treeHeadHash"])),
            event_count=int(obj["eventCount"]),
            timestamp=int(obj["timestamp"]),
            organization_identity_hash=_require_hex(
                "organizationIdentityHash", str(obj["organizationIdentityHash"])
            ),
            manifest_hash=_require_hex("manifestHash", str(obj["manifestHash"])),
            signature_hash=(
                _require_hex("signatureHash", str(obj["signatureHash"]))
                if obj.get("signatureHash")
                else None
            ),
            version=int(obj.get("version", VERSION)),
            protocol=str(obj.get("protocol", PROTOCOL)),
        )


def canonicalize_checkpoint(checkpoint: DirectoryCheckpoint) -> str:
    payload = checkpoint.to_dict()
    payload.pop("signatureHash", None)
    encoded = _canonical_json(payload)
    if len(encoded) > MAX_CHECKPOINT_BYTES:
        raise TransparencyError("checkpoint exceeds size bound")
    return encoded.decode("utf-8")


def checkpoint_hash(checkpoint: DirectoryCheckpoint) -> str:
    return _sha256_hex(canonicalize_checkpoint(checkpoint).encode("utf-8"))


def advance_tree_head(start_head: str, events: Iterable[DirectoryEvent]) -> str:
    """Advance a deterministic Merkle-style chain head across ordered events."""
    head = _require_hex("startHead", start_head)
    for ev in events:
        head = _sha256_hex((head + event_hash(ev)).encode("utf-8"))
    return head


def compute_tree_head(events: Iterable[DirectoryEvent]) -> str:
    """Deterministic Merkle-style chain head over ordered events."""
    return advance_tree_head("0" * 64, events)


@dataclass
class IssuerDirectory:
    """In-memory authoritative directory rebuilt from append-only events."""

    organization_identity_hash: str
    events: list[DirectoryEvent] = field(default_factory=list)
    keys: dict[str, IssuerKey] = field(default_factory=dict)
    current_manifest: IssuerManifest | None = None
    manifests_by_hash: dict[str, IssuerManifest] = field(default_factory=dict)

    def append_event(self, event: DirectoryEvent) -> None:
        if len(self.events) >= MAX_EVENTS:
            raise TransparencyError("event log exceeds bound")
        if event.organization_identity_hash != self.organization_identity_hash:
            raise TransparencyError("event organizationIdentityHash mismatch")
        expected_seq = len(self.events)
        if event.sequence != expected_seq:
            raise TransparencyError(
                f"non-monotonic sequence: expected {expected_seq}, got {event.sequence}"
            )
        if expected_seq == 0:
            if event.previous_event_hash is not None:
                raise TransparencyError("genesis event must not set previousEventHash")
        else:
            prev = event_hash(self.events[-1])
            if event.previous_event_hash != prev:
                raise TransparencyError("broken event chain (previousEventHash mismatch)")

        if event.event_type == EventType.ACTIVATION:
            if event.key_id in self.keys and self.keys[event.key_id].status == KeyStatus.ACTIVE:
                raise TransparencyError("conflicting activation for active key")
            self.keys[event.key_id] = IssuerKey(
                key_id=event.key_id,
                public_key_hash=event.public_key_hash,
                algorithm="ed25519",
                valid_from=event.timestamp,
                status=KeyStatus.ACTIVE,
            )
        elif event.event_type == EventType.ROTATION:
            if not event.related_key_id:
                raise TransparencyError("rotation requires relatedKeyId (predecessor)")
            if event.related_key_id not in self.keys:
                raise TransparencyError("broken rotation link: unknown predecessor key")
            pred = self.keys[event.related_key_id]
            if pred.status == KeyStatus.COMPROMISED:
                raise TransparencyError("cannot rotate from compromised key without retirement")
            self.keys[event.related_key_id] = IssuerKey(
                key_id=pred.key_id,
                public_key_hash=pred.public_key_hash,
                algorithm=pred.algorithm,
                valid_from=pred.valid_from,
                valid_until=event.timestamp,
                status=KeyStatus.ROTATED,
            )
            self.keys[event.key_id] = IssuerKey(
                key_id=event.key_id,
                public_key_hash=event.public_key_hash,
                algorithm=pred.algorithm,
                valid_from=event.timestamp,
                status=KeyStatus.ACTIVE,
            )
        elif event.event_type == EventType.COMPROMISE:
            if event.key_id not in self.keys:
                raise TransparencyError("compromise of unknown key")
            k = self.keys[event.key_id]
            self.keys[event.key_id] = IssuerKey(
                key_id=k.key_id,
                public_key_hash=k.public_key_hash,
                algorithm=k.algorithm,
                valid_from=k.valid_from,
                valid_until=event.timestamp,
                status=KeyStatus.COMPROMISED,
            )
        elif event.event_type == EventType.RETIREMENT:
            if event.key_id not in self.keys:
                raise TransparencyError("retirement of unknown key")
            k = self.keys[event.key_id]
            self.keys[event.key_id] = IssuerKey(
                key_id=k.key_id,
                public_key_hash=k.public_key_hash,
                algorithm=k.algorithm,
                valid_from=k.valid_from,
                valid_until=event.timestamp,
                status=KeyStatus.RETIRED,
            )
        elif event.event_type == EventType.CHECKPOINT:
            pass
        else:
            raise TransparencyError(f"unsupported event type: {event.event_type}")

        self.events.append(event)

    def publish_manifest(self, manifest: IssuerManifest) -> str:
        if manifest.organization_identity_hash != self.organization_identity_hash:
            raise TransparencyError("manifest organizationIdentityHash mismatch")
        h = manifest_hash(manifest)
        if self.current_manifest is not None:
            prev_h = manifest_hash(self.current_manifest)
            if manifest.predecessor_manifest_hash != prev_h:
                raise TransparencyError("broken rotation link: predecessorManifestHash mismatch")
            # Link prior manifest forward for history (does not mutate digest of prior).
            linked = IssuerManifest(
                organization_identity_hash=self.current_manifest.organization_identity_hash,
                issuer_address=self.current_manifest.issuer_address,
                active_keys=list(self.current_manifest.active_keys),
                policy_hash=self.current_manifest.policy_hash,
                valid_from=self.current_manifest.valid_from,
                valid_until=self.current_manifest.valid_until,
                predecessor_manifest_hash=self.current_manifest.predecessor_manifest_hash,
                successor_manifest_hash=h,
                signature_hash=self.current_manifest.signature_hash,
                version=self.current_manifest.version,
                protocol=self.current_manifest.protocol,
            )
            self.manifests_by_hash[prev_h] = linked
        self.manifests_by_hash[h] = manifest
        self.current_manifest = manifest
        return h

    def tree_head(self) -> str:
        return compute_tree_head(self.events)

    def make_checkpoint(self, timestamp: int | None = None, signature_hash: str | None = None) -> DirectoryCheckpoint:
        if self.current_manifest is None:
            raise TransparencyError("cannot checkpoint without a published manifest")
        ts = int(time.time()) if timestamp is None else timestamp
        return DirectoryCheckpoint(
            tree_head_hash=self.tree_head(),
            event_count=len(self.events),
            timestamp=ts,
            organization_identity_hash=self.organization_identity_hash,
            manifest_hash=manifest_hash(self.current_manifest),
            signature_hash=signature_hash,
        )

    def make_consistency_proof_bundle(
        self,
        earlier_checkpoint: DirectoryCheckpoint,
        later_checkpoint: DirectoryCheckpoint,
    ) -> "ConsistencyProofBundle":
        """Build a portable consistency proof bundle between two checkpoints."""
        return build_consistency_proof_bundle(self, earlier_checkpoint, later_checkpoint)


def rebuild_directory(
    organization_identity_hash: str,
    events: list[DirectoryEvent],
    manifests: list[IssuerManifest] | None = None,
) -> IssuerDirectory:
    """Deterministically rebuild directory state from authoritative events."""
    directory = IssuerDirectory(organization_identity_hash=organization_identity_hash)
    for event in events:
        directory.append_event(event)
    for manifest in manifests or []:
        directory.publish_manifest(manifest)
    return directory


@dataclass(frozen=True)
class ConsistencyWorkBudget:
    """Resource limits applied before rebuilding untrusted directory events."""

    max_events: int = DEFAULT_CONSISTENCY_MAX_EVENTS
    max_total_bytes: int = MAX_CONSISTENCY_BUNDLE_BYTES
    max_single_event_bytes: int = MAX_CONSISTENCY_EVENT_BYTES

    def __post_init__(self) -> None:
        limits = (
            ("max_events", self.max_events, MAX_EVENTS),
            ("max_total_bytes", self.max_total_bytes, MAX_CONSISTENCY_BUNDLE_BYTES),
            (
                "max_single_event_bytes",
                self.max_single_event_bytes,
                MAX_CONSISTENCY_EVENT_BYTES,
            ),
        )
        for name, value, maximum in limits:
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"{name} must be between 1 and {maximum}")
        if self.max_single_event_bytes > self.max_total_bytes:
            raise ValueError("max_single_event_bytes cannot exceed max_total_bytes")


@dataclass(frozen=True)
class BoundedConsistencyResult:
    """Bounded directory consistency outcome; incomplete proofs are never valid."""

    status: Literal["consistent", "inconsistent", "incomplete_proof"]
    consistent: bool
    incomplete: bool
    reason_code: str | None = None
    errors: tuple[str, ...] = ()


def verify_directory_consistency_bounded(
    organization_identity_hash: str,
    events: Iterable[DirectoryEvent],
    checkpoint: DirectoryCheckpoint,
    *,
    manifests: list[IssuerManifest] | None = None,
    budget: ConsistencyWorkBudget | None = None,
) -> BoundedConsistencyResult:
    """Preflight event count and encoded size before rebuilding a directory."""
    limits = budget or ConsistencyWorkBudget()
    bounded_events: list[DirectoryEvent] = []
    total_bytes = 0

    for event in events:
        if len(bounded_events) >= limits.max_events:
            return BoundedConsistencyResult(
                status="incomplete_proof",
                consistent=False,
                incomplete=True,
                reason_code="event_count_limit_exceeded",
            )
        event_data = event.to_dict()
        if any(
            isinstance(value, str) and len(value) > limits.max_single_event_bytes
            for value in event_data.values()
        ):
            return BoundedConsistencyResult(
                status="incomplete_proof",
                consistent=False,
                incomplete=True,
                reason_code="single_event_byte_limit_exceeded",
            )
        event_bytes = len(_canonical_json(event_data))
        if event_bytes > limits.max_single_event_bytes:
            return BoundedConsistencyResult(
                status="incomplete_proof",
                consistent=False,
                incomplete=True,
                reason_code="single_event_byte_limit_exceeded",
            )
        if total_bytes + event_bytes > limits.max_total_bytes:
            return BoundedConsistencyResult(
                status="incomplete_proof",
                consistent=False,
                incomplete=True,
                reason_code="byte_budget_exceeded",
            )
        bounded_events.append(event)
        total_bytes += event_bytes

    if checkpoint.event_count > len(bounded_events):
        return BoundedConsistencyResult(
            status="incomplete_proof",
            consistent=False,
            incomplete=True,
            reason_code="checkpoint_ahead_of_supplied_events",
        )

    directory = rebuild_directory(
        organization_identity_hash,
        bounded_events,
        manifests,
    )
    errors = tuple(verify_checkpoint_consistency(directory, checkpoint))
    return BoundedConsistencyResult(
        status="consistent" if not errors else "inconsistent",
        consistent=not errors,
        incomplete=False,
        errors=errors,
    )


def verify_checkpoint_consistency(
    directory: IssuerDirectory,
    checkpoint: DirectoryCheckpoint,
) -> list[str]:
    """Return consistency errors (empty = consistent). Detects split views / rollback."""
    errors: list[str] = []
    if checkpoint.organization_identity_hash != directory.organization_identity_hash:
        errors.append("organizationIdentityHash mismatch")
    if checkpoint.event_count > len(directory.events):
        errors.append("checkpoint eventCount exceeds local log (possible split view)")
    if checkpoint.event_count < len(directory.events):
        # Local is ahead — ok if prefix matches; detect rollback of published head.
        prefix_head = compute_tree_head(directory.events[: checkpoint.event_count])
        if checkpoint.tree_head_hash != prefix_head:
            errors.append("checkpoint tree head diverges from local prefix (split view)")
    else:
        if checkpoint.tree_head_hash != directory.tree_head():
            errors.append("checkpoint tree head mismatch (split view or tampering)")
    if directory.current_manifest is not None:
        local_mh = manifest_hash(directory.current_manifest)
        if checkpoint.event_count == len(directory.events) and checkpoint.manifest_hash != local_mh:
            errors.append("conflicting manifests at same tree head")
    # Rollback: a previously observed higher sequence must not shrink with different head
    return errors


def detect_rollback(
    previously_seen: DirectoryCheckpoint,
    candidate: DirectoryCheckpoint,
) -> list[str]:
    """Detect checkpoint rollback / equivocation against a previously observed head."""
    errors: list[str] = []
    if candidate.organization_identity_hash != previously_seen.organization_identity_hash:
        errors.append("organizationIdentityHash changed across checkpoints")
    if candidate.event_count < previously_seen.event_count:
        errors.append("checkpoint rollback: eventCount decreased")
    if (
        candidate.event_count == previously_seen.event_count
        and candidate.tree_head_hash != previously_seen.tree_head_hash
    ):
        errors.append("equivocating checkpoints at same eventCount (split view)")
    if (
        candidate.event_count == previously_seen.event_count
        and candidate.manifest_hash != previously_seen.manifest_hash
    ):
        errors.append("conflicting manifests at same eventCount")
    return errors


@dataclass(frozen=True)
class ConsistencyProofBundle:
    """Portable, offline-verifiable consistency proof between two checkpoints.

    Binds an earlier and later ``DirectoryCheckpoint`` to the intervening
    append-only ``DirectoryEvent`` sequence so verifiers can confirm continuity
    without trusting a live directory response.
    """

    earlier_checkpoint: DirectoryCheckpoint
    later_checkpoint: DirectoryCheckpoint
    intervening_events: tuple[DirectoryEvent, ...] = ()
    version: int = VERSION
    protocol: str = PROTOCOL

    def __post_init__(self) -> None:
        if not isinstance(self.intervening_events, tuple):
            object.__setattr__(self, "intervening_events", tuple(self.intervening_events))

    def to_dict(self) -> dict[str, Any]:
        return {
            "earlierCheckpoint": self.earlier_checkpoint.to_dict(),
            "interveningEvents": [ev.to_dict() for ev in self.intervening_events],
            "laterCheckpoint": self.later_checkpoint.to_dict(),
            "protocol": self.protocol,
            "version": self.version,
        }

    @staticmethod
    def from_dict(obj: dict[str, Any]) -> "ConsistencyProofBundle":
        if not isinstance(obj, dict):
            raise TransparencyError("consistency proof bundle must be a JSON object")
        if obj.get("protocol") != PROTOCOL:
            raise TransparencyError("unsupported consistency proof bundle protocol")
        if int(obj.get("version", 0)) not in SUPPORTED_VERSIONS:
            raise TransparencyError("unsupported consistency proof bundle version")
        raw_events = obj.get("interveningEvents")
        if not isinstance(raw_events, list):
            raise TransparencyError("interveningEvents must be a list")
        if len(raw_events) > MAX_EVENTS:
            raise TransparencyError("interveningEvents exceeds bound")
        earlier = DirectoryCheckpoint.from_dict(obj["earlierCheckpoint"])
        later = DirectoryCheckpoint.from_dict(obj["laterCheckpoint"])
        events = tuple(DirectoryEvent.from_dict(ev) for ev in raw_events)
        return ConsistencyProofBundle(
            earlier_checkpoint=earlier,
            later_checkpoint=later,
            intervening_events=events,
            version=int(obj["version"]),
            protocol=str(obj["protocol"]),
        )

    def to_json(self) -> str:
        return canonicalize_consistency_proof_bundle(self)

    @staticmethod
    def from_json(raw: str | bytes) -> "ConsistencyProofBundle":
        raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
        if len(raw_bytes) > MAX_CONSISTENCY_BUNDLE_BYTES:
            raise TransparencyError("consistency proof bundle exceeds size bound")
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TransparencyError(f"invalid consistency proof bundle JSON: {exc}") from exc
        return ConsistencyProofBundle.from_dict(parsed)


def canonicalize_consistency_proof_bundle(bundle: ConsistencyProofBundle) -> str:
    """Deterministic JSON encoding for a consistency proof bundle."""
    if len(bundle.intervening_events) > MAX_EVENTS:
        raise TransparencyError("interveningEvents exceeds bound")
    encoded = _canonical_json(bundle.to_dict())
    if len(encoded) > MAX_CONSISTENCY_BUNDLE_BYTES:
        raise TransparencyError("consistency proof bundle exceeds size bound")
    return encoded.decode("utf-8")


def consistency_proof_bundle_hash(bundle: ConsistencyProofBundle) -> str:
    """SHA-256 digest of the canonical consistency proof bundle."""
    return _sha256_hex(canonicalize_consistency_proof_bundle(bundle).encode("utf-8"))


def build_consistency_proof_bundle(
    directory: IssuerDirectory,
    earlier_checkpoint: DirectoryCheckpoint,
    later_checkpoint: DirectoryCheckpoint,
) -> ConsistencyProofBundle:
    """Build a portable consistency proof bundle from an authoritative directory."""
    if earlier_checkpoint.event_count < 0 or later_checkpoint.event_count < 0:
        raise TransparencyError("checkpoint eventCount must be non-negative")
    earlier_errors = verify_checkpoint_consistency(directory, earlier_checkpoint)
    if earlier_errors:
        raise TransparencyError(
            "earlier checkpoint inconsistent with directory: " + "; ".join(earlier_errors)
        )
    later_errors = verify_checkpoint_consistency(directory, later_checkpoint)
    if later_errors:
        raise TransparencyError(
            "later checkpoint inconsistent with directory: " + "; ".join(later_errors)
        )
    rollback_errors = detect_rollback(earlier_checkpoint, later_checkpoint)
    if rollback_errors:
        raise TransparencyError(
            "invalid checkpoint ordering: " + "; ".join(rollback_errors)
        )
    if later_checkpoint.timestamp < earlier_checkpoint.timestamp:
        raise TransparencyError("checkpoint timestamp regressed")

    intervening = tuple(
        directory.events[earlier_checkpoint.event_count : later_checkpoint.event_count]
    )
    bundle = ConsistencyProofBundle(
        earlier_checkpoint=earlier_checkpoint,
        later_checkpoint=later_checkpoint,
        intervening_events=intervening,
    )
    require_valid_consistency_proof_bundle(bundle)
    return bundle


def verify_consistency_proof_bundle(
    bundle: ConsistencyProofBundle,
    *,
    expected_organization_identity_hash: str | None = None,
    expected_earlier_checkpoint: DirectoryCheckpoint | None = None,
) -> list[str]:
    """Verify checkpoint continuity offline without trusting a live directory.

    Returns a list of consistency errors (empty list means valid).
    """
    errors: list[str] = []
    earlier = bundle.earlier_checkpoint
    later = bundle.later_checkpoint

    if bundle.protocol != PROTOCOL:
        errors.append("unsupported consistency proof bundle protocol")
    if bundle.version not in SUPPORTED_VERSIONS:
        errors.append("unsupported consistency proof bundle version")
    if earlier.protocol != PROTOCOL or later.protocol != PROTOCOL:
        errors.append("unsupported checkpoint protocol in consistency bundle")
    if earlier.version not in SUPPORTED_VERSIONS or later.version not in SUPPORTED_VERSIONS:
        errors.append("unsupported checkpoint version in consistency bundle")

    try:
        canonicalize_consistency_proof_bundle(bundle)
    except TransparencyError as exc:
        errors.append(str(exc))

    if earlier.event_count < 0 or later.event_count < 0:
        errors.append("checkpoint eventCount must be non-negative")

    if expected_organization_identity_hash is not None:
        norm_org = expected_organization_identity_hash.lower()
        if earlier.organization_identity_hash != norm_org:
            errors.append("earlier checkpoint organizationIdentityHash mismatch")
        if later.organization_identity_hash != norm_org:
            errors.append("later checkpoint organizationIdentityHash mismatch")

    if expected_earlier_checkpoint is not None:
        if checkpoint_hash(earlier) != checkpoint_hash(expected_earlier_checkpoint):
            errors.append("earlier checkpoint does not match expected anchor")

    errors.extend(detect_rollback(earlier, later))

    if later.timestamp < earlier.timestamp:
        errors.append("checkpoint timestamp regressed")

    if earlier.event_count == 0 and earlier.tree_head_hash != "0" * 64:
        errors.append("genesis checkpoint treeHeadHash must be all zeros")

    expected_delta = later.event_count - earlier.event_count
    if expected_delta >= 0 and len(bundle.intervening_events) != expected_delta:
        errors.append(
            f"intervening event count mismatch: expected {expected_delta}, "
            f"got {len(bundle.intervening_events)}"
        )

    for idx, ev in enumerate(bundle.intervening_events):
        if ev.organization_identity_hash != earlier.organization_identity_hash:
            errors.append(
                f"intervening event {idx} organizationIdentityHash mismatch"
            )
        expected_seq = earlier.event_count + idx
        if ev.sequence != expected_seq:
            errors.append(
                f"non-monotonic sequence at intervening event {idx}: "
                f"expected {expected_seq}, got {ev.sequence}"
            )
        if ev.sequence == 0:
            if ev.previous_event_hash is not None:
                errors.append("genesis event must not set previousEventHash")
        elif idx == 0:
            if not ev.previous_event_hash or not _is_hex(ev.previous_event_hash):
                errors.append(
                    "first intervening event after non-genesis checkpoint must set previousEventHash"
                )
        else:
            prev_hash = event_hash(bundle.intervening_events[idx - 1])
            if ev.previous_event_hash != prev_hash:
                errors.append(
                    f"broken event chain at sequence {ev.sequence} (previousEventHash mismatch)"
                )

    if expected_delta >= 0 and len(bundle.intervening_events) == expected_delta:
        computed_head = advance_tree_head(earlier.tree_head_hash, bundle.intervening_events)
        if computed_head != later.tree_head_hash:
            errors.append(
                "later checkpoint treeHeadHash does not match intervening events (broken continuity)"
            )

    return errors


def require_valid_consistency_proof_bundle(
    bundle: ConsistencyProofBundle,
    *,
    expected_organization_identity_hash: str | None = None,
    expected_earlier_checkpoint: DirectoryCheckpoint | None = None,
) -> ConsistencyProofBundle:
    """Fail-closed offline verification gate for a consistency proof bundle."""
    errors = verify_consistency_proof_bundle(
        bundle,
        expected_organization_identity_hash=expected_organization_identity_hash,
        expected_earlier_checkpoint=expected_earlier_checkpoint,
    )
    if errors:
        raise TransparencyError(
            "invalid consistency proof bundle: " + "; ".join(errors)
        )
    return bundle


@dataclass
class DirectoryCache:
    """Client/backend cache with freshness rules."""

    checkpoint: DirectoryCheckpoint
    fetched_at: int
    max_age_seconds: int = DEFAULT_FRESHNESS_SECONDS

    def age_seconds(self, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        return max(0, ts - self.fetched_at)

    def is_fresh(self, now: int | None = None, max_age: int | None = None) -> bool:
        limit = self.max_age_seconds if max_age is None else max_age
        return self.age_seconds(now) <= limit


def require_fresh_checkpoint(
    cache: DirectoryCache,
    *,
    high_assurance: bool = False,
    now: int | None = None,
) -> DirectoryCheckpoint:
    """Fail-closed freshness gate for high-assurance seals."""
    max_age = HIGH_ASSURANCE_FRESHNESS_SECONDS if high_assurance else cache.max_age_seconds
    if not cache.is_fresh(now=now, max_age=max_age):
        raise FreshnessError(
            "stale directory checkpoint"
            + (" (high-assurance fail-closed)" if high_assurance else "")
        )
    return cache.checkpoint


def key_valid_for_historical_signature(
    directory: IssuerDirectory,
    key_id: str,
    signature_timestamp: int,
) -> bool:
    """Rotation must not invalidate signatures made while the key was valid.

    A key is acceptable for a historical signature if the signature timestamp
    falls within [valid_from, valid_until) (or open-ended if still active),
    regardless of later rotation/retirement. Compromised keys remain valid for
    pre-compromise signatures but callers should surface compromise status.
    """
    key = directory.keys.get(key_id)
    if key is None:
        return False
    if signature_timestamp < key.valid_from:
        return False
    if key.valid_until is not None and signature_timestamp >= key.valid_until:
        return False
    return True


def key_was_compromised_at(directory: IssuerDirectory, key_id: str, at: int) -> bool:
    key = directory.keys.get(key_id)
    if key is None or key.status != KeyStatus.COMPROMISED:
        return False
    # Compromised at valid_until boundary.
    return key.valid_until is not None and at >= key.valid_until


@dataclass(frozen=True)
class LifecycleEventRef:
    """Public, bounded reference to a key lifecycle event."""

    event_type: EventType
    sequence: int
    timestamp: int
    event_hash: str
    key_id: str
    related_key_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "eventHash": self.event_hash,
            "eventType": self.event_type.value,
            "keyId": self.key_id,
            "sequence": self.sequence,
            "timestamp": self.timestamp,
        }
        if self.related_key_id:
            d["relatedKeyId"] = self.related_key_id
        return d

    @staticmethod
    def from_dict(obj: dict[str, Any]) -> "LifecycleEventRef":
        return LifecycleEventRef(
            event_type=EventType(str(obj["eventType"])),
            sequence=int(obj["sequence"]),
            timestamp=int(obj["timestamp"]),
            event_hash=_require_hex("eventHash", str(obj["eventHash"])),
            key_id=str(obj["keyId"]),
            related_key_id=str(obj["relatedKeyId"]) if obj.get("relatedKeyId") else None,
        )


@dataclass(frozen=True)
class HistoricalKeyValidityExplanation:
    """Bounded, privacy-preserving explanation of historical issuer-key validity.

    Contains only public directory metadata, stable reason codes, and bounded
    public lifecycle event references. Never includes private evidence
    identifiers, media digests, or raw organization/user fields.
    """

    organization_identity_hash: str
    key_id: str
    signature_timestamp: int
    valid: bool
    reason_code: HistoricalValidityReason
    key_status: KeyStatus | None
    valid_from: int | None
    valid_until: int | None
    compromised_at_signature_time: bool
    compromised_later: bool
    lifecycle_events: tuple[LifecycleEventRef, ...] = ()
    events_truncated: bool = False
    version: int = VERSION
    protocol: str = PROTOCOL

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "compromisedAtSignatureTime": self.compromised_at_signature_time,
            "compromisedLater": self.compromised_later,
            "eventsTruncated": self.events_truncated,
            "keyId": self.key_id,
            "lifecycleEvents": [ref.to_dict() for ref in self.lifecycle_events],
            "organizationIdentityHash": self.organization_identity_hash,
            "protocol": self.protocol,
            "reasonCode": self.reason_code.value,
            "signatureTimestamp": self.signature_timestamp,
            "valid": self.valid,
            "version": self.version,
        }
        if self.key_status is not None:
            d["keyStatus"] = self.key_status.value
        if self.valid_from is not None:
            d["validFrom"] = self.valid_from
        if self.valid_until is not None:
            d["validUntil"] = self.valid_until
        return d

    @staticmethod
    def from_dict(obj: dict[str, Any]) -> "HistoricalKeyValidityExplanation":
        if obj.get("protocol") != PROTOCOL:
            raise TransparencyError("unsupported issuer transparency protocol")
        if int(obj.get("version", 0)) not in SUPPORTED_VERSIONS:
            raise TransparencyError("unsupported issuer transparency version")
        raw_events = obj.get("lifecycleEvents", [])
        if len(raw_events) > MAX_EXPLANATION_EVENTS:
            raise TransparencyError("explanation lifecycleEvents exceeds bound")
        return HistoricalKeyValidityExplanation(
            organization_identity_hash=_require_hex(
                "organizationIdentityHash", str(obj["organizationIdentityHash"])
            ),
            key_id=str(obj["keyId"]),
            signature_timestamp=int(obj["signatureTimestamp"]),
            valid=bool(obj["valid"]),
            reason_code=HistoricalValidityReason(str(obj["reasonCode"])),
            key_status=KeyStatus(str(obj["keyStatus"])) if obj.get("keyStatus") is not None else None,
            valid_from=int(obj["validFrom"]) if obj.get("validFrom") is not None else None,
            valid_until=int(obj["validUntil"]) if obj.get("validUntil") is not None else None,
            compromised_at_signature_time=bool(obj["compromisedAtSignatureTime"]),
            compromised_later=bool(obj["compromisedLater"]),
            lifecycle_events=tuple(LifecycleEventRef.from_dict(e) for e in raw_events),
            events_truncated=bool(obj.get("eventsTruncated", False)),
            version=int(obj["version"]),
            protocol=str(obj["protocol"]),
        )


def canonicalize_validity_explanation(explanation: HistoricalKeyValidityExplanation) -> str:
    """Deterministic bounded JSON encoding of a historical validity explanation."""
    if len(explanation.lifecycle_events) > MAX_EXPLANATION_EVENTS:
        raise TransparencyError("explanation lifecycleEvents exceeds bound")
    encoded = _canonical_json(explanation.to_dict())
    if len(encoded) > MAX_EXPLANATION_BYTES:
        raise TransparencyError("validity explanation exceeds size bound")
    return encoded.decode("utf-8")


def explain_historical_key_validity(
    directory: IssuerDirectory,
    key_id: str,
    signature_timestamp: int,
    *,
    max_events: int = MAX_EXPLANATION_EVENTS,
) -> HistoricalKeyValidityExplanation:
    """Explain historical issuer-key validity as a bounded public record.

    Reuses ``key_valid_for_historical_signature`` and ``key_was_compromised_at``
    for the underlying validity decision, attaches a stable reason code, and
    includes bounded public lifecycle event references without private evidence
    identifiers.
    """
    if max_events < 1 or max_events > MAX_EXPLANATION_EVENTS:
        raise TransparencyError(
            f"max_events must be between 1 and {MAX_EXPLANATION_EVENTS}"
        )

    valid = key_valid_for_historical_signature(directory, key_id, signature_timestamp)
    compromised_at = key_was_compromised_at(directory, key_id, signature_timestamp)
    key = directory.keys.get(key_id)

    if key is None:
        reason = HistoricalValidityReason.UNKNOWN_KEY
        compromised_later = False
    elif valid:
        compromised_later = key.status == KeyStatus.COMPROMISED and not compromised_at
        if key.status == KeyStatus.ACTIVE:
            reason = HistoricalValidityReason.VALID_ACTIVE_KEY
        elif key.status == KeyStatus.ROTATED:
            reason = HistoricalValidityReason.VALID_BEFORE_ROTATION
        elif key.status == KeyStatus.RETIRED:
            reason = HistoricalValidityReason.VALID_BEFORE_RETIREMENT
        else:
            reason = HistoricalValidityReason.VALID_BEFORE_COMPROMISE
    else:
        compromised_later = False
        if signature_timestamp < key.valid_from:
            reason = HistoricalValidityReason.BEFORE_ACTIVATION
        elif compromised_at:
            reason = HistoricalValidityReason.COMPROMISED_AT_SIGNATURE_TIME
        elif key.status == KeyStatus.ROTATED:
            reason = HistoricalValidityReason.ROTATED_BEFORE_SIGNATURE_TIME
        elif key.status == KeyStatus.RETIRED:
            reason = HistoricalValidityReason.RETIRED_BEFORE_SIGNATURE_TIME
        else:
            reason = HistoricalValidityReason.EXPIRED_BEFORE_SIGNATURE_TIME

    matching_refs = [
        LifecycleEventRef(
            event_type=ev.event_type,
            sequence=ev.sequence,
            timestamp=ev.timestamp,
            event_hash=event_hash(ev),
            key_id=ev.key_id,
            related_key_id=ev.related_key_id,
        )
        for ev in directory.events
        if ev.event_type != EventType.CHECKPOINT
        and (ev.key_id == key_id or ev.related_key_id == key_id)
    ]
    truncated = len(matching_refs) > max_events
    bounded_refs = tuple(matching_refs[:max_events])

    explanation = HistoricalKeyValidityExplanation(
        organization_identity_hash=directory.organization_identity_hash,
        key_id=key_id,
        signature_timestamp=signature_timestamp,
        valid=valid,
        reason_code=reason,
        key_status=key.status if key is not None else None,
        valid_from=key.valid_from if key is not None else None,
        valid_until=key.valid_until if key is not None else None,
        compromised_at_signature_time=compromised_at,
        compromised_later=compromised_later,
        lifecycle_events=bounded_refs,
        events_truncated=truncated,
    )
    # Enforce canonical byte-size bound fail-closed.
    canonicalize_validity_explanation(explanation)
    return explanation


def create_activation_event(
    organization_identity_hash: str,
    key_id: str,
    public_key_hash: str,
    sequence: int,
    timestamp: int,
    previous_event_hash: str | None = None,
    manifest_hash_value: str | None = None,
) -> DirectoryEvent:
    return DirectoryEvent(
        event_type=EventType.ACTIVATION,
        sequence=sequence,
        timestamp=timestamp,
        organization_identity_hash=_require_hex(
            "organizationIdentityHash", organization_identity_hash
        ),
        key_id=key_id,
        public_key_hash=_require_hex("publicKeyHash", public_key_hash),
        previous_event_hash=previous_event_hash,
        manifest_hash=manifest_hash_value,
    )


def create_rotation_event(
    organization_identity_hash: str,
    new_key_id: str,
    new_public_key_hash: str,
    predecessor_key_id: str,
    sequence: int,
    timestamp: int,
    previous_event_hash: str,
    manifest_hash_value: str | None = None,
) -> DirectoryEvent:
    return DirectoryEvent(
        event_type=EventType.ROTATION,
        sequence=sequence,
        timestamp=timestamp,
        organization_identity_hash=_require_hex(
            "organizationIdentityHash", organization_identity_hash
        ),
        key_id=new_key_id,
        public_key_hash=_require_hex("publicKeyHash", new_public_key_hash),
        previous_event_hash=previous_event_hash,
        related_key_id=predecessor_key_id,
        manifest_hash=manifest_hash_value,
    )


# ── Trust-policy simulation for captured evidence ──────────────────────────


@dataclass(frozen=True)
class TrustPolicy:
    """Immutable trust policy version for evaluating captured evidence."""

    policy_version: str
    allowed_trust_levels: frozenset[int] = frozenset({1, 2})
    allowed_privacy_scopes: frozenset[str] = frozenset(VALID_PRIVACY_SCOPES)
    require_secure_time: bool = False
    allowed_time_sources: frozenset[str] = frozenset(VALID_TIME_SOURCES)
    max_time_drift_ms: int | None = None
    allowed_integrity_claims: frozenset[str] | None = None
    require_signing_digest: bool = False
    allow_compromised_pre_compromise_key: bool = True
    allow_rotated_key: bool = True
    max_checkpoint_age_seconds: int = DEFAULT_FRESHNESS_SECONDS
    high_assurance_max_checkpoint_age_seconds: int = HIGH_ASSURANCE_FRESHNESS_SECONDS

    def __post_init__(self) -> None:
        if not isinstance(self.policy_version, str) or not self.policy_version.strip():
            raise TransparencyError("policy_version must be a non-empty string")
        if not self.allowed_trust_levels or not self.allowed_trust_levels.issubset(
            VALID_TRUST_LEVELS
        ):
            raise TransparencyError("allowed_trust_levels must be a non-empty subset of valid trust levels")
        if not self.allowed_privacy_scopes or not self.allowed_privacy_scopes.issubset(
            VALID_PRIVACY_SCOPES
        ):
            raise TransparencyError("allowed_privacy_scopes must be a non-empty subset of valid privacy scopes")
        if not self.allowed_time_sources or not self.allowed_time_sources.issubset(
            VALID_TIME_SOURCES
        ):
            raise TransparencyError("allowed_time_sources must be a non-empty subset of valid time sources")
        if self.max_time_drift_ms is not None and self.max_time_drift_ms < 0:
            raise TransparencyError("max_time_drift_ms must be non-negative")
        if self.allowed_integrity_claims is not None and (
            not self.allowed_integrity_claims
            or not self.allowed_integrity_claims.issubset(VALID_INTEGRITY_CLAIMS)
        ):
            raise TransparencyError(
                "allowed_integrity_claims must be a non-empty subset of valid integrity claims"
            )
        if self.max_checkpoint_age_seconds < 0:
            raise TransparencyError("max_checkpoint_age_seconds must be non-negative")
        if self.high_assurance_max_checkpoint_age_seconds < 0:
            raise TransparencyError("high_assurance_max_checkpoint_age_seconds must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "allowCompromisedPreCompromiseKey": self.allow_compromised_pre_compromise_key,
            "allowRotatedKey": self.allow_rotated_key,
            "allowedPrivacyScopes": sorted(self.allowed_privacy_scopes),
            "allowedTimeSources": sorted(self.allowed_time_sources),
            "allowedTrustLevels": sorted(self.allowed_trust_levels),
            "highAssuranceMaxCheckpointAgeSeconds": self.high_assurance_max_checkpoint_age_seconds,
            "maxCheckpointAgeSeconds": self.max_checkpoint_age_seconds,
            "policyVersion": self.policy_version,
            "requireSecureTime": self.require_secure_time,
            "requireSigningDigest": self.require_signing_digest,
        }
        if self.max_time_drift_ms is not None:
            d["maxTimeDriftMs"] = self.max_time_drift_ms
        if self.allowed_integrity_claims is not None:
            d["allowedIntegrityClaims"] = sorted(self.allowed_integrity_claims)
        return d


def trust_policy_hash(policy: TrustPolicy) -> str:
    """Deterministic SHA-256 digest of a canonical trust policy."""
    return _sha256_hex(_canonical_json(policy.to_dict()))


@dataclass(frozen=True)
class CapturedEvidenceSample:
    """Synthetic or captured evidence attestation bound to optional issuer key context."""

    evidence_id: str
    attestation: CaptureAttestation
    key_id: str | None = None
    signature_timestamp: int | None = None
    high_assurance: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.evidence_id, str) or not self.evidence_id.strip():
            raise TransparencyError("evidence_id must be a non-empty string")


@dataclass(frozen=True)
class PolicyEvaluationOutcome:
    """Privacy-preserving evaluation result for a single evidence sample."""

    evidence_id: str
    attestation_hash: str
    policy_version: str
    policy_hash: str
    accepted: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "attestationHash": self.attestation_hash,
            "evidenceId": self.evidence_id,
            "policyHash": self.policy_hash,
            "policyVersion": self.policy_version,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class PolicyOutcomeDiff:
    """Changed evaluation outcome between baseline and candidate trust policies."""

    evidence_id: str
    attestation_hash: str
    change_type: str  # newly_rejected | newly_accepted | reasons_changed
    baseline_accepted: bool
    candidate_accepted: bool
    baseline_reasons: tuple[str, ...]
    candidate_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "attestationHash": self.attestation_hash,
            "baselineAccepted": self.baseline_accepted,
            "baselineReasons": list(self.baseline_reasons),
            "candidateAccepted": self.candidate_accepted,
            "candidateReasons": list(self.candidate_reasons),
            "changeType": self.change_type,
            "evidenceId": self.evidence_id,
        }


@dataclass(frozen=True)
class PolicySimulationReport:
    """Non-mutating comparison report across two trust policy versions."""

    baseline_policy_version: str
    baseline_policy_hash: str
    candidate_policy_version: str
    candidate_policy_hash: str
    total_evaluated: int
    unchanged_count: int
    changed_count: int
    newly_rejected_count: int
    newly_accepted_count: int
    reason_changed_count: int
    changes: tuple[PolicyOutcomeDiff, ...]
    active_policy_mutated: bool = False
    version: int = VERSION
    protocol: str = PROTOCOL

    def to_dict(self) -> dict[str, Any]:
        return {
            "activePolicyMutated": self.active_policy_mutated,
            "baselinePolicyHash": self.baseline_policy_hash,
            "baselinePolicyVersion": self.baseline_policy_version,
            "candidatePolicyHash": self.candidate_policy_hash,
            "candidatePolicyVersion": self.candidate_policy_version,
            "changedCount": self.changed_count,
            "changes": [c.to_dict() for c in self.changes],
            "newlyAcceptedCount": self.newly_accepted_count,
            "newlyRejectedCount": self.newly_rejected_count,
            "protocol": self.protocol,
            "reasonChangedCount": self.reason_changed_count,
            "totalEvaluated": self.total_evaluated,
            "unchangedCount": self.unchanged_count,
            "version": self.version,
        }


def evaluate_captured_evidence(
    sample: CapturedEvidenceSample,
    policy: TrustPolicy,
    *,
    directory: IssuerDirectory | None = None,
    cache: DirectoryCache | None = None,
    now: int | None = None,
) -> PolicyEvaluationOutcome:
    """Evaluate a single captured evidence sample under a trust policy (fail-closed)."""
    att = sample.attestation
    reasons: list[str] = []

    if att.trust_level not in policy.allowed_trust_levels:
        reasons.append("trust_level_not_allowed")
    if att.privacy_scope not in policy.allowed_privacy_scopes:
        reasons.append("privacy_scope_not_allowed")
    if policy.require_signing_digest and not att.app_identity.signing_digest:
        reasons.append("missing_app_signing_digest")

    if policy.require_secure_time and att.secure_time is None:
        reasons.append("missing_secure_time")
    if att.secure_time is not None:
        if att.secure_time.source not in policy.allowed_time_sources:
            reasons.append("time_source_not_allowed")
        if (
            policy.max_time_drift_ms is not None
            and abs(att.secure_time.drift_ms) > policy.max_time_drift_ms
        ):
            reasons.append("time_drift_exceeded")

    if policy.allowed_integrity_claims is not None:
        claimed = att.camera_pipeline.claimed_integrity if att.camera_pipeline else None
        if claimed not in policy.allowed_integrity_claims:
            reasons.append("camera_integrity_not_allowed")

    if sample.key_id is not None:
        if directory is None:
            reasons.append("missing_issuer_directory")
        elif sample.signature_timestamp is None:
            reasons.append("missing_signature_timestamp")
        else:
            if not key_valid_for_historical_signature(
                directory, sample.key_id, sample.signature_timestamp
            ):
                reasons.append("key_invalid_at_signature_time")
            key = directory.keys.get(sample.key_id)
            if key is not None:
                if (
                    key.status == KeyStatus.COMPROMISED
                    and not policy.allow_compromised_pre_compromise_key
                ):
                    reasons.append("key_compromised_disallowed")
                if key.status == KeyStatus.ROTATED and not policy.allow_rotated_key:
                    reasons.append("rotated_key_disallowed")
                if key_was_compromised_at(directory, sample.key_id, sample.signature_timestamp):
                    reasons.append("key_compromised_at_signature_time")

    if cache is not None:
        max_age = (
            policy.high_assurance_max_checkpoint_age_seconds
            if sample.high_assurance
            else policy.max_checkpoint_age_seconds
        )
        if not cache.is_fresh(now=now, max_age=max_age):
            reasons.append("stale_directory_checkpoint")

    sorted_reasons = tuple(sorted(set(reasons)))
    return PolicyEvaluationOutcome(
        evidence_id=sample.evidence_id,
        attestation_hash=canonical_attestation_hash(att),
        policy_version=policy.policy_version,
        policy_hash=trust_policy_hash(policy),
        accepted=len(sorted_reasons) == 0,
        reasons=sorted_reasons,
    )


def simulate_trust_policy(
    samples: Iterable[CapturedEvidenceSample],
    baseline_policy: TrustPolicy,
    candidate_policy: TrustPolicy,
    *,
    directory: IssuerDirectory | None = None,
    cache: DirectoryCache | None = None,
    now: int | None = None,
) -> PolicySimulationReport:
    """Simulate a candidate trust policy against a baseline without modifying active policy.

    Evaluates each synthetic or captured attestation under both policies and
    returns a canonical report containing only the changed outcomes and summary
    counts. Both policies, the directory, and the cache are treated as read-only.
    """
    sample_list = list(samples)
    if len(sample_list) > MAX_SIMULATION_ITEMS:
        raise TransparencyError(
            f"simulation batch exceeds bound ({len(sample_list)} > {MAX_SIMULATION_ITEMS})"
        )

    seen_ids: set[str] = set()
    for s in sample_list:
        if s.evidence_id in seen_ids:
            raise TransparencyError(f"duplicate evidence_id in simulation batch: {s.evidence_id}")
        seen_ids.add(s.evidence_id)

    changes: list[PolicyOutcomeDiff] = []
    unchanged_count = 0
    newly_rejected_count = 0
    newly_accepted_count = 0
    reason_changed_count = 0

    for sample in sample_list:
        base_out = evaluate_captured_evidence(
            sample, baseline_policy, directory=directory, cache=cache, now=now
        )
        cand_out = evaluate_captured_evidence(
            sample, candidate_policy, directory=directory, cache=cache, now=now
        )

        if base_out.accepted == cand_out.accepted and base_out.reasons == cand_out.reasons:
            unchanged_count += 1
            continue

        if base_out.accepted and not cand_out.accepted:
            change_type = "newly_rejected"
            newly_rejected_count += 1
        elif not base_out.accepted and cand_out.accepted:
            change_type = "newly_accepted"
            newly_accepted_count += 1
        else:
            change_type = "reasons_changed"
            reason_changed_count += 1

        changes.append(
            PolicyOutcomeDiff(
                evidence_id=sample.evidence_id,
                attestation_hash=base_out.attestation_hash,
                change_type=change_type,
                baseline_accepted=base_out.accepted,
                candidate_accepted=cand_out.accepted,
                baseline_reasons=base_out.reasons,
                candidate_reasons=cand_out.reasons,
            )
        )

    return PolicySimulationReport(
        baseline_policy_version=baseline_policy.policy_version,
        baseline_policy_hash=trust_policy_hash(baseline_policy),
        candidate_policy_version=candidate_policy.policy_version,
        candidate_policy_hash=trust_policy_hash(candidate_policy),
        total_evaluated=len(sample_list),
        unchanged_count=unchanged_count,
        changed_count=len(changes),
        newly_rejected_count=newly_rejected_count,
        newly_accepted_count=newly_accepted_count,
        reason_changed_count=reason_changed_count,
        changes=tuple(changes),
        active_policy_mutated=False,
    )


def canonicalize_simulation_report(report: PolicySimulationReport) -> str:
    """Deterministic JSON encoding for a trust-policy simulation report."""
    return _canonical_json(report.to_dict()).decode("utf-8")


def simulation_report_hash(report: PolicySimulationReport) -> str:
    """Deterministic SHA-256 digest of a canonical trust-policy simulation report."""
    return _sha256_hex(canonicalize_simulation_report(report).encode("utf-8"))


@dataclass(frozen=True)
class KeyLifecycleChange:
    """Proposed key lifecycle transition reported by a directory import preview."""

    key_id: str
    public_key_hash: str
    previous_status: KeyStatus | None
    proposed_status: KeyStatus
    event_types: tuple[EventType, ...]
    valid_from: int
    valid_until: int | None = None
    related_key_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "eventTypes": [et.value for et in self.event_types],
            "keyId": self.key_id,
            "previousStatus": self.previous_status.value if self.previous_status else None,
            "proposedStatus": self.proposed_status.value,
            "publicKeyHash": self.public_key_hash,
            "validFrom": self.valid_from,
        }
        if self.valid_until is not None:
            d["validUntil"] = self.valid_until
        if self.related_key_id is not None:
            d["relatedKeyId"] = self.related_key_id
        return d


@dataclass(frozen=True)
class CheckpointLineage:
    """Before/after checkpoint and manifest lineage for a directory import preview."""

    organization_identity_hash: str
    current_event_count: int
    proposed_event_count: int
    added_event_count: int
    current_tree_head_hash: str
    proposed_tree_head_hash: str
    current_manifest_hash: str | None
    proposed_manifest_hash: str | None
    manifest_chain_hashes: tuple[str, ...]
    previously_seen_checkpoint_hash: str | None = None
    incoming_checkpoint_hash: str | None = None
    incoming_checkpoint_event_count: int | None = None
    incoming_checkpoint_tree_head_hash: str | None = None
    extends_current_head: bool = True

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "addedEventCount": self.added_event_count,
            "currentEventCount": self.current_event_count,
            "currentManifestHash": self.current_manifest_hash,
            "currentTreeHeadHash": self.current_tree_head_hash,
            "extendsCurrentHead": self.extends_current_head,
            "manifestChainHashes": list(self.manifest_chain_hashes),
            "organizationIdentityHash": self.organization_identity_hash,
            "proposedEventCount": self.proposed_event_count,
            "proposedManifestHash": self.proposed_manifest_hash,
            "proposedTreeHeadHash": self.proposed_tree_head_hash,
        }
        if self.previously_seen_checkpoint_hash is not None:
            d["previouslySeenCheckpointHash"] = self.previously_seen_checkpoint_hash
        if self.incoming_checkpoint_hash is not None:
            d["incomingCheckpointHash"] = self.incoming_checkpoint_hash
        if self.incoming_checkpoint_event_count is not None:
            d["incomingCheckpointEventCount"] = self.incoming_checkpoint_event_count
        if self.incoming_checkpoint_tree_head_hash is not None:
            d["incomingCheckpointTreeHeadHash"] = self.incoming_checkpoint_tree_head_hash
        return d


@dataclass(frozen=True)
class DirectoryImportPreview:
    """Non-mutating preview of a proposed issuer directory import."""

    organization_identity_hash: str
    acceptable: bool
    errors: tuple[str, ...]
    key_changes: tuple[KeyLifecycleChange, ...]
    checkpoint_lineage: CheckpointLineage
    proposed_events: tuple[DirectoryEvent, ...]
    proposed_manifests: tuple[IssuerManifest, ...]
    incoming_checkpoint: DirectoryCheckpoint | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "acceptable": self.acceptable,
            "checkpointLineage": self.checkpoint_lineage.to_dict(),
            "errors": list(self.errors),
            "keyChanges": [c.to_dict() for c in self.key_changes],
            "organizationIdentityHash": self.organization_identity_hash,
        }


def _clone_directory(directory: IssuerDirectory) -> IssuerDirectory:
    return IssuerDirectory(
        organization_identity_hash=directory.organization_identity_hash,
        events=list(directory.events),
        keys=dict(directory.keys),
        current_manifest=directory.current_manifest,
        manifests_by_hash=dict(directory.manifests_by_hash),
    )


def preview_directory_import(
    current_directory: IssuerDirectory,
    incoming_events: list[DirectoryEvent],
    *,
    incoming_manifests: list[IssuerManifest] | None = None,
    incoming_checkpoint: DirectoryCheckpoint | None = None,
    previously_seen_checkpoint: DirectoryCheckpoint | None = None,
) -> DirectoryImportPreview:
    """Preview proposed key lifecycle changes and checkpoint lineage without mutating trust state.

    Accepts either a full event log starting at sequence 0 (whose prefix must match
    `current_directory.events`) or delta events starting at `len(current_directory.events)`.
    No mutation is performed on `current_directory`; call `apply_directory_import` only
    after reviewing and accepting a valid preview.
    """
    errors: list[str] = []
    extends_current_head = True
    current_count = len(current_directory.events)
    current_head = current_directory.tree_head()
    current_mh = (
        manifest_hash(current_directory.current_manifest)
        if current_directory.current_manifest is not None
        else None
    )

    # Determine delta events while checking prefix consistency / rollback.
    delta_events: list[DirectoryEvent] = []
    if incoming_events:
        first_seq = incoming_events[0].sequence
        if current_count > 0 and first_seq == 0:
            if len(incoming_events) < current_count:
                errors.append("incoming event log shorter than current directory (rollback)")
                extends_current_head = False
            else:
                for idx in range(current_count):
                    if event_hash(incoming_events[idx]) != event_hash(current_directory.events[idx]):
                        errors.append(
                            f"incoming event log diverges from current directory at sequence {idx} (split view)"
                        )
                        extends_current_head = False
                        break
                if extends_current_head:
                    delta_events = list(incoming_events[current_count:])
        else:
            delta_events = list(incoming_events)

    # Filter out already-published manifests if a full manifest history was supplied.
    delta_manifests: list[IssuerManifest] = []
    for manifest in incoming_manifests or []:
        try:
            mh = manifest_hash(manifest)
        except TransparencyError as exc:
            errors.append(str(exc))
            continue
        if mh not in current_directory.manifests_by_hash:
            delta_manifests.append(manifest)

    candidate = _clone_directory(current_directory)
    applied_events: list[DirectoryEvent] = []
    applied_manifests: list[IssuerManifest] = []
    manifest_chain_hashes: list[str] = []

    if extends_current_head:
        for ev in delta_events:
            try:
                candidate.append_event(ev)
                applied_events.append(ev)
            except TransparencyError as exc:
                errors.append(str(exc))
                extends_current_head = False
                break

        for manifest in delta_manifests:
            try:
                mh = candidate.publish_manifest(manifest)
                applied_manifests.append(manifest)
                manifest_chain_hashes.append(mh)
            except TransparencyError as exc:
                errors.append(str(exc))
                break

    # Checkpoint lineage and rollback/equivocation checks.
    if incoming_checkpoint is not None:
        errors.extend(verify_checkpoint_consistency(candidate, incoming_checkpoint))
        if previously_seen_checkpoint is not None:
            errors.extend(detect_rollback(previously_seen_checkpoint, incoming_checkpoint))
    elif previously_seen_checkpoint is not None:
        if len(candidate.events) < previously_seen_checkpoint.event_count:
            errors.append("candidate directory shorter than previously seen checkpoint (rollback)")
            extends_current_head = False
        else:
            prefix_head = compute_tree_head(
                candidate.events[: previously_seen_checkpoint.event_count]
            )
            if prefix_head != previously_seen_checkpoint.tree_head_hash:
                errors.append(
                    "candidate directory diverges from previously seen checkpoint (split view)"
                )
                extends_current_head = False

    # Compute proposed key lifecycle changes by comparing current vs candidate state.
    events_by_key: dict[str, list[EventType]] = {}
    related_by_key: dict[str, str] = {}
    for ev in applied_events:
        if ev.event_type == EventType.CHECKPOINT:
            continue
        events_by_key.setdefault(ev.key_id, []).append(ev.event_type)
        if ev.related_key_id:
            related_by_key[ev.key_id] = ev.related_key_id
            events_by_key.setdefault(ev.related_key_id, []).append(ev.event_type)

    key_changes: list[KeyLifecycleChange] = []
    for key_id in sorted(set(current_directory.keys) | set(candidate.keys)):
        before = current_directory.keys.get(key_id)
        after = candidate.keys.get(key_id)
        if after is None:
            continue
        if before != after:
            key_changes.append(
                KeyLifecycleChange(
                    key_id=key_id,
                    public_key_hash=after.public_key_hash,
                    previous_status=before.status if before is not None else None,
                    proposed_status=after.status,
                    event_types=tuple(events_by_key.get(key_id, ())),
                    valid_from=after.valid_from,
                    valid_until=after.valid_until,
                    related_key_id=related_by_key.get(key_id),
                )
            )

    proposed_mh = (
        manifest_hash(candidate.current_manifest)
        if candidate.current_manifest is not None
        else None
    )
    lineage = CheckpointLineage(
        organization_identity_hash=current_directory.organization_identity_hash,
        current_event_count=current_count,
        proposed_event_count=len(candidate.events),
        added_event_count=len(applied_events),
        current_tree_head_hash=current_head,
        proposed_tree_head_hash=candidate.tree_head(),
        current_manifest_hash=current_mh,
        proposed_manifest_hash=proposed_mh,
        manifest_chain_hashes=tuple(manifest_chain_hashes),
        previously_seen_checkpoint_hash=(
            checkpoint_hash(previously_seen_checkpoint)
            if previously_seen_checkpoint is not None
            else None
        ),
        incoming_checkpoint_hash=(
            checkpoint_hash(incoming_checkpoint) if incoming_checkpoint is not None else None
        ),
        incoming_checkpoint_event_count=(
            incoming_checkpoint.event_count if incoming_checkpoint is not None else None
        ),
        incoming_checkpoint_tree_head_hash=(
            incoming_checkpoint.tree_head_hash if incoming_checkpoint is not None else None
        ),
        extends_current_head=extends_current_head and not errors,
    )

    return DirectoryImportPreview(
        organization_identity_hash=current_directory.organization_identity_hash,
        acceptable=len(errors) == 0,
        errors=tuple(errors),
        key_changes=tuple(key_changes),
        checkpoint_lineage=lineage,
        proposed_events=tuple(applied_events),
        proposed_manifests=tuple(applied_manifests),
        incoming_checkpoint=incoming_checkpoint,
    )


def apply_directory_import(
    directory: IssuerDirectory,
    preview: DirectoryImportPreview,
) -> IssuerDirectory:
    """Apply an accepted directory import preview to `directory` (fail-closed)."""
    if not preview.acceptable:
        raise TransparencyError(
            "cannot apply rejected directory import preview: " + "; ".join(preview.errors)
        )
    lineage = preview.checkpoint_lineage
    if directory.organization_identity_hash != preview.organization_identity_hash:
        raise TransparencyError("directory organizationIdentityHash mismatch")
    if (
        len(directory.events) != lineage.current_event_count
        or directory.tree_head() != lineage.current_tree_head_hash
    ):
        raise TransparencyError("directory state changed since preview was generated")
    current_mh = (
        manifest_hash(directory.current_manifest)
        if directory.current_manifest is not None
        else None
    )
    if current_mh != lineage.current_manifest_hash:
        raise TransparencyError("directory manifest changed since preview was generated")

    for ev in preview.proposed_events:
        directory.append_event(ev)
    for manifest in preview.proposed_manifests:
        directory.publish_manifest(manifest)
    return directory


# ── Offline issuer trust snapshot exports ──────────────────────────────────

_SNAPSHOT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "protocol",
        "version",
        "exportedAt",
        "manifests",
        "checkpointReferences",
        "policyVersions",
    }
)
_MANIFEST_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "protocol",
        "version",
        "organizationIdentityHash",
        "issuerAddress",
        "activeKeys",
        "policyHash",
        "validFrom",
        "validUntil",
        "predecessorManifestHash",
        "successorManifestHash",
        "signatureHash",
    }
)
_KEY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "keyId",
        "publicKeyHash",
        "algorithm",
        "validFrom",
        "validUntil",
        "status",
    }
)
_CHECKPOINT_REF_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "checkpointHash",
        "treeHeadHash",
        "eventCount",
        "timestamp",
        "organizationIdentityHash",
        "manifestHash",
        "signatureHash",
    }
)
_POLICY_VERSION_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "policyVersion",
        "policyHash",
        "effectiveFrom",
    }
)


def _reject_forbidden_and_unknown_keys(
    obj: Any,
    allowed: frozenset[str],
    context: str,
) -> None:
    if not isinstance(obj, dict):
        raise TransparencyError(f"{context} must be a JSON object")
    for key in obj:
        normalized = str(key).lower().replace("_", "")
        if normalized in FORBIDDEN_SNAPSHOT_FIELDS:
            raise TransparencyError(f"{context} contains forbidden private field: {key}")
        if key not in allowed:
            raise TransparencyError(f"{context} contains unsupported field: {key}")


@dataclass(frozen=True)
class PolicyVersion:
    """Public policy version identifier and canonical policy digest."""

    policy_version: str
    policy_hash: str
    effective_from: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.policy_version, str) or not self.policy_version.strip():
            raise TransparencyError("policyVersion must be a non-empty string")
        _require_hex("policyHash", self.policy_hash)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "policyHash": self.policy_hash.lower(),
            "policyVersion": self.policy_version,
        }
        if self.effective_from is not None:
            d["effectiveFrom"] = self.effective_from
        return d

    @staticmethod
    def from_dict(obj: dict[str, Any]) -> "PolicyVersion":
        _reject_forbidden_and_unknown_keys(obj, _POLICY_VERSION_ALLOWED_KEYS, "policyVersion")
        if "policyVersion" not in obj or "policyHash" not in obj:
            raise TransparencyError("policyVersion and policyHash are required")
        return PolicyVersion(
            policy_version=str(obj["policyVersion"]),
            policy_hash=_require_hex("policyHash", str(obj["policyHash"])),
            effective_from=(
                int(obj["effectiveFrom"]) if obj.get("effectiveFrom") is not None else None
            ),
        )


@dataclass(frozen=True)
class CheckpointReference:
    """Public reference to a signed directory checkpoint for offline verification."""

    checkpoint_hash: str
    tree_head_hash: str
    event_count: int
    timestamp: int
    organization_identity_hash: str
    manifest_hash: str
    signature_hash: str | None = None

    def __post_init__(self) -> None:
        _require_hex("checkpointHash", self.checkpoint_hash)
        _require_hex("treeHeadHash", self.tree_head_hash)
        _require_hex("organizationIdentityHash", self.organization_identity_hash)
        _require_hex("manifestHash", self.manifest_hash)
        if self.signature_hash is not None:
            _require_hex("signatureHash", self.signature_hash)
        if self.event_count < 0:
            raise TransparencyError("checkpointReference eventCount must be non-negative")

    @staticmethod
    def from_checkpoint(checkpoint: DirectoryCheckpoint) -> "CheckpointReference":
        return CheckpointReference(
            checkpoint_hash=checkpoint_hash(checkpoint),
            tree_head_hash=checkpoint.tree_head_hash,
            event_count=checkpoint.event_count,
            timestamp=checkpoint.timestamp,
            organization_identity_hash=checkpoint.organization_identity_hash,
            manifest_hash=checkpoint.manifest_hash,
            signature_hash=checkpoint.signature_hash,
        )

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "checkpointHash": self.checkpoint_hash.lower(),
            "eventCount": self.event_count,
            "manifestHash": self.manifest_hash.lower(),
            "organizationIdentityHash": self.organization_identity_hash.lower(),
            "timestamp": self.timestamp,
            "treeHeadHash": self.tree_head_hash.lower(),
        }
        if self.signature_hash:
            d["signatureHash"] = self.signature_hash.lower()
        return d

    @staticmethod
    def from_dict(obj: dict[str, Any]) -> "CheckpointReference":
        _reject_forbidden_and_unknown_keys(
            obj, _CHECKPOINT_REF_ALLOWED_KEYS, "checkpointReference"
        )
        required = (
            "checkpointHash",
            "treeHeadHash",
            "eventCount",
            "timestamp",
            "organizationIdentityHash",
            "manifestHash",
        )
        for req in required:
            if req not in obj:
                raise TransparencyError(f"checkpointReference missing required field: {req}")
        return CheckpointReference(
            checkpoint_hash=_require_hex("checkpointHash", str(obj["checkpointHash"])),
            tree_head_hash=_require_hex("treeHeadHash", str(obj["treeHeadHash"])),
            event_count=int(obj["eventCount"]),
            timestamp=int(obj["timestamp"]),
            organization_identity_hash=_require_hex(
                "organizationIdentityHash", str(obj["organizationIdentityHash"])
            ),
            manifest_hash=_require_hex("manifestHash", str(obj["manifestHash"])),
            signature_hash=(
                _require_hex("signatureHash", str(obj["signatureHash"]))
                if obj.get("signatureHash")
                else None
            ),
        )


@dataclass
class IssuerTrustSnapshot:
    """Offline-exportable public issuer trust snapshot.

    Contains only public manifests, checkpoint references, and policy versions.
    Evidence-specific private identifiers are never included.
    """

    exported_at: int
    manifests: list[IssuerManifest]
    checkpoint_references: list[CheckpointReference]
    policy_versions: list[PolicyVersion]
    version: int = VERSION
    protocol: str = SNAPSHOT_PROTOCOL

    def to_dict(self) -> dict[str, Any]:
        return {
            "checkpointReferences": [c.to_dict() for c in self.checkpoint_references],
            "exportedAt": self.exported_at,
            "manifests": [m.to_dict() for m in self.manifests],
            "policyVersions": [p.to_dict() for p in self.policy_versions],
            "protocol": self.protocol,
            "version": self.version,
        }

    @staticmethod
    def from_dict(obj: dict[str, Any]) -> "IssuerTrustSnapshot":
        _reject_forbidden_and_unknown_keys(obj, _SNAPSHOT_ALLOWED_KEYS, "trust snapshot")
        if obj.get("protocol") != SNAPSHOT_PROTOCOL:
            raise TransparencyError("unsupported issuer trust snapshot protocol")
        if int(obj.get("version", 0)) not in SUPPORTED_VERSIONS:
            raise TransparencyError("unsupported issuer trust snapshot version")
        if "exportedAt" not in obj:
            raise TransparencyError("trust snapshot missing required field: exportedAt")

        raw_manifests = obj.get("manifests")
        raw_checkpoints = obj.get("checkpointReferences")
        raw_policies = obj.get("policyVersions")
        if not isinstance(raw_manifests, list):
            raise TransparencyError("trust snapshot manifests must be a list")
        if not isinstance(raw_checkpoints, list):
            raise TransparencyError("trust snapshot checkpointReferences must be a list")
        if not isinstance(raw_policies, list):
            raise TransparencyError("trust snapshot policyVersions must be a list")

        manifests: list[IssuerManifest] = []
        for m_obj in raw_manifests:
            _reject_forbidden_and_unknown_keys(m_obj, _MANIFEST_ALLOWED_KEYS, "manifest")
            for k_obj in m_obj.get("activeKeys", []):
                _reject_forbidden_and_unknown_keys(k_obj, _KEY_ALLOWED_KEYS, "activeKey")
            manifests.append(IssuerManifest.from_dict(m_obj))

        checkpoints = [CheckpointReference.from_dict(c) for c in raw_checkpoints]
        policies = [PolicyVersion.from_dict(p) for p in raw_policies]

        return IssuerTrustSnapshot(
            exported_at=int(obj["exportedAt"]),
            manifests=manifests,
            checkpoint_references=checkpoints,
            policy_versions=policies,
            version=int(obj["version"]),
            protocol=str(obj["protocol"]),
        )


def canonicalize_trust_snapshot(snapshot: IssuerTrustSnapshot) -> str:
    """Deterministic JSON encoding for an offline issuer trust snapshot."""
    if snapshot.protocol != SNAPSHOT_PROTOCOL:
        raise TransparencyError("unsupported issuer trust snapshot protocol")
    if snapshot.version not in SUPPORTED_VERSIONS:
        raise TransparencyError("unsupported issuer trust snapshot version")
    if len(snapshot.manifests) > MAX_SNAPSHOT_MANIFESTS:
        raise TransparencyError("trust snapshot manifest count exceeds bound")
    if len(snapshot.checkpoint_references) > MAX_SNAPSHOT_CHECKPOINTS:
        raise TransparencyError("trust snapshot checkpoint count exceeds bound")
    if len(snapshot.policy_versions) > MAX_SNAPSHOT_POLICY_VERSIONS:
        raise TransparencyError("trust snapshot policy version count exceeds bound")
    for manifest in snapshot.manifests:
        canonicalize_manifest(manifest)
    encoded = _canonical_json(snapshot.to_dict())
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        raise TransparencyError("trust snapshot exceeds size bound")
    return encoded.decode("utf-8")


def trust_snapshot_hash(snapshot: IssuerTrustSnapshot) -> str:
    """Compute the canonical SHA-256 digest of an offline issuer trust snapshot."""
    return _sha256_hex(canonicalize_trust_snapshot(snapshot).encode("utf-8"))


def export_offline_trust_snapshot(
    directories: Iterable[IssuerDirectory],
    checkpoints: Iterable[DirectoryCheckpoint],
    policy_versions: Iterable[PolicyVersion],
    *,
    exported_at: int | None = None,
    include_historical_manifests: bool = True,
) -> IssuerTrustSnapshot:
    """Export a canonical offline issuer trust snapshot.

    Includes only public manifests, checkpoint references, and policy versions.
    Fails closed if any checkpoint is inconsistent with its directory or if
    conflicting policy versions are supplied.
    """
    dirs_by_org: dict[str, IssuerDirectory] = {}
    manifests_by_digest: dict[str, IssuerManifest] = {}

    for directory in directories:
        if directory.organization_identity_hash in dirs_by_org:
            raise TransparencyError("duplicate directory for organizationIdentityHash")
        if directory.current_manifest is None:
            raise TransparencyError(
                "cannot export trust snapshot for directory without a published manifest"
            )
        dirs_by_org[directory.organization_identity_hash] = directory
        if include_historical_manifests and directory.manifests_by_hash:
            for mh, manifest in directory.manifests_by_hash.items():
                manifests_by_digest[mh] = manifest
        else:
            mh = manifest_hash(directory.current_manifest)
            manifests_by_digest[mh] = directory.current_manifest

    checkpoint_refs_by_hash: dict[str, CheckpointReference] = {}
    for cp in checkpoints:
        directory = dirs_by_org.get(cp.organization_identity_hash)
        if directory is None:
            raise TransparencyError(
                "checkpoint references unknown organizationIdentityHash not in export"
            )
        consistency_errors = verify_checkpoint_consistency(directory, cp)
        if consistency_errors:
            raise TransparencyError(
                "inconsistent checkpoint in trust snapshot export: "
                + "; ".join(consistency_errors)
            )
        if cp.manifest_hash not in manifests_by_digest:
            raise TransparencyError(
                "checkpoint manifestHash is not present in exported manifests"
            )
        ref = CheckpointReference.from_checkpoint(cp)
        checkpoint_refs_by_hash[ref.checkpoint_hash] = ref

    policies_by_version: dict[str, PolicyVersion] = {}
    for pv in policy_versions:
        existing = policies_by_version.get(pv.policy_version)
        if existing is not None and existing.policy_hash.lower() != pv.policy_hash.lower():
            raise TransparencyError(
                f"conflicting policyHash for policyVersion {pv.policy_version}"
            )
        policies_by_version[pv.policy_version] = pv

    sorted_manifests = sorted(
        manifests_by_digest.values(),
        key=lambda m: (m.organization_identity_hash, m.valid_from, manifest_hash(m)),
    )
    sorted_checkpoints = sorted(
        checkpoint_refs_by_hash.values(),
        key=lambda c: (c.organization_identity_hash, c.event_count, c.checkpoint_hash),
    )
    sorted_policies = sorted(
        policies_by_version.values(),
        key=lambda p: (p.policy_version, p.policy_hash.lower()),
    )

    ts = int(time.time()) if exported_at is None else exported_at
    snapshot = IssuerTrustSnapshot(
        exported_at=ts,
        manifests=sorted_manifests,
        checkpoint_references=sorted_checkpoints,
        policy_versions=sorted_policies,
    )
    canonicalize_trust_snapshot(snapshot)
    return snapshot


def import_offline_trust_snapshot(
    raw: str | bytes | dict[str, Any],
) -> IssuerTrustSnapshot:
    """Decode and validate an offline issuer trust snapshot (fail-closed)."""
    if isinstance(raw, (str, bytes)):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise TransparencyError(f"invalid trust snapshot JSON: {exc}") from exc
    elif isinstance(raw, dict):
        obj = raw
    else:
        raise TransparencyError("trust snapshot input must be JSON string, bytes, or dict")

    snapshot = IssuerTrustSnapshot.from_dict(obj)
    canonicalize_trust_snapshot(snapshot)
    return snapshot


def verify_offline_trust_snapshot(snapshot: IssuerTrustSnapshot) -> list[str]:
    """Return consistency errors for an offline trust snapshot (empty = valid)."""
    errors: list[str] = []
    try:
        canonicalize_trust_snapshot(snapshot)
    except TransparencyError as exc:
        errors.append(str(exc))

    manifests_by_digest: dict[str, IssuerManifest] = {}
    for manifest in snapshot.manifests:
        try:
            mh = manifest_hash(manifest)
            manifests_by_digest[mh] = manifest
            if manifest.successor_manifest_hash is not None:
                unlinked = IssuerManifest(
                    organization_identity_hash=manifest.organization_identity_hash,
                    issuer_address=manifest.issuer_address,
                    active_keys=list(manifest.active_keys),
                    policy_hash=manifest.policy_hash,
                    valid_from=manifest.valid_from,
                    valid_until=manifest.valid_until,
                    predecessor_manifest_hash=manifest.predecessor_manifest_hash,
                    successor_manifest_hash=None,
                    signature_hash=manifest.signature_hash,
                    version=manifest.version,
                    protocol=manifest.protocol,
                )
                manifests_by_digest[manifest_hash(unlinked)] = manifest
        except TransparencyError as exc:
            errors.append(f"invalid manifest: {exc}")

    for ref in snapshot.checkpoint_references:
        manifest = manifests_by_digest.get(ref.manifest_hash)
        if manifest is None:
            errors.append(
                f"checkpoint {ref.checkpoint_hash} references missing manifest {ref.manifest_hash}"
            )
        elif manifest.organization_identity_hash != ref.organization_identity_hash:
            errors.append(
                f"checkpoint {ref.checkpoint_hash} organizationIdentityHash mismatch with manifest"
            )

    seen_policy_versions: dict[str, str] = {}
    for pv in snapshot.policy_versions:
        prev_hash = seen_policy_versions.get(pv.policy_version)
        if prev_hash is not None and prev_hash != pv.policy_hash.lower():
            errors.append(f"conflicting policyHash for policyVersion {pv.policy_version}")
        seen_policy_versions[pv.policy_version] = pv.policy_hash.lower()

    return errors


@dataclass(frozen=True)
class IssuerTrustAssessment:
    """Structured issuer trust evaluation for a single verification run."""

    key_id: str
    organization_identity_hash: str
    state: TrustState
    reason: TrustChangeReason
    verified_at: int
    signature_timestamp: int
    key_status: KeyStatus | None = None
    successor_key_id: str | None = None
    reason_hash: str | None = None
    checkpoint_event_count: int | None = None
    checkpoint_age_seconds: int | None = None
    high_assurance: bool = False
    consistency_errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "highAssurance": self.high_assurance,
            "keyId": self.key_id,
            "organizationIdentityHash": self.organization_identity_hash,
            "reason": self.reason.value,
            "signatureTimestamp": self.signature_timestamp,
            "state": self.state.value,
            "verifiedAt": self.verified_at,
        }
        if self.key_status is not None:
            d["keyStatus"] = self.key_status.value
        if self.successor_key_id is not None:
            d["successorKeyId"] = self.successor_key_id
        if self.reason_hash is not None:
            d["reasonHash"] = self.reason_hash
        if self.checkpoint_event_count is not None:
            d["checkpointEventCount"] = self.checkpoint_event_count
        if self.checkpoint_age_seconds is not None:
            d["checkpointAgeSeconds"] = self.checkpoint_age_seconds
        if self.consistency_errors:
            d["consistencyErrors"] = list(self.consistency_errors)
        return d


@dataclass(frozen=True)
class IssuerTrustChange:
    """Explains why an issuer key's trust state changed across verification runs."""

    key_id: str
    organization_identity_hash: str
    changed: bool
    previous_state: TrustState
    current_state: TrustState
    reason: TrustChangeReason
    previous_verified_at: int
    current_verified_at: int
    successor_key_id: str | None = None
    reason_hash: str | None = None
    rollback_errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "changed": self.changed,
            "currentState": self.current_state.value,
            "currentVerifiedAt": self.current_verified_at,
            "keyId": self.key_id,
            "organizationIdentityHash": self.organization_identity_hash,
            "previousState": self.previous_state.value,
            "previousVerifiedAt": self.previous_verified_at,
            "reason": self.reason.value,
        }
        if self.successor_key_id is not None:
            d["successorKeyId"] = self.successor_key_id
        if self.reason_hash is not None:
            d["reasonHash"] = self.reason_hash
        if self.rollback_errors:
            d["rollbackErrors"] = list(self.rollback_errors)
        return d


def _find_key_lifecycle_metadata(
    directory: IssuerDirectory,
    key_id: str,
) -> tuple[str | None, str | None]:
    """Return (successor_key_id, reason_hash) for a key from directory events."""
    successor_key_id: str | None = None
    reason_hash: str | None = None
    for ev in directory.events:
        if ev.event_type == EventType.ROTATION and ev.related_key_id == key_id:
            successor_key_id = ev.key_id
        if ev.key_id == key_id and ev.event_type in (EventType.COMPROMISE, EventType.RETIREMENT):
            if ev.reason_hash is not None:
                reason_hash = ev.reason_hash
    return successor_key_id, reason_hash


def _effective_key_valid_until(directory: IssuerDirectory, key: IssuerKey) -> int | None:
    """Return the tightest valid_until bound from key state or current manifest."""
    bounds: list[int] = []
    if key.valid_until is not None:
        bounds.append(key.valid_until)
    if directory.current_manifest is not None:
        for mk in directory.current_manifest.active_keys:
            if mk.key_id == key.key_id and mk.valid_until is not None:
                bounds.append(mk.valid_until)
        if directory.current_manifest.valid_until is not None:
            bounds.append(directory.current_manifest.valid_until)
    return min(bounds) if bounds else None


def assess_issuer_trust(
    directory: IssuerDirectory,
    key_id: str,
    *,
    signature_timestamp: int | None = None,
    cache: DirectoryCache | None = None,
    high_assurance: bool = False,
    now: int | None = None,
) -> IssuerTrustAssessment:
    """Evaluate issuer key trust for a verification run with an explicit reason.

    Distinguishes rotation, expiry, retirement, compromise, stale directory state,
    and directory consistency failures instead of collapsing them into a generic
    invalid-issuer outcome. Preserves fail-closed freshness for cached checkpoints.
    """
    verified_at = int(time.time()) if now is None else now
    sig_ts = verified_at if signature_timestamp is None else signature_timestamp
    cp_event_count: int | None = None
    cp_age: int | None = None

    if cache is not None:
        cp_event_count = cache.checkpoint.event_count
        cp_age = cache.age_seconds(verified_at)
        consistency_errors = verify_checkpoint_consistency(directory, cache.checkpoint)
        if consistency_errors:
            return IssuerTrustAssessment(
                key_id=key_id,
                organization_identity_hash=directory.organization_identity_hash,
                state=TrustState.UNTRUSTED,
                reason=TrustChangeReason.DIRECTORY_INCONSISTENT,
                verified_at=verified_at,
                signature_timestamp=sig_ts,
                checkpoint_event_count=cp_event_count,
                checkpoint_age_seconds=cp_age,
                high_assurance=high_assurance,
                consistency_errors=tuple(consistency_errors),
            )
        try:
            require_fresh_checkpoint(cache, high_assurance=high_assurance, now=verified_at)
        except FreshnessError:
            return IssuerTrustAssessment(
                key_id=key_id,
                organization_identity_hash=directory.organization_identity_hash,
                state=TrustState.STALE,
                reason=TrustChangeReason.STALE_DIRECTORY,
                verified_at=verified_at,
                signature_timestamp=sig_ts,
                checkpoint_event_count=cp_event_count,
                checkpoint_age_seconds=cp_age,
                high_assurance=high_assurance,
            )

    key = directory.keys.get(key_id)
    if key is None:
        return IssuerTrustAssessment(
            key_id=key_id,
            organization_identity_hash=directory.organization_identity_hash,
            state=TrustState.UNTRUSTED,
            reason=TrustChangeReason.UNKNOWN_KEY,
            verified_at=verified_at,
            signature_timestamp=sig_ts,
            checkpoint_event_count=cp_event_count,
            checkpoint_age_seconds=cp_age,
            high_assurance=high_assurance,
        )

    successor_key_id, reason_hash = _find_key_lifecycle_metadata(directory, key_id)

    if sig_ts < key.valid_from:
        return IssuerTrustAssessment(
            key_id=key_id,
            organization_identity_hash=directory.organization_identity_hash,
            state=TrustState.UNTRUSTED,
            reason=TrustChangeReason.NOT_YET_VALID,
            verified_at=verified_at,
            signature_timestamp=sig_ts,
            key_status=key.status,
            successor_key_id=successor_key_id,
            reason_hash=reason_hash,
            checkpoint_event_count=cp_event_count,
            checkpoint_age_seconds=cp_age,
            high_assurance=high_assurance,
        )

    if key.status == KeyStatus.COMPROMISED:
        state = (
            TrustState.UNTRUSTED
            if key_was_compromised_at(directory, key_id, sig_ts)
            else TrustState.HISTORICALLY_VALID
        )
        return IssuerTrustAssessment(
            key_id=key_id,
            organization_identity_hash=directory.organization_identity_hash,
            state=state,
            reason=TrustChangeReason.KEY_COMPROMISED,
            verified_at=verified_at,
            signature_timestamp=sig_ts,
            key_status=key.status,
            successor_key_id=successor_key_id,
            reason_hash=reason_hash,
            checkpoint_event_count=cp_event_count,
            checkpoint_age_seconds=cp_age,
            high_assurance=high_assurance,
        )

    if key.status == KeyStatus.ROTATED:
        state = (
            TrustState.HISTORICALLY_VALID
            if key_valid_for_historical_signature(directory, key_id, sig_ts)
            else TrustState.UNTRUSTED
        )
        return IssuerTrustAssessment(
            key_id=key_id,
            organization_identity_hash=directory.organization_identity_hash,
            state=state,
            reason=TrustChangeReason.KEY_ROTATED,
            verified_at=verified_at,
            signature_timestamp=sig_ts,
            key_status=key.status,
            successor_key_id=successor_key_id,
            reason_hash=reason_hash,
            checkpoint_event_count=cp_event_count,
            checkpoint_age_seconds=cp_age,
            high_assurance=high_assurance,
        )

    if key.status == KeyStatus.RETIRED:
        state = (
            TrustState.HISTORICALLY_VALID
            if key_valid_for_historical_signature(directory, key_id, sig_ts)
            else TrustState.UNTRUSTED
        )
        return IssuerTrustAssessment(
            key_id=key_id,
            organization_identity_hash=directory.organization_identity_hash,
            state=state,
            reason=TrustChangeReason.KEY_RETIRED,
            verified_at=verified_at,
            signature_timestamp=sig_ts,
            key_status=key.status,
            successor_key_id=successor_key_id,
            reason_hash=reason_hash,
            checkpoint_event_count=cp_event_count,
            checkpoint_age_seconds=cp_age,
            high_assurance=high_assurance,
        )

    # KeyStatus.ACTIVE — check manifest valid_from and key/manifest expiry
    if directory.current_manifest is not None and sig_ts < directory.current_manifest.valid_from:
        return IssuerTrustAssessment(
            key_id=key_id,
            organization_identity_hash=directory.organization_identity_hash,
            state=TrustState.UNTRUSTED,
            reason=TrustChangeReason.NOT_YET_VALID,
            verified_at=verified_at,
            signature_timestamp=sig_ts,
            key_status=key.status,
            checkpoint_event_count=cp_event_count,
            checkpoint_age_seconds=cp_age,
            high_assurance=high_assurance,
        )

    effective_until = _effective_key_valid_until(directory, key)
    if effective_until is not None and sig_ts >= effective_until:
        return IssuerTrustAssessment(
            key_id=key_id,
            organization_identity_hash=directory.organization_identity_hash,
            state=TrustState.UNTRUSTED,
            reason=TrustChangeReason.KEY_EXPIRED,
            verified_at=verified_at,
            signature_timestamp=sig_ts,
            key_status=key.status,
            checkpoint_event_count=cp_event_count,
            checkpoint_age_seconds=cp_age,
            high_assurance=high_assurance,
        )

    return IssuerTrustAssessment(
        key_id=key_id,
        organization_identity_hash=directory.organization_identity_hash,
        state=TrustState.TRUSTED,
        reason=TrustChangeReason.ACTIVATED,
        verified_at=verified_at,
        signature_timestamp=sig_ts,
        key_status=key.status,
        checkpoint_event_count=cp_event_count,
        checkpoint_age_seconds=cp_age,
        high_assurance=high_assurance,
    )


def compare_issuer_trust(
    previous: IssuerTrustAssessment,
    current: IssuerTrustAssessment,
    *,
    previous_checkpoint: DirectoryCheckpoint | None = None,
    current_checkpoint: DirectoryCheckpoint | None = None,
) -> IssuerTrustChange:
    """Compare two verification runs and expose the reason for any trust change."""
    if previous.organization_identity_hash != current.organization_identity_hash:
        raise TransparencyError("cannot compare trust across different organizations")
    if previous.key_id != current.key_id:
        raise TransparencyError("cannot compare trust across different keys")

    if previous_checkpoint is not None and current_checkpoint is not None:
        rollback_errors = detect_rollback(previous_checkpoint, current_checkpoint)
        if rollback_errors:
            return IssuerTrustChange(
                key_id=current.key_id,
                organization_identity_hash=current.organization_identity_hash,
                changed=True,
                previous_state=previous.state,
                current_state=TrustState.UNTRUSTED,
                reason=TrustChangeReason.DIRECTORY_INCONSISTENT,
                previous_verified_at=previous.verified_at,
                current_verified_at=current.verified_at,
                successor_key_id=current.successor_key_id,
                reason_hash=current.reason_hash,
                rollback_errors=tuple(rollback_errors),
            )

    changed = previous.state != current.state or previous.reason != current.reason
    reason = current.reason if changed else TrustChangeReason.UNCHANGED
    return IssuerTrustChange(
        key_id=current.key_id,
        organization_identity_hash=current.organization_identity_hash,
        changed=changed,
        previous_state=previous.state,
        current_state=current.state,
        reason=reason,
        previous_verified_at=previous.verified_at,
        current_verified_at=current.verified_at,
        successor_key_id=current.successor_key_id,
        reason_hash=current.reason_hash,
    )
