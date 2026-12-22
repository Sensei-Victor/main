from __future__ import annotations

try:
    from analytics.config import (
        ANALYTICS_CONFIG_SCHEMA_VERSION,
        ANALYTICS_ROLLOUT_PHASE,
        AnalyticsConfig,
        AnalyticsFeatureFlags,
        AnalyticsLimits,
        AnalyticsPersistenceConfig,
        AnalyticsRolloutConfig,
        CryptoDomainVersion,
        DimensionConfig,
        ExportConfig,
        SamplingConfig,
        load_analytics_config,
    )
except Exception:
    pass

try:
    from analytics.events import (
        ANALYTICS_EVENT_SCHEMA_VERSION,
        EVENT_ALLOWLIST,
        EVENT_CATEGORIES,
        EventAllowlist,
        EventCategory,
        EventLifecycleState,
        EventOperationStatus,
        EventPayload,
        TrackedEvent,
        create_event,
        event_is_allowed,
        transition_event_state,
    )
except Exception:
    pass

try:
    from analytics.consent import (
        CONSENT_GRACE_PERIOD_SECONDS,
        CONSENT_SCHEMA_VERSION,
        ConsentDecision,
        ConsentManager,
        ConsentSource,
        ConsentState,
        ConsentStatus,
        DEFAULT_CONSENT_STATE,
    )
except Exception:
    pass

try:
    from analytics.session_protection import (
        MAX_REPLAY_WINDOW_SECONDS,
        NONCE_TTL_SECONDS,
        REPLAY_PROTECTION_VERSION,
        SessionReplayError,
        SessionReplayGuard,
        SessionReplayOutcome,
    )
except Exception:
    pass

try:
    from analytics.sampling import (
        SAMPLING_DOMAIN_VERSION,
        SamplingDecision,
        SamplingOutcome,
        Sampler,
        compute_sampling_token,
        deterministic_sample_decision,
    )
except Exception:
    pass

try:
    from analytics.redaction import (
        CRYPTO_DOMAIN_VERSION,
        DEFAULT_CAP_BYTES,
        DEFAULT_MAX_DEPTH,
        DEFAULT_MAX_TOTAL_NODES,
        DURABLE_LEAK_CATEGORIES,
        PROOF_PAYLOAD_KEY_HINTS,
        RedactionConfig,
        RedactionEngine,
        RedactionOutcome,
        RedactionPatterns,
        SENSITIVE_FIELD_CATEGORIES,
        WALLET_SIGNATURE_KEY_HINTS,
        WITNESS_MEDIA_KEY_HINTS,
        cap_value_bytes,
        stable_encode_key,
        versioned_domain_tag,
    )
except Exception:
    pass

try:
    from analytics.log_processor import (
        ALLOWED_DIMENSION_VOCABULARY,
        EXPORT_LOG_VERSION,
        ErrorTelemetryConfig,
        LogEntry,
        LogProcessor,
        export_json_logs,
        import_json_logs,
        import_json_logs_with_report,
        is_evidence_hash,
        is_raw_filename,
        sanitize_error_context,
        validate_dimension,
        validate_log_export_safety,
    )
except Exception:
    pass

try:
    from analytics.metrics_collector import (
        AnalyticsOperationalMetrics,
        MetricDomain,
        RecoverySignal,
        SaturationSignal,
        operational_collector,
    )
except Exception:
    pass

try:
    from analytics.export_manager import (
        DELETION_PREVIEW_POLICY_DEFAULT,
        DELETION_PREVIEW_SCHEMA_VERSION,
        DeletionPreviewBucket,
        DeletionPreviewPolicy,
        DeletionPreviewResult,
        EXCLUDED_SENSITIVE_CLASSES,
        EXPORT_FORMAT_VERSION,
        EXPORT_POLICY_DEFAULT,
        MANIFEST_DIGEST_PREFIX,
        TENANT_EXPORT_MANIFEST_VERSION,
        VERIFY_MAX_COMPRESSED_PAYLOAD_CHARS,
        VERIFY_MAX_DECOMPRESSED_PAYLOAD_BYTES,
        ExportArtifact,
        ExportManager,
        ExportPolicy,
        TenantAuthorizationError,
        TenantExportManifest,
        build_tenant_export_manifest,
        compute_manifest_digest,
        compute_redaction_policy_digest,
        inspect_export_payload,
        is_sensitive_record_class,
        verify_tenant_export_manifest,
    )
except Exception:
    pass

try:
    from analytics.analytics_engine import (
        AnalyticsEngine,
        AnalyticsError,
        EngineHealthSnapshot,
        RequestContext,
        get_engine,
        set_engine,
    )
except Exception:
    pass

try:
    from analytics.routes import register_analytics_routes
except Exception:
    pass

try:
    from analytics.redaction_policy_diff import (
        FieldDiff,
        PolicyComparisonReport,
        RecordComparison,
        RedactionPolicyRevision,
        build_synthetic_analytics_records,
        compare_redaction_policies,
        load_policy_revision,
    )
except Exception:
    pass

__all__ = [
    "ANALYTICS_CONFIG_SCHEMA_VERSION",
    "ANALYTICS_ROLLOUT_PHASE",
    "AnalyticsConfig",
    "AnalyticsFeatureFlags",
    "AnalyticsLimits",
    "AnalyticsPersistenceConfig",
    "AnalyticsRolloutConfig",
    "CryptoDomainVersion",
    "DimensionConfig",
    "ExportConfig",
    "SamplingConfig",
    "load_analytics_config",
    "ANALYTICS_EVENT_SCHEMA_VERSION",
    "EVENT_ALLOWLIST",
    "EVENT_CATEGORIES",
    "EventAllowlist",
    "EventCategory",
    "EventLifecycleState",
    "EventOperationStatus",
    "EventPayload",
    "TrackedEvent",
    "create_event",
    "event_is_allowed",
    "transition_event_state",
    "CONSENT_GRACE_PERIOD_SECONDS",
    "CONSENT_SCHEMA_VERSION",
    "ConsentDecision",
    "ConsentManager",
    "ConsentSource",
    "ConsentState",
    "ConsentStatus",
    "DEFAULT_CONSENT_STATE",
    "MAX_REPLAY_WINDOW_SECONDS",
    "NONCE_TTL_SECONDS",
    "REPLAY_PROTECTION_VERSION",
    "SessionReplayError",
    "SessionReplayGuard",
    "SessionReplayOutcome",
    "SAMPLING_DOMAIN_VERSION",
    "SamplingDecision",
    "SamplingOutcome",
    "Sampler",
    "compute_sampling_token",
    "deterministic_sample_decision",
    "CRYPTO_DOMAIN_VERSION",
    "DEFAULT_CAP_BYTES",
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_TOTAL_NODES",
    "DURABLE_LEAK_CATEGORIES",
    "PROOF_PAYLOAD_KEY_HINTS",
    "RedactionConfig",
    "RedactionEngine",
    "RedactionOutcome",
    "RedactionPatterns",
    "SENSITIVE_FIELD_CATEGORIES",
    "WALLET_SIGNATURE_KEY_HINTS",
    "WITNESS_MEDIA_KEY_HINTS",
    "cap_value_bytes",
    "stable_encode_key",
    "versioned_domain_tag",
    "EXPORT_LOG_VERSION",
    "ALLOWED_DIMENSION_VOCABULARY",
    "ErrorTelemetryConfig",
    "LogEntry",
    "LogProcessor",
    "export_json_logs",
    "import_json_logs",
    "import_json_logs_with_report",
    "is_evidence_hash",
    "is_raw_filename",
    "sanitize_error_context",
    "validate_dimension",
    "validate_log_export_safety",
    "AnalyticsOperationalMetrics",
    "MetricDomain",
    "RecoverySignal",
    "SaturationSignal",
    "operational_collector",
    "DELETION_PREVIEW_POLICY_DEFAULT",
    "DELETION_PREVIEW_SCHEMA_VERSION",
    "DeletionPreviewBucket",
    "DeletionPreviewPolicy",
    "DeletionPreviewResult",
    "EXCLUDED_SENSITIVE_CLASSES",
    "EXPORT_FORMAT_VERSION",
    "MANIFEST_DIGEST_PREFIX",
    "TENANT_EXPORT_MANIFEST_VERSION",
    "VERIFY_MAX_COMPRESSED_PAYLOAD_CHARS",
    "VERIFY_MAX_DECOMPRESSED_PAYLOAD_BYTES",
    "ExportArtifact",
    "ExportManager",
    "ExportPolicy",
    "EXPORT_POLICY_DEFAULT",
    "TenantAuthorizationError",
    "TenantExportManifest",
    "build_tenant_export_manifest",
    "compute_manifest_digest",
    "compute_redaction_policy_digest",
    "inspect_export_payload",
    "is_sensitive_record_class",
    "verify_tenant_export_manifest",
    "AnalyticsEngine",
    "AnalyticsError",
    "EngineHealthSnapshot",
    "RequestContext",
    "get_engine",
    "set_engine",
    "register_analytics_routes",
    "FieldDiff",
    "PolicyComparisonReport",
    "RecordComparison",
    "RedactionPolicyRevision",
    "build_synthetic_analytics_records",
    "compare_redaction_policies",
    "load_policy_revision",
]
