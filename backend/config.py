from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from register_auth import ScopedKey, parse_scoped_keys


@dataclass(frozen=True)
class AppConfig:
    app_env: str
    def redacted_summary(self) -> dict[str, Any]:
        """Return a dict representation of the config where secret fields are redacted.
        Secret fields (API keys, endpoints, tokens) are replaced with a boolean indicating
        presence (True if set, False otherwise). Non‑secret fields retain their original
        values.
        """
        from dataclasses import asdict
        secret_fields = {
            "metrics_token",
            "tracing_endpoint",
            "register_api_key",
            "register_api_key_previous",
        }
        raw = asdict(self)
        for field in secret_fields:
            if field in raw:
                raw[field] = raw[field] is not None
        return raw
    cors_origins: list[str]
    max_content_length: int
    max_video_bytes: int
    max_json_bytes: int
    max_metadata_bytes: int
    expose_metadata_header: bool
    noir_worker_enabled: bool
    security_headers_enabled: bool
    ratelimit_enabled: bool
    trusted_proxies: list[str]
    ratelimit_embed: str
    ratelimit_extract: str
    ratelimit_silent_witness: str
    ratelimit_aggregate_proof: str
    ratelimit_register: str
    ratelimit_upload_session: str
    ratelimit_upload_chunk: str
    ratelimit_verify: str
    release_id: str
    release_network: str
    metrics_enabled: bool
    metrics_token: str | None
    metrics_path: str
    tracing_enabled: bool
    tracing_service_name: str
    tracing_endpoint: str | None
    tracing_sample_ratio: float
    tracing_export_timeout_seconds: float
    register_api_key: str | None
    register_api_key_expires: datetime | None
    register_api_key_previous: str | None
    register_api_key_previous_expires: datetime | None
    retention_worker_enabled: bool
    retention_interval_seconds: int
    retention_batch_size: int
    retention_classes: dict[str, int]
    max_concurrent_requests: int
    max_queue_size: int
    max_concurrent_per_identity: int
    admission_timeout_seconds: float
    verifier_cache_max_size: int
    verifier_cache_positive_ttl_seconds: float
    verifier_cache_negative_ttl_seconds: float
    # Stego process pool and resource limits
    stego_memory_limit_bytes: int = 536_870_912
    stego_cpu_limit_seconds: int = 60
    stego_pool_max_workers: int = 4
    max_batch_size: int = 100
    # Noir proof generation timeout
    noir_proof_timeout_seconds: int = 180
    # External evidence fetch safety bounds
    external_fetch_connect_timeout_seconds: float = 5.0
    external_fetch_read_timeout_seconds: float = 10.0
    external_fetch_max_response_bytes: int = 65_536
    # Owner-scoped credentials: each key may only register its own sourceAddress.
    register_scoped_keys: tuple[ScopedKey, ...] = ()
    job_file_ttl_seconds: int = 86_400
    # Processing deadlines; 0 disables each one (the default, today's behaviour).
    job_queue_ttl_seconds: int = 0
    job_execution_timeout_seconds: int = 0
    retention_blob_gc_enabled: bool = False
    retention_unreferenced_blobs_enabled: bool = False
    retention_dry_run: bool = False
    # None falls back to MAX_VIDEO_BYTES; zero allows no file payload.
    upload_max_bytes: int | None = None
    # Per-tenant temporary upload storage budget in bytes (None = unlimited).
    # This limits the total temporary disk space a single tenant can reserve
    # for in-flight uploads.
    upload_temp_budget_bytes: int | None = None
    # Index rebuild dry-run: build a temporary projection and report diffs only.
    index_rebuild_dry_run_enabled: bool = False
    index_rebuild_dry_run_max_events: int = 100_000
    # Public receipt signing-key history: bounded number of entries served by the
    # read-only key-history endpoint. Public keys only; never private material.
    receipt_key_history_max_entries: int = 100

    registration_reconcile_state_dir: str = ""
    stellar_network_passphrase: str = ""
    upload_session_ttl_seconds: int = 3600



def load_config() -> AppConfig:
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    cors_origins = _csv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    if "*" in cors_origins:
        if app_env == "production":
            raise RuntimeError("Wildcard CORS origins are not permitted in production")
        if os.getenv("ALLOW_WILDCARD_CORS") != "true":
            raise RuntimeError("Wildcard CORS requires ALLOW_WILDCARD_CORS=true")

    register_api_key = _api_key_env("REGISTER_API_KEY")
    register_api_key_expires = _datetime_env("REGISTER_API_KEY_EXPIRES")
    register_api_key_previous = _api_key_env("REGISTER_API_KEY_PREVIOUS")
    register_api_key_previous_expires = _datetime_env("REGISTER_API_KEY_PREVIOUS_EXPIRES")
    if register_api_key_previous is not None and register_api_key is None:
        raise RuntimeError("REGISTER_API_KEY is required when REGISTER_API_KEY_PREVIOUS is set")
    if register_api_key_previous_expires is not None and register_api_key_previous is None:
        raise RuntimeError(
            "REGISTER_API_KEY_PREVIOUS is required when REGISTER_API_KEY_PREVIOUS_EXPIRES is set"
        )

    return AppConfig(
        app_env=app_env,
        cors_origins=cors_origins,
        max_content_length=_int_env("MAX_CONTENT_LENGTH", 314_572_800),
        max_video_bytes=_int_env("MAX_VIDEO_BYTES", 262_144_000),
        max_json_bytes=_int_env("MAX_JSON_BYTES", 1_048_576),
        max_metadata_bytes=_int_env("MAX_METADATA_BYTES", 16_384),
        expose_metadata_header=_bool_env("EXPOSE_METADATA_HEADER", False),
        noir_worker_enabled=_bool_env("NOIR_WORKER_ENABLED", app_env != "production"),
        security_headers_enabled=_bool_env("SECURITY_HEADERS_ENABLED", True),
        ratelimit_enabled=_bool_env("RATELIMIT_ENABLED", True),
        # Real client IP resolution behind proxies; empty list trusts no proxy.
        trusted_proxies=_csv("TRUSTED_PROXIES", ""),
        # Per-client rate limits (flask-limiter "N per <window>" strings).
        ratelimit_embed=_str_env("RATELIMIT_EMBED") or "30 per minute",
        ratelimit_extract=_str_env("RATELIMIT_EXTRACT") or "30 per minute",
        ratelimit_silent_witness=_str_env("RATELIMIT_SILENT_WITNESS") or "20 per minute",
        ratelimit_aggregate_proof=_str_env("RATELIMIT_AGGREGATE_PROOF") or "10 per minute",
        ratelimit_register=_str_env("RATELIMIT_REGISTER") or "30 per minute",
        ratelimit_upload_session=_str_env("RATELIMIT_UPLOAD_SESSION") or "60 per minute",
        ratelimit_upload_chunk=_str_env("RATELIMIT_UPLOAD_CHUNK") or "240 per minute",
        ratelimit_verify=_str_env("RATELIMIT_VERIFY") or "30 per minute",
        release_id=_release_id(os.getenv("HARPOCRATES_RELEASE_ID", "harpocrates-1.0.0")),
        release_network=_release_network(os.getenv("HARPOCRATES_RELEASE_NETWORK", "testnet")),
        metrics_enabled=_bool_env("METRICS_ENABLED", True),
        metrics_token=_str_env("METRICS_TOKEN"),
        metrics_path=os.getenv("METRICS_PATH", "/metrics").strip(),
        tracing_enabled=_bool_env("OTEL_ENABLED", False),
        tracing_service_name=_str_env("OTEL_SERVICE_NAME") or "harpocrates-backend",
        tracing_endpoint=_str_env("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"),
        tracing_sample_ratio=_sample_ratio_env("OTEL_TRACES_SAMPLER_ARG", 0.1),
        tracing_export_timeout_seconds=_float_env("OTEL_EXPORT_TIMEOUT_SECONDS", 5.0),
        register_api_key=register_api_key,
        register_api_key_expires=register_api_key_expires,
        register_api_key_previous=register_api_key_previous,
        register_api_key_previous_expires=register_api_key_previous_expires,
        retention_worker_enabled=_bool_env("RETENTION_WORKER_ENABLED", False),
        retention_interval_seconds=_int_env("RETENTION_INTERVAL_SECONDS", 3600),
        retention_batch_size=_retention_batch_size_env(),
        retention_classes={"default": 30, "short": 7, "long": 365},
        max_concurrent_requests=_int_env("MAX_CONCURRENT_REQUESTS", 50),
        max_queue_size=_int_env("MAX_QUEUE_SIZE", 100),
        max_batch_size=_int_env("MAX_BATCH_SIZE", 100),
        max_concurrent_per_identity=_int_env("MAX_CONCURRENT_PER_IDENTITY", 5),
        admission_timeout_seconds=_float_env("ADMISSION_TIMEOUT_SECONDS", 5.0),
        verifier_cache_max_size=_int_env("VERIFIER_CACHE_MAX_SIZE", 10000),
        verifier_cache_positive_ttl_seconds=_float_env("VERIFIER_CACHE_POSITIVE_TTL_SECONDS", 86400.0),
        verifier_cache_negative_ttl_seconds=_float_env("VERIFIER_CACHE_NEGATIVE_TTL_SECONDS", 300.0),
        stego_memory_limit_bytes=_bounded_int_env(
            "STEGO_MEMORY_LIMIT_BYTES",
            STEGO_MEMORY_LIMIT_BYTES_DEFAULT,
            min_value=STEGO_MEMORY_LIMIT_BYTES_MIN,
            max_value=STEGO_MEMORY_LIMIT_BYTES_MAX,
        ),
        stego_cpu_limit_seconds=_bounded_int_env(
            "STEGO_CPU_LIMIT_SECONDS",
            STEGO_CPU_LIMIT_SECONDS_DEFAULT,
            min_value=STEGO_CPU_LIMIT_SECONDS_MIN,
            max_value=STEGO_CPU_LIMIT_SECONDS_MAX,
        ),
        stego_pool_max_workers=_bounded_int_env(
            "STEGO_POOL_MAX_WORKERS",
            STEGO_POOL_MAX_WORKERS_DEFAULT,
            min_value=STEGO_POOL_MAX_WORKERS_MIN,
            max_value=STEGO_POOL_MAX_WORKERS_MAX,
        ),
        noir_proof_timeout_seconds=_bounded_int_env(
            "NOIR_PROOF_TIMEOUT_SECONDS",
            NOIR_PROOF_TIMEOUT_SECONDS_DEFAULT,
            min_value=NOIR_PROOF_TIMEOUT_SECONDS_MIN,
            max_value=NOIR_PROOF_TIMEOUT_SECONDS_MAX,
        ),
        external_fetch_connect_timeout_seconds=_float_env("EXTERNAL_FETCH_CONNECT_TIMEOUT_SECONDS", 5.0),
        external_fetch_read_timeout_seconds=_float_env("EXTERNAL_FETCH_READ_TIMEOUT_SECONDS", 10.0),
        external_fetch_max_response_bytes=_int_env("EXTERNAL_FETCH_MAX_RESPONSE_BYTES", 65_536),
        register_scoped_keys=parse_scoped_keys(_str_env("REGISTER_SCOPED_KEYS")),
        job_file_ttl_seconds=_job_file_ttl_env(),
        job_queue_ttl_seconds=_job_file_ttl_env(
            "HARPOCRATES_JOB_QUEUE_TTL_SECONDS", JOB_QUEUE_TTL_SECONDS_DEFAULT
        ),
        job_execution_timeout_seconds=_job_file_ttl_env(
            "HARPOCRATES_JOB_EXECUTION_TIMEOUT_SECONDS", JOB_EXECUTION_TIMEOUT_SECONDS_DEFAULT
        ),
        retention_blob_gc_enabled=_blob_gc_enabled_env(),
        retention_unreferenced_blobs_enabled=_blob_gc_enabled_env(),
        retention_dry_run=_bool_env("HARPOCRATES_RETENTION_DRY_RUN", False),
        upload_max_bytes=_optional_nonnegative_int_env("UPLOAD_MAX_BYTES"),
        registration_reconcile_state_dir=_str_env("HARPOCRATES_REGISTRATION_RECONCILE_DIR") or "",
        stellar_network_passphrase=(
            _str_env("STELLAR_NETWORK_PASSPHRASE")
            or _str_env("HARPOCRATES_NETWORK_PASSPHRASE")
            or ""
        ),
        upload_temp_budget_bytes=_optional_nonnegative_int_env("UPLOAD_TEMP_BUDGET_BYTES"),
        index_rebuild_dry_run_enabled=_bool_env("INDEX_REBUILD_DRY_RUN_ENABLED", False),
        index_rebuild_dry_run_max_events=_int_env("INDEX_REBUILD_DRY_RUN_MAX_EVENTS", 100_000),
        receipt_key_history_max_entries=_int_env("RECEIPT_KEY_HISTORY_MAX_ENTRIES", 100),
        upload_session_ttl_seconds=_upload_session_ttl_env(),
    )



def _upload_chunk_bytes() -> int:
    """Load UPLOAD_CHUNK_BYTES clamped into the supported streaming range."""
    raw = os.getenv("UPLOAD_CHUNK_BYTES")
    if raw is None or not raw.strip():
        return 65_536
    parsed = int(raw)
    if parsed < 4_096:
        return 4_096
    if parsed > 1_048_576:
        return 1_048_576
    return parsed


def _csv(name: str, default: str) -> list[str]:
    value = os.getenv(name, default)
    return [item.strip() for item in value.split(",") if item.strip()]


def _optional_nonnegative_int_env(name: str) -> int | None:
    value = os.getenv(name)
    if value is None:
        return None
    try:
        parsed = int(value)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a non-negative integer") from exc
    if parsed < 0:
        raise RuntimeError(f"{name} must be a non-negative integer")
    return parsed


STEGO_MEMORY_LIMIT_BYTES_DEFAULT = 536_870_912
STEGO_MEMORY_LIMIT_BYTES_MIN = 16_777_216
STEGO_MEMORY_LIMIT_BYTES_MAX = 17_179_869_184

STEGO_CPU_LIMIT_SECONDS_DEFAULT = 60
STEGO_CPU_LIMIT_SECONDS_MIN = 1
STEGO_CPU_LIMIT_SECONDS_MAX = 3600

STEGO_POOL_MAX_WORKERS_DEFAULT = 4
STEGO_POOL_MAX_WORKERS_MIN = 1
STEGO_POOL_MAX_WORKERS_MAX = 64

NOIR_PROOF_TIMEOUT_SECONDS_DEFAULT = 180
NOIR_PROOF_TIMEOUT_SECONDS_MIN = 1
NOIR_PROOF_TIMEOUT_SECONDS_MAX = 3600


def _bounded_int_env(
    name: str,
    default: int,
    *,
    min_value: int,
    max_value: int,
) -> int:
    """Parse an integer environment variable within [min_value, max_value].

    Raises RuntimeError naming only the variable (never its raw value) when
    malformed or out of range.
    """
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip())
    except ValueError as exc:
        raise RuntimeError(
            f"{name} must be an integer between {min_value} and {max_value}"
        ) from exc
    if parsed < min_value or parsed > max_value:
        raise RuntimeError(
            f"{name} must be between {min_value} and {max_value}"
        )
    return parsed


def _int_env(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    parsed = int(value)
    if parsed <= 0:
        raise RuntimeError(f"{name} must be positive")
    return parsed


def _bool_env(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _release_id(value: str) -> str:
    if value != "harpocrates-1.0.0":
        raise RuntimeError("HARPOCRATES_RELEASE_ID is not a supported compatibility release")
    return value


def _release_network(value: str) -> str:
    if value not in {"local", "testnet", "mainnet"}:
        raise RuntimeError("HARPOCRATES_RELEASE_NETWORK must be local, testnet, or mainnet")
    return value


def _str_env(name: str) -> str | None:
    value = os.getenv(name)
    if value is None or not value.strip():
        return None
    return value.strip()


def _api_key_env(name: str) -> str | None:
    """Load an API key without ever exposing its value in a config error."""
    value = _str_env(name)
    if value is None:
        return None
    if len(value) > 4096:
        raise RuntimeError(f"{name} is too long")
    return value


def _datetime_env(name: str) -> datetime | None:
    """Parse an optional UTC expiry, accepting ISO-8601 ``Z`` timestamps."""
    value = _str_env(name)
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise RuntimeError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _float_env(name: str, default: float) -> float:
    value = os.getenv(name)
    if value is None:
        return default
    parsed = float(value)
    if parsed <= 0.0:
        raise RuntimeError(f"{name} must be positive")
    return parsed


def _sample_ratio_env(name: str, default: float) -> float:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        parsed = float(value)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be between 0 and 1") from exc
    if not 0.0 <= parsed <= 1.0:
        raise RuntimeError(f"{name} must be between 0 and 1")
    return parsed


# Retention worker batch bounds. The upper bound must match
# db.RETENTION_BATCH_MAX_SIZE, which clamps the value again at the SQL layer.
RETENTION_BATCH_SIZE_DEFAULT = 100
RETENTION_BATCH_SIZE_MAX = 5000


def _retention_batch_size_env(name: str = "HARPOCRATES_RETENTION_BATCH_SIZE", default: int = RETENTION_BATCH_SIZE_DEFAULT) -> int:
    """Load HARPOCRATES_RETENTION_BATCH_SIZE clamped to the 1..5000 range."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer") from exc
    return max(1, min(parsed, RETENTION_BATCH_SIZE_MAX))


JOB_FILE_TTL_SECONDS_DEFAULT = 86_400
# Queue expiry (time a job may wait as ``pending``) and execution timeout (time a
# leased job may run) are separate limits. 0 disables a limit.
JOB_QUEUE_TTL_SECONDS_DEFAULT = 0
JOB_EXECUTION_TIMEOUT_SECONDS_DEFAULT = 0


def _job_file_ttl_env(
    name: str = "HARPOCRATES_JOB_FILE_TTL_SECONDS",
    default: int = JOB_FILE_TTL_SECONDS_DEFAULT,
) -> int:
    """Load a non-negative integer seconds setting.

    Defaults to HARPOCRATES_JOB_FILE_TTL_SECONDS (24h = 86400s); also used for
    HARPOCRATES_JOB_QUEUE_TTL_SECONDS and HARPOCRATES_JOB_EXECUTION_TIMEOUT_SECONDS.
    """
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer") from exc
    if parsed < 0:
        raise RuntimeError(f"{name} must be non-negative")
    return parsed


def _blob_gc_enabled_env() -> bool:
    """Return whether blob garbage collection is enabled in retention worker."""
    for var in (
        "RETENTION_BLOB_GC_ENABLED",
        "HARPOCRATES_RETENTION_BLOB_GC_ENABLED",
        "RETENTION_UNREFERENCED_BLOBS_ENABLED",
        "HARPOCRATES_RETENTION_UNREFERENCED_BLOBS_ENABLED",
    ):
        val = os.getenv(var)
        if val is not None:
            return val.strip().lower() in {"1", "true", "yes", "on"}
    return False


UPLOAD_SESSION_TTL_SECONDS_DEFAULT = 3600


def _upload_session_ttl_env(
    name: str = "UPLOAD_SESSION_TTL_SECONDS",
    default: int = UPLOAD_SESSION_TTL_SECONDS_DEFAULT,
) -> int:
    """Load UPLOAD_SESSION_TTL_SECONDS (or HARPOCRATES_UPLOAD_SESSION_TTL_SECONDS)."""
    raw = os.getenv(name) or os.getenv("HARPOCRATES_UPLOAD_SESSION_TTL_SECONDS")
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer") from exc
    if parsed < 0:
        raise RuntimeError(f"{name} must be non-negative")
    return parsed

