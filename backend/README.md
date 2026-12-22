# Harpocrates Video Service

Flask service for video proof packaging, steganographic metadata extraction,
and local developer proof tooling.

## Webhooks

Outbound webhook request fields, headers, HMAC-SHA-256 signature verification,
replay guidance, and retry/backoff behaviour are documented in
[Webhook delivery and signature verification](docs/webhooks.md).

Every delivery carries `X-Harpocrates-Delivery` (the delivery ID, stable across
retries) and `X-Harpocrates-Attempt` (`retry_count + 1`), plus
`X-Harpocrates-Event` when the payload has an `event_type`. Receivers can use
them to deduplicate and route calls without parsing the body.

## Steganography

`POST /api/stego/embed` accepts a video and JSON metadata, then returns an
embedded `video/mp4` artifact. The encoder writes two layers:

- border encoding for lossy-transcode-tolerant recovery
- LSB encoding as a secondary fallback

Response headers include the source video hash, embedded video hash, and
canonical metadata hash. The frontend registers the embedded video hash on
Stellar.

### Canonical metadata hash

The canonical metadata hash is the SHA-256 of the metadata serialized as
compact JSON (`separators=(",", ":")`) with sorted keys. The same bytes are
what gets embedded in the envelope. Two rules keep one statement mapped to
one hash:

- **Hex digest fields are lowercased.** `sourceHash` and `proofId` accept
  either upper- or lowercase hex on input. Before hashing and embedding they
  are folded to lowercase, so `AB…` and `ab…` hash the same. Other fields
  keep their case. Lowercase input hashes exactly as it did before this rule.
- **Non-finite numbers are rejected.** `NaN`, `Infinity` and `-Infinity`
  (including overflowing literals such as `1e999`) are not valid JSON. They
  are rejected anywhere in the metadata, nested values and unknown v2 fields
  included, with `400 METADATA_INVALID_FIELD`. `field` is set only when the
  value sits under a known base field (for example `version`); unknown key
  names are never echoed. Envelopes that carry such values unpack as
  "no metadata".

Compatibility: a hash recorded before this change for metadata whose
`sourceHash` or `proofId` was submitted in upper- or mixed-case will not match
the hash recomputed now. Recompute it from the lowercased statement.

`POST /api/stego/extract` reads the embedded artifact, hashes the received file,
and returns extracted Harpocrates metadata when present.

### Probed video frame-buffer budget

Before decoding or allocating raw RGB24 frame buffers, `_probe_video` validates
the container's reported `width` and `height` against `MAX_VIDEO_FRAME_PIXELS`
(`7680 * 4320` = `33,177,600` pixels, 8K UHD):

- Zero, negative, missing, or non-integer dimensions are rejected with
  `400 METADATA_INVALID_FIELD`.
- Dimensions whose product `width * height` exceeds `MAX_VIDEO_FRAME_PIXELS`
  are rejected with `413 METADATA_OVERSIZED`.
- Error messages are static and never echo container-supplied values.

## Receipt Signing-Key History

`GET /api/receipts/signing-keys` returns the public receipt signing-key history
as a bounded, read-only list. Each entry carries the public key, its
`valid_from` and `valid_until` validity interval, and a key identifier. The
endpoint never exposes or loads private signing material; signing remains
owned by the frontend.


## Configuration

This section documents common environment variables used to configure the
Harpocrates backend service. The committed example also includes optional
runtime settings outside this table; the validator below keeps its keys
aligned with backend code.

Check the committed backend and frontend environment examples against the
variables consumed by their runtime source with:

```bash
python devx/validate_example_env.py
```

The checker reads only the two `.env.example` files and application source. It
does not open local `.env` files or read process environment variables, and
reports key names only.

| Variable Name | Type | Default | Bounds | Purpose | Secret? | Required in Production? |
|---------------|------|---------|--------|---------|---------|-------------------------|
| Variable Name | Type | Default | Bounds | Purpose | Secret? | Required in Production? |
|---------------|------|---------|--------|---------|---------|-------------------------|
| ADMISSION_TIMEOUT_SECONDS | float | 5.0 | must be positive | Timeout for admission control (seconds) | no | no |
| ALLOW_WILDCARD_CORS | string |  |  | Allow wildcard CORS origins when set to 'true' (only effective in non-production) | no | no |
| ANALYTICS_CONSENT_ENABLED | string |  |  | Enable or disable analytics consent check feature | no | no |
| ANALYTICS_DURABLE_PATH | string |  |  | Path for durable analytics logs | no | no |
| ANALYTICS_EXPORT_TOKEN_REQUIRED | string |  |  | Require export token for analytics data export | yes | no |
| ANALYTICS_MAX_EVENT_BYTES | string |  |  | Maximum size of an analytics event in bytes | no | no |
| ANALYTICS_MAX_IMPORT_BYTES | string |  |  | Maximum decompressed size of a compressed analytics log import in bytes | no | no |
| ANALYTICS_MAX_LOG_ENTRIES | string |  |  | Maximum number of log entries per analytics request | no | no |
| ANALYTICS_MAX_NONCES_PER_SESSION | integer | 512 | must be positive | Maximum stored replay-protection nonces per session tag before evicting that session's oldest entries | no | no |
| ANALYTICS_MAX_PENDING_NONCES | integer | 16384 | must be positive | Global maximum stored replay-protection nonces across all sessions (last-resort cap) | no | no |
| ANALYTICS_PERSISTENCE_ENABLED | string |  |  | Enable or disable analytics persistence to durable storage | no | no |
| ANALYTICS_ROLLOUT | string | RolloutPhase.SHADOW |  | Analytics rollout phase (off, shadow, canary, full) | no | no |
| ANALYTICS_SAMPLING_RATE | float | 1.0 | finite, 0.0 to 1.0 | Sampling rate for analytics (finite float in [0.0, 1.0]; non-finite or unparseable values fall back to 1.0 with a warning) | no | no |
| ANALYTICS_SESSION_REPLAY_PROTECTION | string |  |  | Enable or disable analytics session replay protection | no | no |
| APP_ENV | string | development |  | Application environment (development, production, etc.) | no | no |
| CORS_ORIGINS | list of strings | http://localhost:5173,http://127.0.0.1:5173 |  | Comma-separated list of allowed CORS origins | no | no |
| DATABASE_URL | string |  |  | PostgreSQL database connection URL | no | yes |
| DB_CONNECT_DEADLINE_SECONDS | float | 15.0 | must be positive | Overall connection deadline for database retries (seconds) | no | no |
| DB_CONNECT_MAX_ATTEMPTS | integer | 4 | must be positive | Maximum number of database connection attempts | no | no |
| DB_CONNECT_RETRY_BASE_SECONDS | float | 0.05 | must be positive | Base backoff time for database connection retries (seconds) | no | no |
| DB_CONNECT_TIMEOUT_SECONDS | float | 5.0 | must be positive | Per-attempt database connection timeout (seconds) | no | no |
| EXPOSE_METADATA_HEADER | boolean | false |  | Expose metadata in HTTP response header (X-Harpocrates-Metadata) | no | no |
| EXTERNAL_FETCH_CONNECT_TIMEOUT_SECONDS | float | 5.0 | must be positive | Timeout for establishing external evidence fetch connections (seconds) | no | no |
| EXTERNAL_FETCH_MAX_RESPONSE_BYTES | integer | 65536 | must be positive | Maximum response body size for external evidence fetches (bytes) | no | no |
| EXTERNAL_FETCH_READ_TIMEOUT_SECONDS | float | 10.0 | must be positive | Timeout for reading external evidence fetch responses (seconds) | no | no |
| FLASK_DEBUG | string | false |  | Enable Flask debug mode | no | no |
| HARPOCRATES_RELEASE_ID | string | harpocrates-1.0.0 |  | Release identifier for compatibility (must be 'harpocrates-1.0.0') | no | no |
| HARPOCRATES_RELEASE_NETWORK | string | testnet |  | Stellar network to use (local, testnet, mainnet) | no | no |
| HARPOCRATES_STORAGE_DIR | string | /tmp/harpocrates_jobs |  | Directory for storing temporary job files | no | no |
| HOST | string | 127.0.0.1 |  | Host interface to bind the Flask server | no | no |
| MASTER_ENCRYPTION_KEY | string |  |  | Base64-encoded encryption key for protecting data encryption keys (DEKs) | yes | yes |
| MAX_CONCURRENT_PER_IDENTITY | integer | 5 | must be positive | Maximum concurrent requests per identity (API key or IP) | no | no |
| MAX_CONCURRENT_REQUESTS | integer | 50 | must be positive | Maximum concurrent requests overall | no | no |
| MAX_CONTENT_LENGTH | integer | 314572800 | must be positive | Maximum request body size in bytes | no | no |
| MAX_JSON_BYTES | integer | 1048576 | must be positive | Maximum JSON request body size in bytes | no | no |
| MAX_METADATA_BYTES | integer | 16384 | must be positive | Maximum metadata payload size in bytes | no | no |
| MAX_QUEUE_SIZE | integer | 100 | must be positive | Maximum size of the request queue | no | no |
| MAX_VIDEO_BYTES | integer | 262144000 | must be positive | Maximum video file upload size in bytes | no | no |
| METRICS_ENABLED | boolean | true |  | Enable or disable the Prometheus metrics endpoint | no | no |
| METRICS_PATH | string | /metrics |  | URL path for the Prometheus metrics endpoint | no | no |
| METRICS_TOKEN | string |  |  | Authentication token for the metrics endpoint (Bearer token) | yes | no |
| NOIR_PROOF_TIMEOUT_SECONDS | integer | 180 | 1..3600 | Timeout for Noir proof generation (seconds) | no | no |
| NOIR_WORKER_ENABLED | boolean | app_env != "production" |  | Enable or disable the Noir worker for proof generation | no | no |
| OTEL_ENABLED | boolean | false |  | Enable or disable OpenTelemetry tracing | no | no |
| OTEL_EXPORTER_OTLP_TRACES_ENDPOINT | string |  |  | OTLP/HTTP endpoint for exporting traces | no | no |
| OTEL_EXPORT_TIMEOUT_SECONDS | float | 5.0 | must be positive | Timeout for exporting traces (seconds) | no | no |
| OTEL_SERVICE_NAME | string |  |  | Service name for OpenTelemetry traces | no | no |
| OTEL_TRACES_SAMPLER_ARG | float | 0.1 | must be between 0 and 1 inclusive | Sampling ratio for OpenTelemetry traces (0.0 to 1.0) | no | no |
| PORT | string | 5050 |  | Port to bind the Flask server | no | no |
| RATELIMIT_AGGREGATE_PROOF | string |  |  | Rate limit for aggregate proof endpoint (flask-limiter format, e.g., '10 per minute') | no | no |
| RATELIMIT_EMBED | string |  |  | Rate limit for embed endpoint (flask-limiter format, e.g., '30 per minute') | no | no |
| RATELIMIT_ENABLED | boolean | true |  | Enable or disable rate limiting | no | no |
| RATELIMIT_EXTRACT | string |  |  | Rate limit for extract endpoint (flask-limiter format) | no | no |
| RATELIMIT_REGISTER | string |  |  | Rate limit for register endpoint (flask-limiter format) | no | no |
| RATELIMIT_SILENT_WITNESS | string |  |  | Rate limit for silent witness endpoint (flask-limiter format) | no | no |
| RATELIMIT_STORAGE_URI | string | memory:// |  | Storage URI for rate limiting (e.g., 'redis://localhost:6379') | no | no |
| RATELIMIT_UPLOAD_CHUNK | string |  |  | Rate limit for upload chunk endpoint (flask-limiter format) | no | no |
| RATELIMIT_UPLOAD_SESSION | string |  |  | Rate limit for upload session endpoint (flask-limiter format) | no | no |
| REGISTER_API_KEY | string |  |  | API key for proof registration (primary) | yes | yes |
| REGISTER_API_KEY_EXPIRES | datetime string (ISO-8601 with timezone) |  |  | Expiration timestamp for the primary registration API key (ISO-8601) | yes | no |
| REGISTER_API_KEY_PREVIOUS | string |  |  | Previous API key for proof registration (used during key rotation) | yes | no |
| REGISTER_API_KEY_PREVIOUS_EXPIRES | datetime string (ISO-8601 with timezone) |  |  | Expiration timestamp for the previous registration API key (ISO-8601) | yes | no |
| REGISTER_SCOPED_KEYS | string |  |  | Comma-separated list of owner-scoped keys (format: <address>:<token-digest>[:<iso8601-not-after>]) | yes | no |
| RETENTION_INTERVAL_SECONDS | integer | 3600 | must be positive | Interval between retention worker runs (seconds) | no | no |
| RETENTION_WORKER_ENABLED | boolean | false |  | Enable or disable the retention worker | no | no |
| SECURITY_HEADERS_ENABLED | boolean | true |  | Enable or disable security headers (X-Content-Type-Options, etc.) | no | no |
| STEGO_CPU_LIMIT_SECONDS | integer | 60 | 1..3600 | CPU time limit per steganography worker process (seconds) | no | no |
| STEGO_MEMORY_LIMIT_BYTES | integer | 536870912 | 16777216..17179869184 | Virtual memory limit per steganography worker process (bytes) | no | no |
| STEGO_POOL_MAX_WORKERS | integer | 4 | 1..64 | Maximum worker processes in the steganography pool | no | no |
| TRUSTED_PROXIES | list of strings |  |  | Comma-separated list of trusted proxy CIDR ranges for IP address resolution | no | no |
| UPLOAD_CHUNK_BYTES | string |  |  | Size of upload chunks in bytes (clamped between 4096 and 1048576) | no | no |
| UPLOAD_SESSION_TTL_SECONDS | integer | 3600 | must be non-negative (0 disables expiry) | Time-to-live for upload sessions in seconds | no | no |
| VERIFIER_CACHE_MAX_SIZE | integer | 10000 | must be positive | Maximum number of entries in the verifier proof cache | no | no |
| VERIFIER_CACHE_NEGATIVE_TTL_SECONDS | float | 300.0 | must be positive | Time-to-live for negative verifier cache entries (seconds) | no | no |
| VERIFIER_CACHE_POSITIVE_TTL_SECONDS | float | 86400.0 | must be positive | Time-to-live for positive verifier cache entries (seconds) | no | no |
| WORKER_MAX_CONCURRENT_VIDEO_JOBS_PER_TENANT | integer | 2 | must be positive | Maximum concurrent expensive video jobs (`embed`, `extract`) leased per tenant | no | no |
| WORKER_MAX_QUEUED_VIDEO_JOBS_PER_TENANT | integer | 10 | must be positive | Maximum queued (pending) expensive video jobs (`embed`, `extract`) per tenant | no | no |

## Chain Indexer Backpressure

The Soroban chain indexer requests 50 events per poll by default and clamps
each requested page to a maximum of 100 events. It processes one page
synchronously before polling again, so slow database writes pause event
admission rather than accumulating an unbounded in-memory queue.

An RPC response larger than the requested page is rejected before any events
are written or the cursor is advanced. Database failures likewise leave the
cursor at the last fully processed page; the worker backs off and retries from
that cursor. Replayed projections are idempotent on `(tx_hash, event_index)`,
so rows committed before a failed page retry are treated as duplicates. No
additional configuration or database migration is required.

## Upload Admission Decision Schema

Admission-controlled upload routes return a stable decision payload when they
reject work. The legacy top-level `reason` (`identity_limit`, `queue_full`, or
`timeout`) is retained for existing callers; new callers should use
`error.admission`.

| Stable code | Stable reason | HTTP | Meaning |
| --- | --- | --- | --- |
| `ADMISSION_IDENTITY_QUOTA` | `identity_quota` | 429 | The caller has reached its configured concurrent-upload quota. |
| `ADMISSION_QUEUE_SATURATION` | `queue_saturation` | 503 | The bounded admission queue is full. |
| `ADMISSION_PROCESSING_CAPACITY` | `processing_capacity` | 503 | A processing slot did not become available before the admission timeout. |

Rejections use the standard error envelope plus an `admission` object:

```json
{
  "ok": false,
  "error": {
    "code": "ADMISSION_QUEUE_SATURATION",
    "message": "upload admission queue is full",
    "request_id": "a1b2c3d4-...",
    "admission": {
      "code": "ADMISSION_QUEUE_SATURATION",
      "reason": "queue_saturation",
      "message": "upload admission queue is full",
      "retryAfterSeconds": 10,
      "retryable": true
    }
  },
  "reason": "queue_full",
  "admissionReason": "queue_saturation",
  "retryAfterSeconds": 10
}
```

`retryAfterSeconds` is bounded to 1–60 seconds and always matches the
`Retry-After` response header. Messages never include client identity, queue
depth, concurrency counters, or other callers' state. No new environment
variables are required.

## Upload Session Cancellation

Upload sessions created by `POST /api/stego/upload-session` can be cancelled with
`POST /api/stego/upload-session/<session_id>/cancel`. The endpoint uses the same
session token / `X-Upload-Owner` authentication and rate limit as the other
upload-session endpoints. Cancellation is accepted while the session is open,
receiving chunks, or committing; a session that is already cancelled or finished
returns `409 UPLOAD_NOT_CANCELLABLE` (or `404` once its files are gone).

Admission tickets held by in-flight chunk or commit requests move to the
`cancelling` state; each is released exactly once when its request returns.
Cancellation removes the session's encrypted chunks only after all active
writers stop, so a concurrent chunk never loses bytes mid-write. Further chunk
or commit work on the cancelled session returns `409 UPLOAD_CANCELLED`.

No additional environment variables are required; cancellation reuses the
existing admission and upload settings.

## Upload and Verification Load Test

With FFmpeg installed and a local testing backend running, execute a bounded
load run from this directory:

```bash
python load_test.py --base-url http://127.0.0.1:5050 --mode load --concurrency 2 --total-ops 10 --output /tmp/harpocrates-load-report.json
```

The `upload_verification` workload sends generated synthetic video through
`POST /api/stego/embed`, then sends the returned artifact through
`POST /api/stego/extract` and checks that its synthetic marker and proof ID
match. It uses no real media, credentials, proofs, or private keys. Failure
reports contain status codes or dependency categories, never response bodies;
the configured URL is reduced to its origin before it is written to a report.
Run it only against a local or dedicated test backend: successful uploads may
create ordinary synthetic proof-event records when a database is configured.
No protocol, API schema, or database migration is introduced. Rollback is
limited to removing the workload, its focused coverage, and this documentation;
use normal test-data retention procedures for any synthetic events already
created.

## Worker Stale Heartbeat Handling

Background workers extend active job leases via `heartbeat_job` and check for
stale heartbeats via `get_job_heartbeat_state` and `reclaim_stale_jobs`.

- Environment override: `WORKER_HEARTBEAT_STALE_SECONDS` (default: `300`, must
  be positive).
- When a `running` job's heartbeat age reaches or exceeds the stale threshold,
  it is re-queued to `pending` with a retryable `processing_state` reason
  (`stale_worker_heartbeat`, `retryable: true`, `category: "processing_state"`,
  `cryptographic_failure: false`).
- Stale heartbeats are reported independently of proof validity: unverified or
  incomplete worker output is never classified as a cryptographic failure, and
  private job payloads are never included in reclaimed-job summaries or logs.

## Per-Tenant Fair Scheduling for Expensive Video Jobs

Expensive video jobs (`embed`, `extract`) are bounded and fairly scheduled per
tenant in `backend/db.py` and `backend/worker.py`:

- **Per-tenant queue bound**: `enqueue_job` enforces
  `WORKER_MAX_QUEUED_VIDEO_JOBS_PER_TENANT` (default: `10`, must be positive)
  for pending `embed`/`extract` jobs per `tenant_id`, raising
  `TenantQueueLimitExceededError` when exceeded without affecting other tenants
  or non-video jobs (`verify_tx`, `silent_witness`).
- **Per-tenant concurrency bound & fair leasing**: `lease_job` enforces
  `WORKER_MAX_CONCURRENT_VIDEO_JOBS_PER_TENANT` (default: `2`, must be
  positive) for running `embed`/`extract` jobs per tenant and schedules
  eligible tenants fairly (fewest running video jobs first, then
  least-recently-leased tenant, then FIFO within a tenant).
- **Independent deadlines & admission controls**: Each job preserves its own
  optional `deadline_at` / `deadline_seconds` independently of other tenants'
  delays and existing HTTP `AdmissionController` limits. Expired pending jobs
  are failed on lease without consuming a tenant concurrency slot, and running
  jobs that exceed their independent deadline are failed by the worker loop.

## Noir Developer Worker

`POST /api/noir/silent-witness` generates video-specific Silent Witness proof
artifacts using the local WSL Noir toolchain.

The request must include `videoHash`, `credentialSecret`, and
`nullifierSecret` (plus optional `verifierScope`, default `"0"`, and `epoch`,
default `0`). On success it returns HTTP `200` with
`{"ok": true, "proof": { ... }}` containing the generated proof artifacts.

Environment override:

```text
NOIR_PROOF_TIMEOUT_SECONDS=180
```

The product flow now uses browser-side Noir JS and bb.js, so user-entered
private seeds stay in the browser. This endpoint is kept for local parity tests,
debugging, and CI-style proof generation.

`POST /api/noir/silent-witness/aggregate` applies the same protections:
per-client rate limit (`RATELIMIT_AGGREGATE_PROOF`, default `10 per minute`),
admission control, and the `silent-witness-aggregate` idempotency scope.
Idempotency records store only the request digest and cached response/status,
never raw request secrets.

## Database Migrations

Schema changes run through the ordered, idempotent ledger in `migration.py`.
`init_db()` applies every pending migration on startup and records the SHA-256
checksum of the migration SQL in the `schema_migrations` table.

### Checksum Verification at Startup

Before applying anything, startup replays each applied migration's recorded
checksum against its in-code definition:

- `checksum_mismatch` — an applied migration's SQL changed after it was applied.
- `missing_checksum` — a ledger row carries no digest.
- `unknown_migration` — the ledger references an id the code no longer defines.

Any discrepancy aborts startup with `migration.MigrationChecksumError`, so a
drifted ledger cannot silently serve traffic. The error and the
`verify_migration_checksums()` helper report only migration ids, names, and
digests — never migration SQL, media, secrets, witness values, or private keys.

`MIGRATION_CHECKSUM_ENFORCEMENT` selects the failure mode:

```text
MIGRATION_CHECKSUM_ENFORCEMENT=enforce   # default: abort startup on mismatch
MIGRATION_CHECKSUM_ENFORCEMENT=warn      # break-glass: report and continue
```

Rollback: this check is additive and stores no new evidence. Revert the commit
to restore the previous startup behaviour, or set
`MIGRATION_CHECKSUM_ENFORCEMENT=warn` for a temporary boot while the ledger is
reconciled. Never edit an applied migration's SQL to silence a mismatch; add a
new numbered migration instead.

## Database Maintenance CLI

`manage.py` is the single entry point for database maintenance. Run it from
`backend/` with `DATABASE_URL` set:

```bash
python manage.py migrate                    # apply pending migrations
python manage.py migrate --check            # verify checksums, list pending; applies nothing
python manage.py drift                      # compare live schema with the expected schema
python manage.py retention --dry-run        # preview expired proof events and upload sessions
python manage.py retention --run            # purge expired proof events and upload sessions
python manage.py retention --run --batch-size 500 --session-limit 1000
python manage.py reconcile --limit 25       # reconcile pending registration txs (max 50)
python manage.py projection-reconcile --start-ledger 1000 --end-ledger 1100 --contract-id C... --limit 1000
python manage.py webhook-dead-letter        # list dead-lettered webhook deliveries
python manage.py webhook-dead-letter --limit 500
python manage.py webhook-dead-letter --requeue 42 43 --dry-run
python manage.py webhook-dead-letter --requeue 42 43
python manage.py --json drift               # machine-readable JSON output
```

`webhook-dead-letter` lists deliveries whose retries are exhausted and can
move selected ids back to `pending`. Listing reports `delivery_id`,
`subscription_id`, `event_id`, `attempts` (`retry_count + 1`, matching the
`X-Harpocrates-Attempt` header), `last_status_code` and timestamps. Requeuing
resets `retry_count` and `next_retry_at` and clears any stale lease so the
dispatcher retries with the full schedule; ids that are no longer
`dead_letter` are reported under `skipped`. `--dry-run` reports what would be
requeued without writing. Neither mode ever reads or prints payloads,
subscription secrets or URLs. The list is capped at 1,000 rows (`--limit`,
default 100) and a single requeue accepts at most 500 ids.

`projection-reconcile` is read-only. It compares recognized lifecycle events
in the inclusive ledger range with `proof_events` rows keyed by
`(tx_hash, event_index)`, reporting absent projections separately from rows
whose projected fields conflict with chain data. The range is limited to
10,000 ledgers and the event limit defaults to 1,000 (maximum 10,000); an
exceeded event limit returns an incomplete report rather than a clean result.
Exit code `1` indicates a discrepancy or incomplete range. The command needs
`DATABASE_URL` and `--contract-id`; the RPC endpoint can be selected with
`--rpc-url`, `SOROBAN_RPC_URL`, or `STELLAR_RPC_URL`.

`retention --dry-run` and `retention --run` evaluate both database proof events and disk-backed streaming upload sessions:
- `--session-limit` bounds upload session directory scanning (default: 500).
- The upload session preview is read-only and reports `expired`, `reclaimable_bytes`, `active_skipped`, and per-session `session_id`, `age_seconds`, `chunk_count`, `reclaimable_bytes` (never owners or tokens).
- Sessions with an in-flight chunk or commit writer are skipped, whether the writer runs in this process or another one (writer marker files).

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | Success; no problems found |
| `1` | Schema drift, migration checksum mismatch, projection discrepancy, or incomplete projection range |
| `2` | Invalid command-line usage |
| `3` | `DATABASE_URL` is not configured |
| `4` | Unexpected error (e.g. database unreachable); only the error type is printed |

Output never includes connection strings or secrets: every line is scrubbed of
the `DATABASE_URL` value, URL credentials, and `password=`/`token=`-style
values, and unexpected exceptions are reported by type name only.

## Index Rebuild Dry-Run

The chain indexer can reconstruct a temporary projection from synthetic events
and report differences against the live index without replacing it. The dry-run
is read-only with respect to the live index: it writes only to a temporary
state directory that is removed after the run.

Each projection carries a deterministic fingerprint: a SHA-256 digest over a
canonical, sorted encoding of the projected records. Identical event inputs
always yield identical fingerprints, so the live and rebuilt projections can be
compared by digest alone. Differences are reported per record key with the
fingerprint of each side; no raw evidence, media, or secrets are included in
the report.

Rollback: the dry-run stores no new durable evidence and changes no schema.
Removing the dry-run entry point and its focused coverage restores the previous
behaviour. Temporary state directories are deleted automatically.

## Privacy-Safe Service Metrics

`GET /metrics` exposes service workload, latency, status code distributions, and bounded upload-size metrics in standard Prometheus format.

### Privacy Guarantees

- Metric labels strictly record generic HTTP attributes: HTTP `method`, parameterized route rule `endpoint` (e.g., `/api/proofs/by-video/<video_hash>`), and HTTP `status`.
- Filenames, video hashes, metadata hashes, wallet addresses, proof payload data, and secret seeds are strictly excluded.
- Analytics telemetry dimensions are strictly validated against an allowed vocabulary (`ALLOWED_DIMENSION_VOCABULARY`) prior to aggregation; raw filenames and cryptographic hashes are rejected from becoming metric labels.
- Upload sizes are recorded in bounded histogram buckets.

### Endpoint Protection

- `METRICS_ENABLED`: Enable or disable the metrics endpoint (`true`/`false`, default `true`). Returns `404` when disabled.
- `METRICS_TOKEN`: Optional authentication token. When set, requests must provide `Authorization: Bearer <METRICS_TOKEN>` or header `X-Metrics-Token: <METRICS_TOKEN>`.
- `METRICS_PATH`: Endpoint URI path (defaults to `/metrics`).

### Prometheus Scraping Configuration

Example `prometheus.yml` snippet:

```yaml
scrape_configs:
  - job_name: 'harpocrates-backend'
    scrape_interval: 15s
    metrics_path: '/metrics'
    authorization:
      credentials: 'secret-scraping-token' # matches METRICS_TOKEN
    static_configs:
      - targets: ['127.0.0.1:5050']
```

  ## OpenTelemetry Tracing

  Tracing is opt-in and does not change HTTP routes, response schemas, proof encodings, or database schemas. Enable it per backend process and send OTLP/HTTP traces to a trusted collector:

  ```text
  OTEL_ENABLED=true
  OTEL_SERVICE_NAME=harpocrates-backend
  OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=https://otel-collector.example/v1/traces
  OTEL_TRACES_SAMPLER_ARG=0.1
  OTEL_EXPORT_TIMEOUT_SECONDS=5
  ```

  `OTEL_ENABLED` defaults to `false`. When enabled, the traces endpoint is required and must be an HTTP(S) URL without embedded credentials or a query string. Configure collector authorization using `OTEL_EXPORTER_OTLP_HEADERS` through the deployment secret store. The SDK uses deterministic trace-ID-ratio sampling; inbound `traceparent` flags cannot raise the configured sample rate. The exporter queue is bounded to 2,048 spans, batches at most 256 spans, and times out within 1 to 60 seconds.

  ### Instrumentation and Privacy

  - Server spans accept valid W3C `traceparent` parents and use parameterized route names. Malformed parents are ignored; baggage is not extracted.
  - Child spans cover media embed/extract, PostgreSQL connection lifetimes, Noir proof generation, and Stellar Horizon transaction verification. Errors record only the exception class and status, never exception messages or stack traces.
  - Internal queued jobs carry only a validated `traceparent` link outside their payload. The job-status API omits this internal field. Workers create linked spans rather than pretending delayed work is a synchronous child.
  - Span attributes do not include media bytes, file paths, filenames, evidence/proof hashes, proof contents, witness values, secrets, authorization headers, database URLs, raw request URLs, or transaction hashes.
  - Existing structured request logs contain the trace ID. Prometheus metrics keep their existing low-cardinality method/route/status labels; correlate metrics to traces through these shared dimensions and the request log, not trace-ID metric labels.

  ### Rollout, Rollback, and Troubleshooting

  No migration, durable artifact, or data repair is required. Install the pinned OpenTelemetry dependencies with the backend requirements, deploy with tracing disabled, then enable it for a canary and verify spans at the collector before increasing the sample ratio. Collector outages do not block request processing; bounded export batches time out and may be dropped. Sampling can be reduced to `0` or tracing disabled immediately with `OTEL_ENABLED=false`.

  Rollback by setting `OTEL_ENABLED=false` and restarting the backend; existing request/trace response headers and privacy-safe logs remain compatible. Reverting the feature also requires removing the three OpenTelemetry pins from `requirements.txt`. No job payload or database migration cleanup is needed. Check collector reachability/TLS, endpoint configuration, sample ratio, and backend exporter warnings when spans are missing. A missing parent usually means the caller omitted or supplied an invalid `traceparent`.

  Limitations: backend Stellar spans cover Horizon transaction-status reads; this backend does not submit Soroban contract transactions. The current queued-job implementation is process-local, so trace links survive only as long as its in-memory job record; this change does not claim cross-process job durability. The API does not expose trace IDs as metric labels or support baggage propagation.

## Run

```powershell
python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
python app.py
```

The service listens on `http://127.0.0.1:5050`.

## Runtime Configuration

```text
APP_ENV=development
HOST=127.0.0.1
PORT=5050
CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
MAX_CONTENT_LENGTH=262144000
MAX_METADATA_BYTES=16384
SECURITY_HEADERS_ENABLED=true
EXPOSE_METADATA_HEADER=false
METRICS_ENABLED=true
METRICS_TOKEN=secret-scraping-token
METRICS_PATH=/metrics
NOIR_WORKER_ENABLED=true
NOIR_PROOF_TIMEOUT_SECONDS=180
HARPOCRATES_RELEASE_ID=harpocrates-1.0.0
HARPOCRATES_RELEASE_NETWORK=testnet
STELLAR_NETWORK_PASSPHRASE=
HARPOCRATES_REGISTRATION_RECONCILE_DIR=/tmp/harpocrates-registration-reconcile
HARPOCRATES_STORAGE_DIR=/tmp/harpocrates_jobs
MASTER_ENCRYPTION_KEY=
DATABASE_URL=postgresql://...
VERIFIER_CACHE_MAX_SIZE=10000
VERIFIER_CACHE_POSITIVE_TTL_SECONDS=86400.0
VERIFIER_CACHE_NEGATIVE_TTL_SECONDS=300.0
```

Production notes:

- Set `APP_ENV=production`.
- Set `NOIR_WORKER_ENABLED=false` unless this service is intentionally acting as a hardened prover.
- Keep `EXPOSE_METADATA_HEADER=false`; extracted metadata is available through `/api/stego/extract`.
- Protect the `/metrics` endpoint in production by configuring `METRICS_TOKEN` or restricting access at the reverse proxy/ingress layer.
- Avoid wildcard CORS. `CORS_ORIGINS=*` requires `ALLOW_WILDCARD_CORS=true`.
- Configured origins are enforced server-side: requests carrying an `Origin`
  outside `CORS_ORIGINS` are rejected with `403 FORBIDDEN_ORIGIN` before route
  handlers run (privacy-safe envelope; the origin value is never echoed or
  logged). Requests without an `Origin` header and the `/health`, `/ready`, and
  `/metrics` paths are exempt.
- Uploaded files are processed in temporary directories and removed after each request.

## Health

```text
GET /health   liveness only
GET /ready    database, ffmpeg/ffprobe, and local worker readiness
GET /metrics  privacy-safe Prometheus metrics endpoint
```

Readiness probes in `readiness.py` run single-flight per dependency (at most one
in-flight probe thread per dependency at a time, shared across concurrent
callers) and measure cache TTL freshness with `time.monotonic()` while keeping
the bounded status vocabulary (`connected`, `disconnected`, `error`,
`initializing`, plus per-dependency custom labels).

## Verifier Proof Cache

`verifier_cache.py` memoizes Noir verifier results with positive and negative
TTLs. Cache keys are **domain-separated**: a SHA-256 digest over the versioned
cryptographic domain tag `harpocrates:verifier-cache:v1` followed by
length-prefixed `domain`, `network`, `circuit_version`, `verifier_version`,
`proof_hex`, and `public_inputs_hex` fields. Length-prefixed framing makes the
payload injective over the field tuple, so separator-like characters in any
field cannot shift a boundary and collide two distinct results. Proof and
public-input hex are case- and whitespace-canonicalized so the same proof
cannot fragment into case-variant entries.

Bump `CACHE_KEY_DOMAIN_TAG` (e.g. to `...:v2`) whenever the key field layout
changes: it orphans every previously cached entry instead of silently reusing
results derived under a different scheme. Keys are digests only — proof
material is never stored in plaintext or logged.

## Analytics Redaction Policy Comparison

`analytics/redaction_policy_diff.py` compares two analytics redaction policy
revisions against synthetic analytics records and reports newly removed
(redacted or dropped), newly exposed, and marker-changed field paths without
embedding raw sensitive values in output reports.

```bash
cd backend
python -m analytics.redaction_policy_diff \
  --before policy_v1.json \
  --after policy_v2.json \
  --format text \
  --fail-on-exposed
```

- Pass `--records <path>` to supply a JSON array of synthetic records, or omit
  it to use the built-in synthetic fixtures (`build_synthetic_analytics_records`).
- Keep actual production analytics and real user identifiers out of committed
  fixtures; use RFC 2606 (`.invalid`) domains and RFC 5737 test addresses.
- `--fail-on-exposed` exits with code `2` whenever any field becomes newly
  exposed in the candidate policy revision.

## Registration Reconciliation Checkpoint

`registration_reconcile.py` persists a single checkpoint containing the last
trusted Stellar ledger, the network name/passphrase identity, and a fingerprint
of the deployment configuration (`HARPOCRATES_RELEASE_ID`,
`HARPOCRATES_RELEASE_NETWORK`, and the passphrase). The file is written atomically
under `HARPOCRATES_REGISTRATION_RECONCILE_DIR` with owner-only permissions.

`CheckpointStore.record()` is idempotent for the same ledger and rejects lower
ledgers. `load()`, `save()`, and `reconcile_registration()` refuse a checkpoint
whose network or deployment fingerprint differs from the current configuration,
so a stale or cross-network state file cannot advance confirmed registration
state. The passphrase defaults to the known value for the configured release
network; set `STELLAR_NETWORK_PASSPHRASE` explicitly for local or forked
networks.

```python
from registration_reconcile import CheckpointStore, DeploymentIdentity

deployment = DeploymentIdentity.from_config()
store = CheckpointStore(deployment=deployment)
checkpoint = store.record(1_250)
```

## Encrypted Evidence Export Manifest

`evidence_storage.export_evidence_manifest(authorized_tenants, ...)` produces a
read-only, canonical JSON manifest of encrypted evidence blobs referenced by the
authorized tenants:

- **Included fields**: `manifest_version`, `read_only` (`true`), `generated_at`
  (UTC ISO-8601), `authorized_tenants`, `entry_count`, deterministic `entries`
  (`blob_digest`, `envelope_version`, `size_bytes`, and `authorized_references`
  with `tenant_id` and `ref_count`), and a SHA-256 `manifest_digest` over the
  canonical JSON payload.
- **Excluded fields**: Unwrapped data encryption keys (DEKs), wrapped DEKs
  (`encrypted_dek`), local storage paths (`storage_path`), and any sensitive
  media metadata are never selected from the database or included in the
  manifest.
- **Fail-closed guarantees**: Empty or invalid `authorized_tenants`, malformed
  digests, invalid envelope versions, naive timestamps, and conflicting blob
  metadata raise `ValueError`. Unreferenced blobs (`ref_count <= 0`) and
  unauthorized tenant references are excluded, and no database writes or key
  unwrapping occur.

## Offline Upload Integrity Report

`streaming_upload.py` provides offline integrity inspection for failed upload
sessions without exposing uploaded media bytes, filesystem paths, or private
filenames:

- `inspect_failed_upload_session(session_dir, ...)` scans only `chunk-<N>`
  files in bounded chunks, computing SHA-256 digests and byte counts for each
  chunk and for the assembled stream.
- `build_upload_integrity_report(...)` constructs a report directly from
  session metrics (for example, when admission control rejects a session before
  any chunks are written).
- `write_upload_integrity_report(report, destination)` persists the report as
  canonical JSON.

Each `UploadIntegrityReport` records `expected_bytes`, `observed_bytes`,
`byte_count_status` (`matched`, `underflow`, `overflow`, `unknown`),
`expected_digest`, `observed_digest`, `digest_status` (`matched`, `mismatch`,
`unverified`, `unavailable`), `missing_chunk_indices`, and per-chunk numeric
summaries. Path-like `session_id` values are rejected (recorded as `null`),
and non-`chunk-<N>` files in the session directory are ignored.

## Encryption Envelope Versions

`evidence_storage.py` records an explicit `envelope_version` column on `blobs`
(default `fernet-v1`, added in migration 13):

- `classify_envelope_version()` distinguishes supported versions (`fernet-v1`),
  known legacy envelopes (`None` for pre-versioning rows, `legacy-v0`,
  `fernet-v0`), and unsupported formats (any unrecognized, empty, or non-string
  identifier).
- `record_blob()` validates and stores `envelope_version`, rejecting known
  legacy or unsupported values on write.
- `decrypt_blob_ciphertext()` dispatches strictly on the recorded
  `envelope_version` and never guesses a decryption algorithm from malformed
  ciphertext. Known legacy versions raise `LegacyEnvelopeVersionError`, while
  unsupported formats fail closed with `UnsupportedEnvelopeVersionError`.
  Pre-versioning rows with `envelope_version IS NULL` remain compatible with
  Fernet.

## Verified Indexer Checkpoint Manifest

The Soroban event indexer (`chain_indexer.py`) binds each persisted checkpoint
to a canonical, SHA-256-verified manifest (`IndexerCheckpointManifest`) that
records:

- `manifest_version` (`1`)
- `indexer_id` (default `soroban_events`)
- `network` (canonical Stellar network, e.g. `testnet`, `mainnet`, `futurenet`, `standalone`)
- `contract_id` (registry contract ID)
- `schema_version` (projection schema version, default `"1"`)
- `cursor` (Soroban RPC paging cursor)
- `observed_ledger` (non-negative observed ledger sequence)
- `manifest_hash` (domain-separated SHA-256 digest of the canonical JSON payload)

On resume, `poll_indexer_once()` verifies the manifest digest and checks
compatibility against the active `network`, `contract_id`, `schema_version`,
and `observed_ledger` monotonicity before fetching events or mutating
`proof_events`. Any tampered manifest, target mismatch, or ledger regression
fails closed with `CheckpointVerificationError` or `IncompatibleCheckpointError`
without mutating the trusted projection.

Optional environment variables:

- `STELLAR_NETWORK` / `HARPOCRATES_NETWORK`: Explicit network name bound to the checkpoint (inferred from `SOROBAN_RPC_URL` if unset).
- `INDEXER_SCHEMA_VERSION`: Projection schema version bound to the checkpoint (default `"1"`).
- `INDEXER_CHECKPOINT_MANIFEST_PATH`: Optional file path for atomic on-disk checkpoint manifest persistence.

## Proof Identifier Normalization

`tx_verification.normalize_proof_id` and `chain_indexer` validate and normalize
on-chain proof identifiers before inserting them into read views:

- **Exact Decimal IDs**: Non-negative integers and digit strings (including large 64-bit, 128-bit, and 256-bit values exceeding standard IEEE-754 precision) are preserved as exact decimal strings across JSON and database boundaries without floating-point precision loss.
- **Hexadecimal Identifiers**: Standard 32-byte hex strings (with or without `0x`/`0X` prefix) and raw 32-byte values are normalized to 64 lowercase hexadecimal characters.
- **Fail-Closed Unsafe Coercion Rejection**: Floating-point numbers, fractional notation (e.g. `123.45`, `1.0`), exponent/scientific notation (e.g. `1e10`, `1.5e3`), booleans (`True`/`False`), negative values, and malformed strings are strictly rejected with `ValueError`. In the chain indexer event loop, events with malformed or coerced proof IDs are rejected fail-closed and tracked under the skipped/unknown topic metrics without corrupting the read view.

## Storage Quota Exhaustion vs. Evidence Corruption

`storage.py`, `evidence_storage.py`, and `errors.py` separate operational disk
capacity limits from cryptographic or digest corruption using stable machine
reason codes:

- `STORAGE_QUOTA_EXHAUSTED` (`retryable: true`, `quarantined: false`): Returned
  when `ENOSPC`, `EDQUOT`, Windows disk-full errors, `HARPOCRATES_STORAGE_QUOTA_BYTES`,
  or `HARPOCRATES_STORAGE_MIN_FREE_BYTES` prevent writing or staging bytes.
  Existing valid evidence is **never** quarantined or overwritten on capacity
  exhaustion and succeeds once free space is restored.
- `EVIDENCE_CORRUPTED` (`retryable: false`, `quarantined: true`): Returned only
  when Fernet AEAD authentication (`InvalidToken`) or canonical SHA-256 digest
  verification fails.
- `STORAGE_IO_UNAVAILABLE` (`retryable: true`, `quarantined: false`): Returned
  for transient non-quota filesystem I/O errors without quarantining valid blobs.

## Resumable Evidence Integrity Verification

`evidence_storage.py` provides bounded, resumable integrity verification across
stored encrypted evidence blobs (`verify_evidence_batch()` and
`verify_evidence_resumable()`):

- Blobs are scanned in deterministic `content_hash` order in bounded batches
  (`DEFAULT_VERIFY_BATCH_SIZE=50`, clamped to `MAX_VERIFY_BATCH_SIZE=500`).
- Each blob's metadata (`content_hash`, `size_bytes`, `storage_path`) and
  Fernet ciphertext are verified. Unverifiable legacy blobs (e.g. missing or
  `legacy:`-prefixed DEK, unreadable legacy master key, non-SHA-256 legacy
  hash, or missing `size_bytes`) are counted separately under
  `unverifiable_legacy` rather than conflated with ciphertext/metadata
  corruption (`failed`).
- Resumable progress is written atomically to
  `storage.get_integrity_progress_path()` under `HARPOCRATES_STORAGE_DIR`
  (default `/tmp/harpocrates_jobs/evidence_integrity_progress.json`).
- Persisted progress records only nonsecret metadata (`schema_version`,
  `run_id`, `status`, `cursor`, `batch_size`, `batches_completed`, `totals`,
  `failure_reasons`, `legacy_reasons`, `updated_at`) — never plaintext,
  ciphertext, DEKs, master keys, or filesystem paths.

## Encrypted Blob Collection

`evidence_storage.py` never removes an encrypted blob file until the metadata
transaction has committed. `collect_unreferenced_blob()` locks the blob row,
checks for committed `tenant_blob_refs`, deletes the `blobs` row, commits, and
only then unlinks the ciphertext. A failed reference check or metadata deletion
leaves the file in place and raises `StorageMetadataRetryableError` after a
bounded number of attempts.

`record_tenant_ref()` takes the same blob-row lock before writing a reference,
so concurrent collection cannot classify an in-flight reference as unreferenced.
Both operations reuse the existing `DB_CONNECT_MAX_ATTEMPTS`,
`DB_CONNECT_DEADLINE_SECONDS`, and `DB_CONNECT_RETRY_BASE_SECONDS` retry budget.
At an HTTP boundary, map the error to the existing `DEPENDENCY_UNAVAILABLE`
(503) envelope.

## Test

```powershell
python -m unittest test_app.py test_stego.py test_registration_reconcile.py test_evidence_storage.py
```

The service uses temporary files while processing and does not persist uploaded
source videos.

## Evidence Retention Previews

`evidence_storage.preview_tenant_retention(tenant_id, *, now=None, ttl_seconds=None)` returns a read-only retention preview scoped strictly to the authenticated `tenant_id`:

- Reports aggregate counts (`blob_count`, `total_ref_count`, `total_size_bytes`, `eligible_for_deletion_count`, `retained_count`, `shared_blob_count`), age summaries (`oldest_age_seconds`, `newest_age_seconds`, `average_age_seconds`), and per-blob deletion eligibility (`deletion_eligible`, `deletion_ineligible_reason`).
- Blobs still referenced by another tenant are marked ineligible (`shared_with_other_tenants`), and blobs younger than `ttl_seconds` (when provided) are marked ineligible (`within_retention_window`).
- Privacy: other tenants' content hashes, tenant identifiers, encrypted DEKs, and all filesystem `storage_path` values are never queried or returned.

## Evidence Storage Consistency Report

`evidence_storage.generate_consistency_report(storage_dir=None, *, now=None)` returns a read-only consistency report comparing `blobs` metadata, active `tenant_blob_refs` (`ref_count > 0`), and physical files under `storage_dir` (defaulting to `HARPOCRATES_STORAGE_DIR` / `storage.default_storage_dir` without creating or mutating directories):

- Reports `consistent` (`bool`), aggregate `summary` counts, and itemized discrepancies: `missing_files`, `orphaned_blobs`, `orphaned_tenant_refs`, `orphaned_files`, and `size_mismatches`.
- Strictly read-only: never modifies database rows, never deletes physical files, and never queries or returns `encrypted_dek`.

## Registration Idempotency

`POST /api/proofs/register` enforces idempotency at both the request layer (`idempotency.py`) and the persistence layer (`db.upsert_register_event`):

- The canonical idempotency binding includes the HTTP method, path, query string, identity `tier` (`silent`, `source`, or `seal`), and raw request body.
- When an explicit `Idempotency-Key` header is supplied, the key is bound to the canonical digest and identity tier. Replaying the same key with the same payload replays the stored response; reusing the key with a changed identity tier returns `409 Conflict` (`{"error": "idempotency key reused with conflicting payload", "conflict_field": "tier"}`) without invoking the handler or enqueueing another `verify_tx` registration job.

## Evidence Retention Previews

`evidence_storage.preview_tenant_retention(tenant_id, *, now=None, ttl_seconds=None)` returns a read-only retention preview scoped strictly to the authenticated `tenant_id`:

- Reports aggregate counts (`blob_count`, `total_ref_count`, `total_size_bytes`, `eligible_for_deletion_count`, `retained_count`, `shared_blob_count`), age summaries (`oldest_age_seconds`, `newest_age_seconds`, `average_age_seconds`), and per-blob deletion eligibility (`deletion_eligible`, `deletion_ineligible_reason`).
- Blobs still referenced by another tenant are marked ineligible (`shared_with_other_tenants`), and blobs younger than `ttl_seconds` (when provided) are marked ineligible (`within_retention_window`).
- Privacy: other tenants' content hashes, tenant identifiers, encrypted DEKs, and all filesystem `storage_path` values are never queried or returned.
