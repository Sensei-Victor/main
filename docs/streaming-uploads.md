# Streaming Upload Hashing (Bounded Chunks)

Stream upload hashing keeps Harpocrates privacy-preserving at the public upload
boundary: bytes are copied to temporary disk in **bounded chunks** while a
SHA-256 digest is updated concurrently. Callers never need a second full-file
read to obtain the content hash, and oversized uploads abort before a partial
destination artifact is retained.

## Behavior

| Concern | Behavior |
|---------|----------|
| Chunk size | Configurable via `UPLOAD_CHUNK_BYTES` (clamped to 4 KiB–1 MiB; default 64 KiB) |
| Hashing | SHA-256 updated per chunk during copy (`hash_stream_to_path` / `StreamingFileStorage.save`) |
| Size limit | Enforced mid-stream in bytes; raises `RequestEntityTooLarge` without logging payload bytes. Distinguishes an absent limit (unlimited) from a zero-byte allowance (`0`, rejecting non-empty uploads) |
| Session commit | Chunk files are concatenated with the same bounded reader (`hash_paths_concat`) |
| Streaming trigger | Multipart bodies larger than `UPLOAD_STREAM_THRESHOLD_BYTES` (default 1 MiB) wrap `FileStorage` |
| Session expiry | Sessions exceeding `UPLOAD_SESSION_TTL_SECONDS` expire and return 410 `GONE` on further chunk/commit actions |
| Worker protection | Sessions with an active writer (in this or another process) are never purged during retention runs |

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `UPLOAD_CHUNK_BYTES` | `65536` | Bounded read/write size for stream hashing |
| `UPLOAD_STREAM_THRESHOLD_BYTES` | `1048576` | Content-Length above which embed/extract wrap uploads |
| `UPLOAD_MAX_BYTES` | `MAX_VIDEO_BYTES` | Hard mid-stream size ceiling in bytes; `0` enforces a zero-byte allowance (rejects non-empty uploads fail-closed), while absent (`None`) falls back or allows unlimited |
| `UPLOAD_TEMP_DIR` | OS temp | Optional temp directory for stream scratch files |
| `UPLOAD_SESSION_TTL_SECONDS` | `3600` | Time-to-live for upload sessions in seconds (default 1 hour) |

## Upload Session Expiry and Operator Retention

Encrypted upload sessions live under `UPLOAD_TEMP_DIR` (or the system temporary directory) as `harpocrates-session-<id>/`, with an atomic `manifest.json` that records `created_at` and `updated_at` (refreshed on every chunk).

### Session Lifecycle & Expiry
1. **Creation**: `POST /api/stego/upload-session` creates the session and its manifest.
2. **Expiry**: a session expires `UPLOAD_SESSION_TTL_SECONDS` after creation (`0` disables expiry). Once the caller has passed the session token / owner check, chunk (`PUT /api/stego/upload-session/<id>/chunk/<n>`), progress, cancel and commit requests on an expired session return HTTP 410 with code `GONE`, and the session's files are removed. Unauthenticated callers still get 401/403, so expiry state is not disclosed to them.
3. **Cancellation handles** for expired sessions are evicted when their files are removed.

### Active Writer Protection
Every chunk write, assembly and commit embed runs inside the session's writer context, which also drops a `.writer-*` marker file in the session directory. Expiry and retention sweeps skip any session with an active writer, both in-process (via the store's cancellation handle) and from another process such as `manage.py` (via the marker). Markers older than the TTL are treated as left behind by a crashed process. Because expiry never runs while a writer is active, no admission ticket is held when a session is removed; tickets are always released by the request that owns them.

### Operator Retention Preview & Purge
- **Bounded scanning**: at most `--session-limit` (default 500, max 5000) session directories are scanned.
- **Dry run**: `python manage.py retention --dry-run` lists expired sessions (`session_id`, `age_seconds`, `chunk_count`, `reclaimable_bytes`) plus totals, without modifying disk state. Owners, tokens and key material are never read into the preview.
- **Purge run**: `python manage.py retention --run` removes expired, idle session directories and reports `deleted`, `reclaimed_bytes` and `active_skipped`.

## Trust boundary, privacy, migration, rollback

- **Trust boundary:** Only the public multipart / upload-session HTTP surface is
  affected. Canonical metadata, proof, contract, and deployment boundaries are
  unchanged — stream hashes are ordinary SHA-256 hex digests compatible with
  existing `sha256_file` / workspace digests.
- **Privacy:** Failure responses stay stable (`Upload exceeds size limit`). Real
  media bytes, secrets, witness values, and private keys are never logged by
  this module.
- **Migration:** Additive. Compatible callers that already post multipart video
  continue to work. Units are consistently measured in bytes across declared headers,
  streaming limit enforcement, and rejection bodies.
- **Rollback:** Revert this change set; no schema or protocol version bump is
  required. Temporary stream files live under the process temp directory and are
  removed on success or size-abort.

## Testing

`backend/test_streaming_focused.py` covers positive hashing, oversized abort,
exact-limit boundary, zero-byte allowance, absent limit, memory-bounded reads, concat
hashing, and empty-stream regression.
