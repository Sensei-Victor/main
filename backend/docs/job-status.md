# Job status and progress

`GET /api/jobs/<id>` returns the state of a background job (`embed`, `extract`,
`silent_witness`, `verify_tx`).

```json
{
  "ok": true,
  "job": {
    "id": 12,
    "type": "embed",
    "status": "running",
    "result": null,
    "created_at": "2026-10-18T16:00:00+00:00",
    "heartbeat_at": "2026-10-18T16:00:30+00:00",
    "progress": { "phase": "embedding", "percent": 42.5 }
  }
}
```

## `progress`

| Value | Meaning |
| --- | --- |
| `null` | No progress reported yet (pending, or a job type that does not report). Never an error. |
| `{"phase": string, "percent": number}` | Current step and its completion, 0-100, one decimal. |
| `{"phase": string, "percent": null}` | Current step has no measurable fraction. |

Phases reported today:

- `embed`: `hashing_source` -> `embedding` (frames written / total frames; `percent`
  is `null` when ffprobe reports no frame count) -> `hashing_output` -> `recording`.
- `silent_witness`: `generating_proof` (the proof runs as one external command, so
  only the phase name is reported).

### Embed progress from the isolated stego pool

`embed` jobs run in the same resource-limited process pool as synchronous
embeds (`STEGO_MEMORY_LIMIT_BYTES`, `STEGO_CPU_LIMIT_SECONDS`,
`STEGO_POOL_MAX_WORKERS`). The pool child relays `(frames_done, frames_total)`
after each frame through a bounded queue (`STEGO_PROGRESS_QUEUE_SIZE`, default
64), and the worker process drains it and reports progress with the job's claim
generation:

- The child never blocks on the queue: when it is full the update is dropped,
  and a later frame supersedes it. The last frame count is returned with the
  result, so the final `percent` is still reported.
- Progress is delivered in order and only when `frames_done` grows, and all of
  it is delivered before `embed_metadata` returns.
- A pool child killed by its limits (`BrokenProcessPool`) or a `MemoryError`
  raises `StegoLimitExceededError`, the same error as synchronous embeds; the
  broken pool is replaced on the next call. Pool children reset `SIGTERM` to
  the default, so the worker's own shutdown handler cannot keep a broken pool
  from being torn down.
- An exception from the progress callback is raised once the child has
  finished writing.

Processors call `db.report_job_progress(job_id, phase, percent, stage_revision=...)`
as often as they like; the value is stored at most once per second per job
(`JOB_PROGRESS_MIN_INTERVAL_SECONDS`), and only while the job is `running`.
When `stage_revision` is provided, revisions are enforced monotonically so
delayed updates from an already-completed stage are rejected regardless of
wall-clock ordering. Terminal jobs (`completed`, `failed`, `cancelled`) never
transition back to `running` and ignore further progress updates.
Heartbeats extend the lease only and never overwrite progress.

## Worker recovery plan (read-only)

After an unclean shutdown, `build_recovery_plan()` (also exposed as
`worker_recovery_plan`, `plan_recovery`, `get_recovery_plan`, ...) inspects the
in-memory job queue and on-disk job artifacts and returns a read-only plan
listing abandoned leases and partial artifacts with explicit uncertainty.
It never mutates job state or deletes files. Each plan carries a bounded
`actions` list (default 10, configurable via `max_actions`).

```python
from worker import build_recovery_plan

plan = build_recovery_plan(now=..., max_actions=5)
assert plan["read_only"] is True
assert len(plan["actions"]) <= 5
```

## Cancellation vs. processing failure

Intentional cancellation (via `POST /api/jobs/<id>/cancel` or a worker raising
`worker.JobCancelledError`) is kept distinct from processing failures:

- `status` transitions to `"cancelled"` and `cancelled_at` is recorded.
- `result` preserves a stable object for the requester:
  `{"cancelled": true, "reason": "<reason>"}` (defaults to `"Job cancelled"`).
- `retry_count` is **not** incremented, and cancelled jobs are never re-queued
  for automatic failure retries.
- Failure fields (`error`, `failed_at`) are not set, and late `complete_job` or
  `fail_job` calls do not overwrite an already-cancelled job.

## Claim generations (stale-worker fencing)

Every lease and every retryable release (`fail_job(..., is_fatal=False)`, used
for example when the shutdown grace period expires) increments the job's
internal `_claim_generation`. The worker passes the generation it leased to
`complete_job`, `fail_job`, `report_job_progress` and `heartbeat_job`
(`generation=`); a write from an older generation is ignored, returns `False`
and logs `job_claim_stale`. This keeps a worker that lost its claim from
overwriting a newer result, progress or failure state. Calls without
`generation` behave as before. The field is internal and never part of the
response above.

## What the response never contains

The job's request `payload` (filenames, metadata, proof secrets) and internal
underscore-prefixed fields (trace links, throttle state) are stripped by
`public_job_view` before the job is returned. Progress values are phase names
and numbers only and carry no payload data.

## Failure diagnostics

When a job fails, the exception text and traceback frames are sanitized before
they reach the logger or the job-failure record:

- Private filesystem paths are replaced with `<path>`.
- Secret-shaped values (tokens, keys, passwords, `Bearer` credentials) are
  replaced with `<redacted>`.
- Each diagnostic string is capped at a fixed byte budget and truncated with a
  `…[truncated]` marker when it exceeds it.

Sanitized diagnostics are stored in the job's `result` error fields; the raw
exception is never persisted.

## `attempts` (worker attempt history)

Every lease opens an attempt; the job keeps the newest
`JOB_ATTEMPT_HISTORY_LIMIT` (10) attempts, oldest dropped first. The field is
absent until the first lease.

```json
"attempts": [
  { "attempt": 1, "worker_id": "worker-4182", "leased_at": "2026-10-18T16:00:01+00:00",
    "ended_at": "2026-10-18T16:01:10+00:00", "outcome": "released",
    "reason": "shutdown_grace_exceeded", "progress": { "phase": "embedding", "percent": 63.0 } },
  { "attempt": 2, "worker_id": "worker-4190", "leased_at": "2026-10-18T16:01:12+00:00",
    "ended_at": null, "outcome": null, "reason": null, "progress": null }
]
```

| Field | Meaning |
| --- | --- |
| `attempt` | 1-based attempt number. It keeps counting past the limit, so dropped attempts show as a gap. |
| `worker_id` | Worker that held the lease. |
| `leased_at` / `ended_at` | ISO 8601 UTC; `ended_at` is `null` while the attempt runs. |
| `outcome` | `null` (running), `completed`, `failed` (fatal) or `released` (back to the queue for a retry). |
| `reason` | Machine code for a failure or release: the exception class name (`ValueError`) or `shutdown_grace_exceeded`. |
| `progress` | Last stored `{"phase", "percent"}` of that attempt, same rules as `progress` above. |

The history holds metadata only. It never contains the request payload,
uploaded media bytes, file paths, proof secrets or free-text error messages:
`reason` and `worker_id` are stored only when they are plain codes
(`[A-Za-z_][A-Za-z0-9_]*` and `[A-Za-z0-9_.-]+`, at most 64 characters) and
are otherwise recorded as `null`. `fail_job(..., reason=...)` takes that code;
the free-text `error` field is unchanged and never copied into the history.

## Processing deadlines

Two separate limits, both off by default (`0`), so existing deployments keep
today's behaviour:

| Setting | Measured from | When exceeded |
| --- | --- | --- |
| `HARPOCRATES_JOB_QUEUE_TTL_SECONDS` | when the job entered the queue (enqueue, or a retryable release back to `pending`) | the `pending` job ends `failed` with `"failure_reason": "queue_expired"` and is never leased |
| `HARPOCRATES_JOB_EXECUTION_TIMEOUT_SECONDS` | the lease (time waiting in the queue does not count) | the `running` job ends `failed` with `"failure_reason": "execution_timeout"` and is not retried |

Both values are non-negative integers; anything else fails config loading.
A job closed by a deadline is final: a late result or error from the process
that overran it is dropped and logged as `job_deadline_final`.

```json
{ "id": 12, "status": "failed", "failure_reason": "execution_timeout",
  "error": "Execution timeout exceeded", "progress": { "phase": "embedding", "percent": 63.0 } }
```

### Artifact cleanup after a timeout

A Python worker thread cannot be killed, so a timed-out job's process may keep
writing for a while. Until it returns, the job is marked as having an active
writer and `sweep_job_files` keeps its files even past
`HARPOCRATES_JOB_FILE_TTL_SECONDS`. When the process returns, the worker
removes the partial output; the input follows the normal retention sweep.

## Response headers on `GET /api/jobs/<id>/download`

A completed `embed` job's download response includes the same evidence headers
as the synchronous `/api/stego/embed` endpoint:

| Header | Format | Description |
| --- | --- | --- |
| `X-Harpocrates-Source-Hash` | 64-char hex SHA-256 | Hash of the unmodified source file. |
| `X-Harpocrates-Embedded-Hash` | 64-char hex SHA-256 | Hash of the output file with metadata embedded. |
| `X-Harpocrates-Metadata-Hash` | 64-char hex SHA-256 | Canonical hash of the metadata envelope. |
| `X-Harpocrates-Db-Event` | decimal integer string, e.g. `"42"` | Numeric id of the `proof_events` row recorded for this embed. Absent when no database is configured or the event carries no id. |

### `X-Harpocrates-Db-Event` format

The header value is always a plain decimal integer string (`"42"`, `"1001"`, …).
It is never a Python dict repr. Cross-origin browser clients listed in
`CORS_EXPOSE_HEADERS` can read it directly with `parseInt` or string comparison.
The value matches the `id` returned by `db.insert_proof_event` and is identical
across the synchronous embed response and the async job download response.
