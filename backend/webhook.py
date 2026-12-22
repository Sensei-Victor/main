import hashlib
import hmac
import json
import logging
import math
import random
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, List, Optional
import urllib.request
import urllib.error

from psycopg.types.json import Jsonb

from db import get_connection, database_url
from fetch_external import (
    BlockedDestinationError,
    FetchTimeoutError,
    REASON_REDIRECT_BLOCKED,
    RedirectBlockedError,
    ResponseTooLargeError,
    safe_urlopen,
)
from logging_utils import sanitize_exception

LOGGER = logging.getLogger("harpocrates.webhook")
if not LOGGER.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    LOGGER.addHandler(handler)
LOGGER.setLevel(logging.INFO)

# Module-level defaults — overridden by callers that pass explicit values
# (typically sourced from AppConfig).
_DEFAULT_CONNECT_TIMEOUT: float = 5.0
_DEFAULT_READ_TIMEOUT: float = 10.0
_DEFAULT_MAX_RESPONSE_BYTES: int = 65_536  # 64 KiB
_DEFAULT_BATCH_SIZE: int = 10
_DEFAULT_LEASE_BUFFER_SECONDS: float = 15.0


MAX_RETRIES = 5
RETRY_BACKOFF_SECONDS = [10, 60, 300, 3600, 86400]  # 10s, 1m, 5m, 1h, 1d
RETRY_JITTER_FRACTION: float = 0.2

# Dead-letter inspection/requeue bounds used by the manage.py CLI. The list
# endpoint never selects payloads, subscription secrets or URLs.
DEAD_LETTER_STATUS = "dead_letter"
DEAD_LETTER_LIST_DEFAULT_LIMIT = 100
DEAD_LETTER_LIST_MAX_LIMIT = 1000
DEAD_LETTER_REQUEUE_MAX_BATCH = 500


def compute_retry_delay(
    retry_count: int,
    *,
    jitter_fraction: float = RETRY_JITTER_FRACTION,
    random_func: Callable[[], float] = random.random,
) -> float:
    """Compute retry backoff delay in seconds with bounded jitter.

    Applies symmetric jitter of ``±jitter_fraction`` around the base schedule
    entry in ``RETRY_BACKOFF_SECONDS``, clamped to ``[0, RETRY_BACKOFF_SECONDS[-1]]``
    so the maximum delay is never exceeded.
    """
    if not isinstance(jitter_fraction, (int, float)) or isinstance(jitter_fraction, bool):
        raise ValueError("jitter_fraction must be a finite float between 0.0 and 1.0")
    jitter = float(jitter_fraction)
    if not math.isfinite(jitter) or jitter < 0.0 or jitter > 1.0:
        raise ValueError("jitter_fraction must be a finite float between 0.0 and 1.0")

    index = max(0, int(retry_count))
    base_delay = float(
        RETRY_BACKOFF_SECONDS[index]
        if index < len(RETRY_BACKOFF_SECONDS)
        else RETRY_BACKOFF_SECONDS[-1]
    )
    max_delay = float(RETRY_BACKOFF_SECONDS[-1])

    if jitter == 0.0:
        return min(base_delay, max_delay)

    sample = float(random_func())
    if not math.isfinite(sample):
        raise ValueError("random_func must return a finite float")
    clamped_sample = min(1.0, max(0.0, sample))
    factor = 1.0 + (2.0 * clamped_sample - 1.0) * jitter
    return max(0.0, min(base_delay * factor, max_delay))


# Fixed allow-list of event types a subscription may filter on.
ALLOWED_EVENT_TYPES = frozenset({
    "registration",
    "revocation",
    "transfer",
    "verification",
})


def validate_event_types(event_types: Optional[List[str]]) -> Optional[List[str]]:
    """Validate a subscription's event_types filter.

    Returns None when the filter is absent (meaning "all events"). Raises
    ValueError if any name is not in the allow-list.
    """
    if event_types is None:
        return None
    if not isinstance(event_types, (list, tuple)):
        raise ValueError("event_types must be a list of strings or None")
    normalized = []
    for name in event_types:
        if not isinstance(name, str) or name not in ALLOWED_EVENT_TYPES:
            raise ValueError(f"Unknown webhook event type: {name!r}")
        normalized.append(name)
    return normalized


def get_active_subscriptions() -> List[dict]:
    if not database_url():
        return []
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, url, secret_key, event_types FROM webhook_subscriptions WHERE is_active = true"
            )
            return [dict(row) for row in cur.fetchall()]


def queue_webhook_deliveries(event_id: int) -> None:
    subs = get_active_subscriptions()
    if not subs:
        return

    if not database_url():
        return

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT event_type FROM proof_events WHERE id = %s",
                (event_id,)
            )
            event_row = cur.fetchone()
            if event_row is None:
                LOGGER.warning(
                    "queue_webhook_deliveries: event %d not found", event_id
                )
                return
            event_type = event_row["event_type"]

            for sub in subs:
                sub_types = sub.get("event_types")
                if sub_types is not None and event_type not in sub_types:
                    continue
                cur.execute(
                    """
                    INSERT INTO webhook_deliveries (subscription_id, event_id, status)
                    VALUES (%s, %s, 'pending')
                    """,
                    (sub["id"], event_id)
                )
        conn.commit()


def compute_lease_duration(
    batch_size: int = _DEFAULT_BATCH_SIZE,
    *,
    connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float = _DEFAULT_READ_TIMEOUT,
    buffer_seconds: float = _DEFAULT_LEASE_BUFFER_SECONDS,
) -> int:
    """Compute a lease duration (seconds) sized for a sequential batch."""
    effective_batch = max(1, int(batch_size))
    per_delivery = max(0.0, float(connect_timeout)) + max(0.0, float(read_timeout))
    total = effective_batch * per_delivery + max(0.0, float(buffer_seconds))
    return max(1, math.ceil(total))


def lease_deliveries(
    limit: int = _DEFAULT_BATCH_SIZE,
    lease_duration: Optional[int] = None,
    *,
    connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float = _DEFAULT_READ_TIMEOUT,
) -> List[dict]:
    if not database_url():
        return []

    effective_duration = (
        compute_lease_duration(
            limit,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
        )
        if lease_duration is None
        else lease_duration
    )

    now = datetime.now(timezone.utc)
    lease_expires = now + timedelta(seconds=effective_duration)
    lease_token = uuid.uuid4().hex

    with get_connection() as conn:
        with conn.cursor() as cur:
            # Select pending or failed deliveries that are ready for retry, and aren't currently leased
            cur.execute(
                """
                UPDATE webhook_deliveries
                SET lease_expires_at = %s, lease_token = %s, updated_at = %s
                WHERE id IN (
                    SELECT id FROM webhook_deliveries
                    WHERE status IN ('pending', 'failed')
                      AND next_retry_at <= %s
                      AND (lease_expires_at IS NULL OR lease_expires_at <= %s)
                    ORDER BY next_retry_at ASC
                    FOR UPDATE SKIP LOCKED
                    LIMIT %s
                )
                RETURNING id, subscription_id, event_id, retry_count, lease_token
                """,
                (lease_expires, lease_token, now, now, now, limit)
            )
            deliveries = [dict(row) for row in cur.fetchall()]

            if not deliveries:
                return []

            # Fetch extra data for dispatch (url, secret, payload)
            results = []
            for d in deliveries:
                cur.execute(
                    """
                    SELECT s.url, s.secret_key, e.event_type, e.file_name, e.video_hash,
                           e.metadata_hash, e.proof_id, e.tier, e.embedded_hash,
                           e.tx_hash, e.tx_status, e.source_address, e.contract_id,
                           e.metadata, e.created_at
                    FROM webhook_subscriptions s
                    JOIN proof_events e ON e.id = %s
                    WHERE s.id = %s
                    """,
                    (d["event_id"], d["subscription_id"])
                )
                row = cur.fetchone()
                if row:
                    results.append({
                        "delivery_id": d["id"],
                        "retry_count": d["retry_count"],
                        "lease_token": d["lease_token"],
                        "url": row["url"],
                        "secret_key": row["secret_key"],
                        "payload": {
                            "event_type": row["event_type"],
                            "file_name": row["file_name"],
                            "video_hash": row["video_hash"],
                            "metadata_hash": row["metadata_hash"],
                            "proof_id": row["proof_id"],
                            "tier": row["tier"],
                            "embedded_hash": row["embedded_hash"],
                            "tx_hash": row["tx_hash"],
                            "tx_status": row["tx_status"],
                            "source_address": row["source_address"],
                            "contract_id": row["contract_id"],
                            "metadata": row["metadata"],
                            "created_at": row["created_at"].isoformat() if row["created_at"] else None
                        }
                    })
        conn.commit()
        return results


def update_delivery_status(
    delivery_id: int,
    success: bool,
    status_code: Optional[int],
    retry_count: int,
    lease_token: Optional[str] = None,
    *,
    jitter_fraction: float = RETRY_JITTER_FRACTION,
    random_func: Callable[[], float] = random.random,
) -> bool:
    if not database_url():
        return False
    if not lease_token:
        LOGGER.warning(
            "Webhook delivery %d: skipping status update without lease token",
            delivery_id,
        )
        return False
    now = datetime.now(timezone.utc)

    status = 'success'
    next_retry_at = now
    
    if not success:
        if retry_count >= MAX_RETRIES:
            status = 'dead_letter'
        else:
            status = 'failed'
            delay = compute_retry_delay(
                retry_count,
                jitter_fraction=jitter_fraction,
                random_func=random_func,
            )
            next_retry_at = now + timedelta(seconds=delay)
            retry_count += 1

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE webhook_deliveries
                SET status = %s, retry_count = %s, next_retry_at = %s,
                    last_response_code = %s, lease_expires_at = NULL,
                    lease_token = NULL, updated_at = %s
                WHERE id = %s AND lease_token = %s
                """,
                (status, retry_count, next_retry_at, status_code, now, delivery_id, lease_token)
            )
            updated = cur.rowcount > 0
        conn.commit()

    if not updated:
        LOGGER.warning(
            "Webhook delivery %d: stale lease token; status update ignored",
            delivery_id,
        )
    return updated


def _isoformat(value: Any) -> Optional[str]:
    return value.isoformat() if value is not None else None


def _dead_letter_summary(row: dict) -> dict:
    """Project a delivery row onto fields safe to print.

    ``attempts`` is ``retry_count + 1``: the initial attempt plus each retry,
    matching the ``X-Harpocrates-Attempt`` header. Only ids, attempt counts and
    the last response code are exposed; payloads, subscription secrets and URLs
    are never selected by the query.
    """
    return {
        "delivery_id": row["id"],
        "subscription_id": row["subscription_id"],
        "event_id": row["event_id"],
        "attempts": int(row["retry_count"]) + 1,
        "last_status_code": row["last_response_code"],
        "created_at": _isoformat(row.get("created_at")),
        "updated_at": _isoformat(row.get("updated_at")),
    }


def list_dead_lettered_deliveries(
    limit: int = DEAD_LETTER_LIST_DEFAULT_LIMIT,
) -> List[dict]:
    """Return dead-lettered deliveries with non-sensitive diagnostics only.

    Ordered oldest first so operators requeue the longest-stuck deliveries
    first. Returns ``[]`` when no database is configured.
    """
    if not database_url():
        return []

    bounded = max(1, min(int(limit), DEAD_LETTER_LIST_MAX_LIMIT))
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, subscription_id, event_id, retry_count,
                       last_response_code, created_at, updated_at
                FROM webhook_deliveries
                WHERE status = %s
                ORDER BY updated_at ASC, id ASC
                LIMIT %s
                """,
                (DEAD_LETTER_STATUS, bounded),
            )
            rows = cur.fetchall()
    return [_dead_letter_summary(row) for row in rows]


def requeue_dead_lettered_deliveries(
    delivery_ids: List[int],
    *,
    dry_run: bool = False,
) -> dict:
    """Requeue the selected dead-lettered deliveries.

    Only rows still in ``dead_letter`` are changed; unknown or already-requeued
    ids are reported under ``skipped``. Requeuing resets the retry counter and
    clears any stale lease so the dispatcher can attempt the delivery with the
    full retry schedule. Payloads, secrets and URLs are never read or printed.

    Returns a summary dict with ``requested``, ``requeued``, ``skipped`` and
    ``dry_run``. With ``dry_run`` nothing is written and ``requeued`` lists the
    ids that *would* be requeued.
    """
    requested = sorted({int(delivery_id) for delivery_id in delivery_ids})
    summary = {
        "requested": requested,
        "requeued": [],
        "skipped": [],
        "dry_run": dry_run,
    }
    if not requested or not database_url():
        summary["skipped"] = requested
        return summary
    if len(requested) > DEAD_LETTER_REQUEUE_MAX_BATCH:
        raise ValueError(
            f"at most {DEAD_LETTER_REQUEUE_MAX_BATCH} deliveries can be requeued at once"
        )

    with get_connection() as conn:
        with conn.cursor() as cur:
            if dry_run:
                cur.execute(
                    """
                    SELECT id FROM webhook_deliveries
                    WHERE status = %s AND id = ANY(%s)
                    ORDER BY id
                    """,
                    (DEAD_LETTER_STATUS, requested),
                )
                eligible = [int(row["id"]) for row in cur.fetchall()]
            else:
                cur.execute(
                    """
                    UPDATE webhook_deliveries
                    SET status = 'pending', retry_count = 0, next_retry_at = now(),
                        lease_expires_at = NULL, lease_token = NULL, updated_at = now()
                    WHERE status = %s AND id = ANY(%s)
                    RETURNING id
                    """,
                    (DEAD_LETTER_STATUS, requested),
                )
                eligible = sorted(int(row["id"]) for row in cur.fetchall())
                conn.commit()

    eligible_set = set(eligible)
    summary["requeued"] = eligible
    summary["skipped"] = [i for i in requested if i not in eligible_set]
    return summary


def sign_payload(payload_bytes: bytes, secret: str, timestamp: int) -> str:
    """Generate HMAC SHA-256 signature."""
    mac = hmac.new(secret.encode("utf-8"), digestmod=hashlib.sha256)
    mac.update(f"{timestamp}.".encode("utf-8"))
    mac.update(payload_bytes)
    return mac.hexdigest()


def _is_header_safe(value: Any) -> bool:
    """Return True for a non-empty string that is safe to send as a header value."""
    return (
        isinstance(value, str)
        and bool(value)
        and all(0x20 < ord(ch) < 0x7F for ch in value)
    )


def dispatch_webhook(
    delivery: dict,
    *,
    connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float = _DEFAULT_READ_TIMEOUT,
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
) -> None:
    url = delivery["url"]
    secret = delivery["secret_key"]
    payload = delivery["payload"]

    payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    timestamp = int(time.time())
    signature = sign_payload(payload_bytes, secret, timestamp)

    headers = {
        "Content-Type": "application/json",
        "X-Harpocrates-Signature": f"t={timestamp},v1={signature}",
        "User-Agent": "Harpocrates-Webhook/1.0",
        "X-Harpocrates-Delivery": str(delivery["delivery_id"]),
        "X-Harpocrates-Attempt": str(int(delivery.get("retry_count") or 0) + 1),
    }
    event_type = payload.get("event_type") if isinstance(payload, dict) else None
    if _is_header_safe(event_type):
        headers["X-Harpocrates-Event"] = event_type

    req = urllib.request.Request(url, data=payload_bytes, headers=headers, method="POST")

    success = False
    status_code = None

    try:
        result = safe_urlopen(
            req,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            max_bytes=max_response_bytes,
            block_private_networks=True,
            follow_redirects=False,
        )
        status_code = result.status
        if 200 <= status_code < 300:
            success = True
        elif 300 <= status_code < 400:
            LOGGER.warning(
                "Webhook delivery %d: delivery failed (reason=%s, status=%d)",
                delivery["delivery_id"],
                REASON_REDIRECT_BLOCKED,
                status_code,
            )
        else:
            LOGGER.warning(
                "Webhook delivery %d: non-2xx status %d",
                delivery["delivery_id"],
                status_code,
            )

    except RedirectBlockedError as exc:
        status_code = exc.status_code
        LOGGER.warning(
            "Webhook delivery %d: delivery failed (reason=%s, status=%d)",
            delivery["delivery_id"],
            exc.reason,
            exc.status_code,
        )

    except BlockedDestinationError as exc:
        LOGGER.warning(
            "Webhook delivery %d: delivery failed (reason=%s)",
            delivery["delivery_id"],
            exc.reason,
        )

    except FetchTimeoutError as exc:
        LOGGER.warning(
            "Webhook delivery %d: timeout — %s",
            delivery["delivery_id"],
            exc,
        )

    except ResponseTooLargeError as exc:
        LOGGER.warning(
            "Webhook delivery %d: oversized response — %s",
            delivery["delivery_id"],
            exc,
        )

    except urllib.error.HTTPError as exc:
        status_code = exc.code
        if 300 <= exc.code < 400:
            LOGGER.warning(
                "Webhook delivery %d: delivery failed (reason=%s, status=%d)",
                delivery["delivery_id"],
                REASON_REDIRECT_BLOCKED,
                exc.code,
            )
        else:
            LOGGER.warning(
                "Webhook delivery %d: HTTP error %d",
                delivery["delivery_id"],
                exc.code,
            )

    except Exception as exc:  # noqa: BLE001
        LOGGER.warning(
            "Webhook delivery %d: unexpected error — %s",
            delivery["delivery_id"],
            type(exc).__name__,
        )

    update_delivery_status(
        delivery["delivery_id"],
        success,
        status_code,
        delivery["retry_count"],
        lease_token=delivery.get("lease_token"),
    )


class WebhookWorker(threading.Thread):
    """Poll for due webhook deliveries until ``stop()`` is called.

    The poll wait uses a ``threading.Event`` so ``stop()`` wakes the thread
    immediately instead of waiting out the poll interval. Dispatcher loop
    failures are logged with their type and a redacted message from
    ``sanitize_exception`` so raw exception text does not reach logs.
    """

    def __init__(
        self,
        poll_interval: float = 2.0,
        *,
        batch_size: int = _DEFAULT_BATCH_SIZE,
        connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
        read_timeout: float = _DEFAULT_READ_TIMEOUT,
        max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    ):
        super().__init__(daemon=True)
        self.poll_interval = poll_interval
        self.batch_size = batch_size
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.max_response_bytes = max_response_bytes
        self._stop_event = threading.Event()

    @property
    def running(self) -> bool:
        return not self._stop_event.is_set()

    @running.setter
    def running(self, value: bool) -> None:
        if value:
            self._stop_event.clear()
        else:
            self._stop_event.set()

    def run(self):
        LOGGER.info("Starting webhook dispatcher thread")
        while not self._stop_event.is_set():
            try:
                deliveries = lease_deliveries(
                    limit=self.batch_size,
                    connect_timeout=self.connect_timeout,
                    read_timeout=self.read_timeout,
                )
                for delivery in deliveries:
                    dispatch_webhook(
                        delivery,
                        connect_timeout=self.connect_timeout,
                        read_timeout=self.read_timeout,
                        max_response_bytes=self.max_response_bytes,
                    )

                if not deliveries:
                    self._stop_event.wait(self.poll_interval)
            except Exception as exc:  # noqa: BLE001
                safe_error = sanitize_exception(exc)
                LOGGER.error(
                    "Error in webhook dispatcher: %s: %s",
                    safe_error["type"],
                    safe_error["message"],
                )
                self._stop_event.wait(self.poll_interval)

    def stop(self):
        self.running = False
