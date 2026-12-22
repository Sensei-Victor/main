import hashlib
import hmac
import json
import logging
import threading
import time
import urllib.error
from pathlib import Path
from unittest import mock

import pytest

from fetch_external import FetchResult
from webhook import (
    DEAD_LETTER_LIST_MAX_LIMIT,
    DEAD_LETTER_REQUEUE_MAX_BATCH,
    MAX_RETRIES,
    RETRY_BACKOFF_SECONDS,
    RETRY_JITTER_FRACTION,
    WebhookWorker,
    compute_lease_duration,
    compute_retry_delay,
    dispatch_webhook,
    lease_deliveries,
    list_dead_lettered_deliveries,
    queue_webhook_deliveries,
    requeue_dead_lettered_deliveries,
    sign_payload,
    update_delivery_status,
    validate_event_types,
)

DOC_PATH = Path(__file__).resolve().parent / "docs" / "webhooks.md"

SAMPLE_PAYLOAD = {
    "event_type": "embed",
    "video_hash": "a" * 64,
}
SAMPLE_BODY = (
    '{"event_type":"embed","video_hash":"'
    + "a" * 64
    + '"}'
)
SAMPLE_SECRET = "whsec_test_secret"
SAMPLE_TIMESTAMP = 1700000000
SAMPLE_SIGNATURE = "279de12b5d5c5157d75c884b6cad8caef222af865638c922969ed4e920c5beaf"


def test_sign_payload_documented_sample():
    body = json.dumps(SAMPLE_PAYLOAD, separators=(",", ":")).encode("utf-8")

    assert body == SAMPLE_BODY.encode("utf-8")
    assert sign_payload(body, SAMPLE_SECRET, SAMPLE_TIMESTAMP) == SAMPLE_SIGNATURE


def test_documentation_contains_verified_sample():
    document = DOC_PATH.read_text(encoding="utf-8")

    assert SAMPLE_BODY in document
    assert SAMPLE_SECRET in document
    assert str(SAMPLE_TIMESTAMP) in document
    assert f"v1={SAMPLE_SIGNATURE}" in document


def test_documented_header_verifies_with_snippet_logic():
    header = f"t={SAMPLE_TIMESTAMP},v1={SAMPLE_SIGNATURE}"
    parts = {}
    for item in header.split(","):
        key, separator, value = item.strip().partition("=")
        assert separator
        parts[key] = value

    signed = f"{int(parts['t'])}.".encode("utf-8") + SAMPLE_BODY.encode("utf-8")
    expected = hmac.new(
        SAMPLE_SECRET.encode("utf-8"), signed, hashlib.sha256
    ).hexdigest()

    assert hmac.compare_digest(expected, parts["v1"])


def test_retry_constants_match_documentation():
    assert MAX_RETRIES == 5
    assert RETRY_BACKOFF_SECONDS == [10, 60, 300, 3600, 86400]


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_success(mock_safe_urlopen, mock_update):
    mock_safe_urlopen.return_value = FetchResult(status=200, body=b"ok")

    delivery = {
        "delivery_id": 1,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 0,
        "lease_token": "tok-1",
        "payload": {"event_type": "embed"},
    }
    dispatch_webhook(delivery)

    mock_update.assert_called_once_with(1, True, 200, 0, lease_token="tok-1")


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_failure(mock_safe_urlopen, mock_update):
    mock_safe_urlopen.side_effect = urllib.error.HTTPError(
        "http://example.com", 500, "Internal Error", {}, None
    )

    delivery = {
        "delivery_id": 2,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 1,
        "lease_token": "tok-2",
        "payload": {"event_type": "extract"},
    }
    dispatch_webhook(delivery)

    mock_update.assert_called_once_with(2, False, 500, 1, lease_token="tok-2")


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
@mock.patch("webhook.time.time", return_value=SAMPLE_TIMESTAMP)
def test_dispatch_webhook_sends_documented_signature(
    _mock_time, mock_safe_urlopen, _mock_update
):
    mock_safe_urlopen.return_value = FetchResult(status=204, body=b"")

    delivery = {
        "delivery_id": 3,
        "url": "http://example.com/webhook",
        "secret_key": SAMPLE_SECRET,
        "retry_count": 0,
        "payload": SAMPLE_PAYLOAD,
    }
    dispatch_webhook(delivery)

    request = mock_safe_urlopen.call_args.args[0]
    assert request.data == SAMPLE_BODY.encode("utf-8")
    assert request.get_header("X-harpocrates-signature") == (
        f"t={SAMPLE_TIMESTAMP},v1={SAMPLE_SIGNATURE}"
    )


def _queue_connection(event_row):
    cursor = mock.MagicMock()
    cursor.fetchone.return_value = event_row

    cursor_context = mock.MagicMock()
    cursor_context.__enter__.return_value = cursor

    connection = mock.MagicMock()
    connection.cursor.return_value = cursor_context

    connection_context = mock.MagicMock()
    connection_context.__enter__.return_value = connection

    return connection, cursor, connection_context


def _inserted_subscription_ids(cursor):
    return [
        call.args[1]
        for call in cursor.execute.call_args_list
        if "insert into webhook_deliveries" in call.args[0].lower()
    ]


def test_queue_deliveries_filtered():
    subs = [
        {"id": 1, "event_types": ["register"]},
        {"id": 2, "event_types": ["embed"]},
    ]
    connection, cursor, context = _queue_connection({"event_type": "register"})

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_active_subscriptions", return_value=subs), \
            mock.patch("webhook.get_connection", return_value=context):
        queue_webhook_deliveries(7)

    assert _inserted_subscription_ids(cursor) == [(1, 7)]
    connection.commit.assert_called_once()


def test_queue_deliveries_unfiltered():
    subs = [
        {"id": 1, "event_types": None},
        {"id": 2, "event_types": ["embed"]},
    ]
    connection, cursor, context = _queue_connection({"event_type": "register"})

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_active_subscriptions", return_value=subs), \
            mock.patch("webhook.get_connection", return_value=context):
        queue_webhook_deliveries(8)

    assert _inserted_subscription_ids(cursor) == [(1, 8)]
    connection.commit.assert_called_once()


def test_queue_deliveries_missing_event_is_ignored():
    subs = [{"id": 1, "event_types": None}]
    _connection, cursor, context = _queue_connection(None)

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_active_subscriptions", return_value=subs), \
            mock.patch("webhook.get_connection", return_value=context):
        queue_webhook_deliveries(999)

    assert _inserted_subscription_ids(cursor) == []


def test_validate_event_types_allows_known():
    assert validate_event_types(["registration", "revocation"]) == [
        "registration",
        "revocation",
    ]
    assert validate_event_types(None) is None


def test_validate_event_types_rejects_unknown():
    with pytest.raises(ValueError):
        validate_event_types(["embed"])


def _dispatch_and_capture(mock_safe_urlopen, delivery):
    mock_safe_urlopen.return_value = FetchResult(status=204, body=b"")
    dispatch_webhook(delivery)
    return mock_safe_urlopen.call_args.args[0]


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_sends_delivery_attempt_and_event_headers(
    mock_safe_urlopen, _mock_update
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 42,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 0,
        "payload": {"event_type": "register", "proof_id": "b" * 64},
    })

    assert request.get_header("X-harpocrates-delivery") == "42"
    assert request.get_header("X-harpocrates-attempt") == "1"
    assert request.get_header("X-harpocrates-event") == "register"


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_attempt_header_counts_retries(
    mock_safe_urlopen, _mock_update
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 7,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 3,
        "payload": {"event_type": "embed"},
    })

    assert request.get_header("X-harpocrates-delivery") == "7"
    assert request.get_header("X-harpocrates-attempt") == "4"


@pytest.mark.parametrize("payload", [
    {"video_hash": "a" * 64},
    {"event_type": None},
    {"event_type": ""},
    {"event_type": "bad\r\nInjected: yes"},
])
@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_omits_event_header_without_safe_event_type(
    mock_safe_urlopen, _mock_update, payload
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 9,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 0,
        "payload": payload,
    })

    assert request.get_header("X-harpocrates-event") is None
    assert request.get_header("X-harpocrates-delivery") == "9"
    assert request.get_header("X-harpocrates-attempt") == "1"


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
@mock.patch("webhook.time.time", return_value=SAMPLE_TIMESTAMP)
def test_new_headers_leave_signature_and_body_unchanged(
    _mock_time, mock_safe_urlopen, _mock_update
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 3,
        "url": "http://example.com/webhook",
        "secret_key": SAMPLE_SECRET,
        "retry_count": 2,
        "payload": SAMPLE_PAYLOAD,
    })

    assert request.data == SAMPLE_BODY.encode("utf-8")
    assert request.get_header("X-harpocrates-signature") == (
        f"t={SAMPLE_TIMESTAMP},v1={SAMPLE_SIGNATURE}"
    )
    header_values = [
        request.get_header("X-harpocrates-delivery"),
        request.get_header("X-harpocrates-attempt"),
    ]
    assert header_values == ["3", "3"]
    for value in header_values:
        assert "a" * 64 not in value


def test_compute_lease_duration_covers_sequential_batch():
    # Default: 10 deliveries * (5s connect + 10s read) + 15s buffer = 165s
    assert compute_lease_duration() == 165
    assert compute_lease_duration(4, connect_timeout=2.5, read_timeout=5.0, buffer_seconds=10.0) == 40
    assert compute_lease_duration(0, connect_timeout=0.0, read_timeout=0.0, buffer_seconds=0.0) == 1


def test_lease_deliveries_stores_token_and_sizes_lease():
    from datetime import datetime, timezone

    connection, cursor, context = _queue_connection(None)
    cursor.fetchall.return_value = [
        {
            "id": 11,
            "subscription_id": 5,
            "event_id": 99,
            "retry_count": 1,
            "lease_token": "fixedtoken123",
        }
    ]
    cursor.fetchone.return_value = {
        "url": "https://example.com/hook",
        "secret_key": "sec",
        "event_type": "register",
        "file_name": None,
        "video_hash": "a" * 64,
        "metadata_hash": None,
        "proof_id": None,
        "tier": None,
        "embedded_hash": None,
        "tx_hash": None,
        "tx_status": None,
        "source_address": None,
        "contract_id": None,
        "metadata": None,
        "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_connection", return_value=context), \
            mock.patch("webhook.uuid.uuid4", return_value=mock.Mock(hex="fixedtoken123")):
        deliveries = lease_deliveries(limit=10, connect_timeout=5.0, read_timeout=10.0)

    assert len(deliveries) == 1
    assert deliveries[0]["delivery_id"] == 11
    assert deliveries[0]["lease_token"] == "fixedtoken123"

    update_sql, update_params = cursor.execute.call_args_list[0].args
    assert "lease_token = %s" in update_sql
    lease_expires, lease_token, now, _now2, _now3, limit = update_params
    assert lease_token == "fixedtoken123"
    assert limit == 10
    assert (lease_expires - now).total_seconds() == 165
    connection.commit.assert_called_once()


def test_update_delivery_status_fences_with_lease_token():
    connection, cursor, context = _queue_connection(None)
    cursor.rowcount = 1

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_connection", return_value=context):
        updated = update_delivery_status(11, True, 200, 0, lease_token="tok-valid")

    assert updated is True
    sql, params = cursor.execute.call_args.args
    assert "WHERE id = %s AND lease_token = %s" in sql
    assert "lease_token = NULL" in sql
    assert params[-2:] == (11, "tok-valid")
    connection.commit.assert_called_once()


def test_update_delivery_status_ignores_stale_lease_token(caplog):
    import logging

    connection, cursor, context = _queue_connection(None)
    cursor.rowcount = 0

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_connection", return_value=context), \
            caplog.at_level(logging.WARNING, logger="harpocrates.webhook"):
        updated = update_delivery_status(11, False, 500, 0, lease_token="tok-stale")

    assert updated is False
    assert any("stale lease token" in r.getMessage() for r in caplog.records)
    connection.commit.assert_called_once()


@pytest.mark.parametrize("bad_token", [None, ""])
def test_update_delivery_status_rejects_missing_lease_token(bad_token):
    connection, cursor, context = _queue_connection(None)

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_connection", return_value=context):
        updated = update_delivery_status(11, True, 200, 0, lease_token=bad_token)

    assert updated is False
    cursor.execute.assert_not_called()


# ---------------------------------------------------------------------------
# Private-network blocking, DNS rebinding resistance, and redirect refusal
# ---------------------------------------------------------------------------


def _addrinfo(ip: str, port: int = 80):
    import socket

    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]


class _FakeStreamSocket:
    """In-memory socket returning a canned raw HTTP response for transport tests."""

    def __init__(self, raw_response: bytes):
        self._raw_response = raw_response
        self.connected_to = None
        self.sent = bytearray()
        self.closed = False
        self.timeouts = []

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def connect(self, sockaddr):
        self.connected_to = sockaddr

    def sendall(self, data):
        self.sent.extend(data)

    def send(self, data):
        self.sent.extend(data)
        return len(data)

    def makefile(self, mode="rb", buffering=-1):
        from io import BytesIO

        return BytesIO(self._raw_response)

    def close(self):
        self.closed = True


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_enables_private_network_block_and_disables_redirects(
    mock_safe_urlopen, _mock_update
):
    mock_safe_urlopen.return_value = FetchResult(status=200, body=b"ok")

    dispatch_webhook({
        "delivery_id": 50,
        "url": "https://hooks.example.com/events",
        "secret_key": "sec",
        "retry_count": 0,
        "lease_token": "tok-50",
        "payload": {"event_type": "registration"},
    })

    kwargs = mock_safe_urlopen.call_args.kwargs
    assert kwargs["block_private_networks"] is True
    assert kwargs["follow_redirects"] is False


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",           # IPv4 loopback
        "::1",                 # IPv6 loopback
        "10.0.0.1",            # RFC1918 private
        "172.16.0.1",          # RFC1918 private
        "192.168.1.1",         # RFC1918 private
        "fc00::1",             # IPv6 unique local (private)
        "169.254.169.254",     # IPv4 link-local / metadata
        "fe80::1",             # IPv6 link-local
        "224.0.0.1",           # IPv4 multicast
        "ff02::1",             # IPv6 multicast
        "0.0.0.0",             # IPv4 unspecified
        "::",                  # IPv6 unspecified
        "100.64.0.1",          # CGNAT non-global
        "240.0.0.1",           # reserved
        "::ffff:127.0.0.1",    # IPv4-mapped IPv6 loopback
        "::ffff:169.254.169.254",  # IPv4-mapped IPv6 link-local
    ],
)
def test_dispatch_webhook_blocks_disallowed_resolved_addresses(ip, caplog):
    import logging

    url = "https://secret-tenant.example.com/private-hook?token=supersecret"
    delivery = {
        "delivery_id": 101,
        "url": url,
        "secret_key": "sec",
        "retry_count": 0,
        "lease_token": "tok-101",
        "payload": {"event_type": "registration"},
    }

    with mock.patch("fetch_external.socket.getaddrinfo", return_value=_addrinfo(ip, 443)), \
            mock.patch("fetch_external.socket.socket") as mock_sock, \
            mock.patch("webhook.update_delivery_status") as mock_update, \
            caplog.at_level(logging.WARNING, logger="harpocrates.webhook"):
        dispatch_webhook(delivery)

    mock_sock.assert_not_called()
    mock_update.assert_called_once_with(101, False, None, 0, lease_token="tok-101")
    messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("reason=private_network_blocked" in msg for msg in messages)
    for msg in messages:
        assert url not in msg
        assert "secret-tenant.example.com" not in msg
        assert "supersecret" not in msg


def test_dispatch_webhook_blocks_mixed_public_and_private_dns_answer(caplog):
    import logging

    mixed = _addrinfo("93.184.216.34", 443) + _addrinfo("10.0.0.5", 443)
    url = "https://dual.example.com/hook"
    delivery = {
        "delivery_id": 102,
        "url": url,
        "secret_key": "sec",
        "retry_count": 0,
        "lease_token": "tok-102",
        "payload": {"event_type": "registration"},
    }

    with mock.patch("fetch_external.socket.getaddrinfo", return_value=mixed), \
            mock.patch("fetch_external.socket.socket") as mock_sock, \
            mock.patch("webhook.update_delivery_status") as mock_update, \
            caplog.at_level(logging.WARNING, logger="harpocrates.webhook"):
        dispatch_webhook(delivery)

    mock_sock.assert_not_called()
    mock_update.assert_called_once_with(102, False, None, 0, lease_token="tok-102")
    messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("reason=private_network_blocked" in msg for msg in messages)
    assert all(url not in msg for msg in messages)


@pytest.mark.parametrize("bad_url", ["file:///etc/passwd", "ftp://example.com/hook"])
def test_dispatch_webhook_blocks_disallowed_scheme(bad_url, caplog):
    import logging

    delivery = {
        "delivery_id": 103,
        "url": bad_url,
        "secret_key": "sec",
        "retry_count": 0,
        "lease_token": "tok-103",
        "payload": {"event_type": "registration"},
    }

    with mock.patch("fetch_external.socket.socket") as mock_sock, \
            mock.patch("webhook.update_delivery_status") as mock_update, \
            caplog.at_level(logging.WARNING, logger="harpocrates.webhook"):
        dispatch_webhook(delivery)

    mock_sock.assert_not_called()
    mock_update.assert_called_once_with(103, False, None, 0, lease_token="tok-103")
    messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("reason=disallowed_scheme" in msg for msg in messages)
    assert all(bad_url not in msg for msg in messages)


@pytest.mark.parametrize("rebound_ip", ["127.0.0.1", "169.254.169.254"])
def test_dispatch_webhook_resists_dns_rebinding_at_connect_time(rebound_ip, caplog):
    """Pre-flight DNS returns a public IP; connect-time DNS rebinds to a private IP."""
    import logging

    url = "http://rebind.example.com/secret-hook"
    delivery = {
        "delivery_id": 104,
        "url": url,
        "secret_key": "sec",
        "retry_count": 0,
        "lease_token": "tok-104",
        "payload": {"event_type": "registration"},
    }

    with mock.patch(
        "fetch_external.socket.getaddrinfo",
        side_effect=[_addrinfo("93.184.216.34", 80), _addrinfo(rebound_ip, 80)],
    ) as mock_gai, \
            mock.patch("fetch_external.socket.socket") as mock_sock, \
            mock.patch("webhook.update_delivery_status") as mock_update, \
            caplog.at_level(logging.WARNING, logger="harpocrates.webhook"):
        dispatch_webhook(delivery)

    assert mock_gai.call_count == 2
    mock_sock.assert_not_called()
    mock_update.assert_called_once_with(104, False, None, 0, lease_token="tok-104")
    messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("reason=private_network_blocked" in msg for msg in messages)
    for msg in messages:
        assert url not in msg
        assert "rebind.example.com" not in msg


def test_dispatch_webhook_connects_directly_to_validated_public_ip():
    fake_sock = _FakeStreamSocket(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    )
    delivery = {
        "delivery_id": 105,
        "url": "http://public.example.com/hook",
        "secret_key": "sec",
        "retry_count": 0,
        "lease_token": "tok-105",
        "payload": {"event_type": "registration"},
    }

    with mock.patch(
        "fetch_external.socket.getaddrinfo",
        return_value=_addrinfo("93.184.216.34", 80),
    ), \
            mock.patch("fetch_external.socket.socket", return_value=fake_sock), \
            mock.patch("webhook.update_delivery_status") as mock_update:
        dispatch_webhook(delivery)

    assert fake_sock.connected_to == ("93.184.216.34", 80)
    assert b"Host: public.example.com\r\n" in fake_sock.sent
    mock_update.assert_called_once_with(105, True, 200, 0, lease_token="tok-105")


@pytest.mark.parametrize("redirect_code", [301, 302, 303, 307, 308])
def test_dispatch_webhook_treats_redirects_as_failed_without_following_or_logging_url(
    redirect_code, caplog
):
    import logging

    sub_url = "http://public.example.com/private-subscriber-path?k=secret"
    location_url = "http://169.254.169.254/latest/meta-data/"
    fake_sock = _FakeStreamSocket(
        (
            f"HTTP/1.1 {redirect_code} Redirect\r\n"
            f"Location: {location_url}\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
    )
    delivery = {
        "delivery_id": 106,
        "url": sub_url,
        "secret_key": "sec",
        "retry_count": 1,
        "lease_token": "tok-106",
        "payload": {"event_type": "registration"},
    }

    with mock.patch(
        "fetch_external.socket.getaddrinfo",
        return_value=_addrinfo("93.184.216.34", 80),
    ), \
            mock.patch("fetch_external.socket.socket", return_value=fake_sock) as mock_sock_cls, \
            mock.patch("webhook.update_delivery_status") as mock_update, \
            caplog.at_level(logging.WARNING, logger="harpocrates.webhook"):
        dispatch_webhook(delivery)

    # Only one socket was ever opened; the redirect Location was never followed.
    assert mock_sock_cls.call_count == 1
    mock_update.assert_called_once_with(
        106, False, redirect_code, 1, lease_token="tok-106"
    )
    messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any(
        f"reason=redirect_blocked, status={redirect_code}" in msg for msg in messages
    )
    for msg in messages:
        assert sub_url not in msg
        assert location_url not in msg
        assert "private-subscriber-path" not in msg
        assert "169.254.169.254" not in msg


def test_safe_urlopen_no_redirect_never_hits_redirect_target(monkeypatch):
    """Live local HTTP server test proving follow_redirects=False stops at 302."""
    import http.server
    import threading
    import urllib.request

    from fetch_external import (
        REASON_REDIRECT_BLOCKED,
        RedirectBlockedError,
        safe_urlopen,
    )

    for var in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")

    hits = {"start": 0, "target": 0}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length:
                self.rfile.read(content_length)
            if self.path == "/start":
                hits["start"] += 1
                self.send_response(302)
                self.send_header("Location", "/target")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                hits["target"] += 1
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        def log_message(self, format, *args):
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/start",
            data=b"{}",
            method="POST",
        )
        with pytest.raises(RedirectBlockedError) as exc_info:
            safe_urlopen(
                req,
                connect_timeout=2.0,
                read_timeout=2.0,
                block_private_networks=False,
                follow_redirects=False,
            )
    finally:
        server.shutdown()
        server.server_close()

    assert exc_info.value.status_code == 302
    assert exc_info.value.reason == REASON_REDIRECT_BLOCKED
    assert "127.0.0.1" not in str(exc_info.value)
    assert "/target" not in str(exc_info.value)
    assert hits == {"start": 1, "target": 0}
