"""WSGI tests for AnalyticsMiddleware request accounting in backend/analytics/middleware.py."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

backend_dir = str(Path(__file__).resolve().parent)
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

import pytest

from analytics.analytics_engine import RequestContext
from analytics.metrics_collector import AnalyticsOperationalMetrics, MetricDomain
from analytics.middleware import AnalyticsMiddleware, _DEFAULT_EXCLUDED_PATHS


# ---------------------------------------------------------------------------
# Synthetic test doubles
# ---------------------------------------------------------------------------


class _FakeRedaction:
    def sanitize_endpoint_pattern(self, path: str) -> str:
        return path.split("?", 1)[0][:128]


class _FakeEngine:
    """Minimal fake AnalyticsEngine capturing progress, errors, and metrics."""

    def __init__(self) -> None:
        self.metrics = AnalyticsOperationalMetrics()
        self.redaction = _FakeRedaction()
        self.progress_calls: List[Tuple[str, str, Any]] = []
        self.error_calls: List[Tuple[Exception, Any]] = []

    def record_progress(self, domain: str, operation: str, context: Any) -> None:
        self.progress_calls.append((domain, operation, context))

    def record_error(self, exc: Exception, context: Any) -> None:
        self.error_calls.append((exc, context))


class _RecordingMiddleware(AnalyticsMiddleware):
    """AnalyticsMiddleware subclass that also captures record_post_response arguments."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.recorded_calls: List[Dict[str, Any]] = []

    def record_post_response(
        self,
        context: Any,
        status_code: int,
        duration_seconds: float,
        bytes_sent: int = 0,
    ) -> None:
        self.recorded_calls.append(
            {
                "context": context,
                "status_code": status_code,
                "duration_seconds": duration_seconds,
                "bytes_sent": bytes_sent,
            }
        )
        super().record_post_response(context, status_code, duration_seconds, bytes_sent)


def _make_environ(
    path: str = "/api/v1/items",
    method: str = "GET",
    **extra: Any,
) -> Dict[str, Any]:
    env: Dict[str, Any] = {
        "PATH_INFO": path,
        "REQUEST_METHOD": method,
    }
    env.update(extra)
    return env


def _make_start_response() -> Tuple[Callable[..., Callable[[Any], None]], Dict[str, Any]]:
    captured: Dict[str, Any] = {"status": None, "headers": None, "written": []}

    def start_response(status: Any, headers: List[Tuple[str, str]], exc_info: Any = None):
        captured["status"] = status
        captured["headers"] = headers
        captured["exc_info"] = exc_info

        def write(chunk: Any) -> None:
            captured["written"].append(chunk)

        return write

    return start_response, captured


# ---------------------------------------------------------------------------
# Excluded paths
# ---------------------------------------------------------------------------


class TestExcludedPaths:
    @pytest.mark.parametrize("path", sorted(_DEFAULT_EXCLUDED_PATHS))
    def test_default_excluded_paths_bypass_accounting(self, path: str) -> None:
        engine = _FakeEngine()

        def app(environ: dict, start_response: Callable[..., Any]) -> Iterable[bytes]:
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"ok"]

        mw = _RecordingMiddleware(app=app, engine=engine)
        start_response, captured = _make_start_response()

        body = b"".join(mw(_make_environ(path=path), start_response))

        assert body == b"ok"
        assert captured["status"] == "200 OK"
        assert mw.recorded_calls == []
        assert engine.progress_calls == []
        assert engine.metrics.snapshot()["counters"] == {}

    def test_custom_excluded_paths_override_defaults(self) -> None:
        engine = _FakeEngine()

        def app(environ: dict, start_response: Callable[..., Any]) -> Iterable[bytes]:
            start_response("200 OK", [])
            return [b"pong"]

        mw = _RecordingMiddleware(app=app, engine=engine, excluded_paths={"/internal/ping"})

        sr1, _ = _make_start_response()
        assert b"".join(mw(_make_environ(path="/internal/ping"), sr1)) == b"pong"
        assert mw.recorded_calls == []

        sr2, _ = _make_start_response()
        assert b"".join(mw(_make_environ(path="/health"), sr2)) == b"pong"
        assert len(mw.recorded_calls) == 1
        assert mw.recorded_calls[0]["status_code"] == 200

    def test_excluded_path_with_no_app_returns_empty_iterable(self) -> None:
        engine = _FakeEngine()
        mw = _RecordingMiddleware(app=None, engine=engine)
        start_response, _ = _make_start_response()

        assert list(mw(_make_environ(path="/health"), start_response)) == []
        assert mw.recorded_calls == []


# ---------------------------------------------------------------------------
# Status capture and metrics accounting
# ---------------------------------------------------------------------------


class TestStatusCapture:
    @pytest.mark.parametrize(
        "status_str,expected_code,expected_bucket",
        [
            ("200 OK", 200, "status_2xx"),
            ("201 Created", 201, "status_2xx"),
            ("302 Found", 302, "status_3xx"),
            ("404 Not Found", 404, "status_4xx"),
            ("503 Service Unavailable", 503, "status_5xx"),
        ],
    )
    def test_captures_status_code_and_records_metrics(
        self,
        status_str: str,
        expected_code: int,
        expected_bucket: str,
    ) -> None:
        engine = _FakeEngine()

        def app(environ: dict, start_response: Callable[..., Any]) -> Iterable[bytes]:
            start_response(status_str, [("Content-Type", "application/json")])
            return [b"{}"]

        mw = _RecordingMiddleware(app=app, engine=engine)
        start_response, captured = _make_start_response()

        chunks = list(mw(_make_environ(path="/api/proofs", method="POST"), start_response))

        assert chunks == [b"{}"]
        assert captured["status"] == status_str
        assert len(mw.recorded_calls) == 1
        call = mw.recorded_calls[0]
        assert call["status_code"] == expected_code
        assert call["duration_seconds"] >= 0.0
        assert call["context"].status_code == expected_code
        assert call["context"].method == "POST"
        assert call["context"].endpoint_pattern == "/api/proofs"

        snap = engine.metrics.snapshot()
        assert snap["counters"][f"{MetricDomain.ANALYTICS}:request_total"] == 1
        assert snap["counters"][f"{MetricDomain.ANALYTICS}:{expected_bucket}"] == 1
        assert snap["counters"][f"{MetricDomain.PROGRESS}:rpc_completed"] == 1
        assert snap["gauges"][f"{MetricDomain.ANALYTICS}:request_duration_seconds"] >= 0.0
        assert snap["progress_ticks"] == 1
        assert len(engine.progress_calls) == 1
        assert engine.progress_calls[0][:2] == ("network", "rpc_completed")

    @pytest.mark.parametrize("bad_status", ["MALFORMED", "", None])
    def test_malformed_or_missing_status_defaults_to_zero(self, bad_status: Any) -> None:
        engine = _FakeEngine()

        def app(environ: dict, start_response: Callable[..., Any]) -> Iterable[bytes]:
            if bad_status is not None:
                start_response(bad_status, [])
            return [b"body"]

        mw = _RecordingMiddleware(app=app, engine=engine)
        start_response, _ = _make_start_response()

        assert list(mw(_make_environ(), start_response)) == [b"body"]
        assert len(mw.recorded_calls) == 1
        assert mw.recorded_calls[0]["status_code"] == 0
        snap = engine.metrics.snapshot()
        assert snap["counters"][f"{MetricDomain.ANALYTICS}:status_0xx"] == 1


# ---------------------------------------------------------------------------
# Byte counting for iterables and write callables
# ---------------------------------------------------------------------------


class TestByteCounting:
    def test_counts_streaming_iterable_bytes_bytearray_and_str(self) -> None:
        engine = _FakeEngine()
        utf8_str = "héllo"  # 6 bytes in UTF-8

        class _ClosableStream:
            def __init__(self) -> None:
                self.closed = False
                self._chunks = [b"abc", bytearray(b"1234"), utf8_str]

            def __iter__(self):
                return iter(self._chunks)

            def close(self) -> None:
                self.closed = True

        stream = _ClosableStream()

        def app(environ: dict, start_response: Callable[..., Any]) -> Iterable[Any]:
            start_response("200 OK", [])
            return stream

        mw = _RecordingMiddleware(app=app, engine=engine)
        start_response, _ = _make_start_response()

        received = list(mw(_make_environ(path="/api/stream"), start_response))

        assert received == [b"abc", bytearray(b"1234"), utf8_str]
        assert stream.closed is True
        assert len(mw.recorded_calls) == 1
        expected_bytes = len(b"abc") + len(b"1234") + len(utf8_str.encode("utf-8"))
        assert mw.recorded_calls[0]["bytes_sent"] == expected_bytes

    def test_counts_bytes_sent_via_write_callable(self) -> None:
        engine = _FakeEngine()

        def app(environ: dict, start_response: Callable[..., Any]) -> Iterable[bytes]:
            write = start_response("200 OK", [])
            write(b"hello ")
            write(bytearray(b"world"))
            write("!")
            return []

        mw = _RecordingMiddleware(app=app, engine=engine)
        start_response, captured = _make_start_response()

        assert list(mw(_make_environ(path="/api/write"), start_response)) == []
        assert captured["written"] == [b"hello ", bytearray(b"world"), "!"]
        assert len(mw.recorded_calls) == 1
        assert mw.recorded_calls[0]["bytes_sent"] == len(b"hello world!")

    def test_combined_write_callable_and_iterable_records_max_count(self) -> None:
        engine = _FakeEngine()

        def app(environ: dict, start_response: Callable[..., Any]) -> Iterable[bytes]:
            write = start_response("200 OK", [])
            write(b"1234567890")  # 10 bytes
            return [b"ab"]  # 2 bytes

        mw = _RecordingMiddleware(app=app, engine=engine)
        start_response, _ = _make_start_response()

        assert list(mw(_make_environ(), start_response)) == [b"ab"]
        assert mw.recorded_calls[0]["bytes_sent"] == 10

    def test_non_callable_app_returns_empty_without_recording(self) -> None:
        engine = _FakeEngine()
        mw = _RecordingMiddleware(app=None, engine=engine)
        start_response, _ = _make_start_response()

        assert list(mw(_make_environ(path="/api/data"), start_response)) == []
        assert mw.recorded_calls == []


# ---------------------------------------------------------------------------
# Exceptions raised by wrapped app
# ---------------------------------------------------------------------------


class TestWrappedAppExceptions:
    def test_synchronous_app_exception_records_500_and_error_then_reraises(self) -> None:
        engine = _FakeEngine()
        boom = RuntimeError("downstream failure")

        def failing_app(environ: dict, start_response: Callable[..., Any]) -> Iterable[bytes]:
            raise boom

        mw = _RecordingMiddleware(app=failing_app, engine=engine)
        start_response, _ = _make_start_response()

        with pytest.raises(RuntimeError, match="downstream failure"):
            mw(_make_environ(path="/api/explode"), start_response)

        assert len(mw.recorded_calls) == 1
        call = mw.recorded_calls[0]
        assert call["status_code"] == 500
        assert call["bytes_sent"] == 0
        assert call["context"].status_code == 500

        assert len(engine.error_calls) == 1
        recorded_exc, recorded_ctx = engine.error_calls[0]
        assert recorded_exc is boom
        assert recorded_ctx is call["context"]

        snap = engine.metrics.snapshot()
        assert snap["counters"][f"{MetricDomain.ANALYTICS}:request_total"] == 1
        assert snap["counters"][f"{MetricDomain.ANALYTICS}:status_5xx"] == 1

    def test_mid_stream_exception_still_records_accounting_and_closes_iterable(self) -> None:
        engine = _FakeEngine()

        class _FailingStream:
            def __init__(self) -> None:
                self.closed = False

            def __iter__(self):
                yield b"partial"
                raise ValueError("stream aborted")

            def close(self) -> None:
                self.closed = True

        stream = _FailingStream()

        def app(environ: dict, start_response: Callable[..., Any]) -> Iterable[bytes]:
            start_response("200 OK", [])
            return stream

        mw = _RecordingMiddleware(app=app, engine=engine)
        start_response, _ = _make_start_response()

        gen = mw(_make_environ(path="/api/stream-fail"), start_response)
        assert next(iter(gen)) == b"partial"
        with pytest.raises(ValueError, match="stream aborted"):
            next(iter(gen))

        assert stream.closed is True
        assert len(mw.recorded_calls) == 1
        assert mw.recorded_calls[0]["status_code"] == 200
        assert mw.recorded_calls[0]["bytes_sent"] == len(b"partial")


# ---------------------------------------------------------------------------
# Privacy: raw identifiers must never appear in recorded context or metrics
# ---------------------------------------------------------------------------


class TestContextPrivacy:
    def test_raw_request_id_user_agent_and_client_address_never_appear_in_context(self) -> None:
        engine = _FakeEngine()
        raw_request_id = "req-raw-secret-99887766"
        raw_user_agent = "Mozilla/5.0 (PrivateDevice/9.1; SecretToken)"
        raw_client_addr = "203.0.113.42"
        raw_account = "acct-raw-alice-001"
        raw_session = "sess-raw-token-555"

        def app(environ: dict, start_response: Callable[..., Any]) -> Iterable[bytes]:
            start_response("200 OK", [])
            return [b"ok"]

        mw = _RecordingMiddleware(app=app, engine=engine)
        start_response, _ = _make_start_response()

        environ = _make_environ(
            path="/api/v1/verify",
            HTTP_X_REQUEST_ID=raw_request_id,
            HTTP_USER_AGENT=raw_user_agent,
            REMOTE_ADDR=raw_client_addr,
            HTTP_X_USER_TAG=raw_account,
            HTTP_X_SESSION_TAG=raw_session,
        )
        assert list(mw(environ, start_response)) == [b"ok"]

        assert len(mw.recorded_calls) == 1
        ctx: RequestContext = mw.recorded_calls[0]["context"]

        # Tagged fields are populated
        assert ctx.request_id_tag
        assert ctx.user_agent_tag
        assert ctx.ip_tag
        assert ctx.account_id_tag
        assert ctx.session_id_tag

        # Raw values must not appear anywhere in context or metrics snapshot
        ctx_serialized = repr(ctx) + " " + repr(vars(ctx))
        snap_serialized = repr(engine.metrics.snapshot())
        for raw_secret in (
            raw_request_id,
            raw_user_agent,
            raw_client_addr,
            raw_account,
            raw_session,
        ):
            assert raw_secret not in ctx_serialized
            assert raw_secret not in snap_serialized

    def test_missing_optional_headers_produce_safe_defaults(self) -> None:
        engine = _FakeEngine()
        mw = _RecordingMiddleware(app=None, engine=engine)

        ctx = mw.build_context_from_environ({"PATH_INFO": "/api/ping"})

        assert ctx.request_id_tag is not None
        assert ctx.ip_tag is None
        assert ctx.user_agent_tag is None
        assert ctx.account_id_tag is None
        assert ctx.session_id_tag is None
        assert ctx.method == "GET"
