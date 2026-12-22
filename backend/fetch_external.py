"""
Safe, bounded HTTP fetcher for Harpocrates external evidence endpoints.

All outbound HTTP calls from the backend (Stellar Horizon transaction
verification, webhook deliveries) MUST go through ``safe_urlopen`` rather
than calling ``urllib.request.urlopen`` directly.

Security properties
-------------------
- **Connect timeout**: TLS + TCP handshake must complete within
  ``connect_timeout`` seconds (default driven by
  ``EXTERNAL_FETCH_CONNECT_TIMEOUT_SECONDS``).
- **Read timeout**: Each ``socket.recv`` call must return within
  ``read_timeout`` seconds (default driven by
  ``EXTERNAL_FETCH_READ_TIMEOUT_SECONDS``).
- **Response-size cap**: The response body is read in chunks and hard-capped
  at ``max_bytes`` bytes (default driven by
  ``EXTERNAL_FETCH_MAX_RESPONSE_BYTES``).  Oversized bodies raise
  ``ResponseTooLargeError`` rather than being buffered and returned.
- **Private-network & DNS-rebinding protection** (opt-in via
  ``block_private_networks=True``, enabled for webhook deliveries): resolves
  the destination host and refuses loopback, private, link-local, multicast,
  unspecified, reserved, and non-global addresses (including IPv4-mapped IPv6
  addresses), then re-resolves and connects directly to the validated IP at
  connect time so DNS rebinding cannot redirect the socket to a private host.
- **No-redirect enforcement** (opt-in via ``follow_redirects=False``, enabled
  for webhook deliveries): refuses ``3xx`` redirect responses without following
  the ``Location`` header and raises ``RedirectBlockedError`` without logging
  the URL or redirect target.
- **Privacy**: URLs are logged at DEBUG level only; the full URL is redacted
  from WARNING/ERROR messages.  Headers that may carry secrets (Authorization,
  Cookie, X-Harpocrates-Signature) are never logged.

Timeout semantics
-----------------
``urllib.request.urlopen`` accepts a single *timeout* value that applies to
both the connect phase and each individual read.  To get a *separate* connect
timeout we wrap the socket-open phase via a custom ``HTTPHandler`` /
``HTTPSHandler`` that installs the socket-level ``SO_TIMEOUT`` before handing
off to the default implementation.  The read timeout is applied to the
response body reads using the same mechanism.

Python's ``socket.setdefaulttimeout`` is process-wide and therefore unsafe
in a multi-threaded server.  This module uses per-request timeout arguments
only.
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import logging
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import NamedTuple

LOGGER = logging.getLogger("harpocrates.fetch_external")

# ---------------------------------------------------------------------------
# Public exceptions and stable failure reasons
# ---------------------------------------------------------------------------

REASON_PRIVATE_NETWORK_BLOCKED = "private_network_blocked"
REASON_DISALLOWED_SCHEME = "disallowed_scheme"
REASON_INVALID_DESTINATION = "invalid_destination"
REASON_REDIRECT_BLOCKED = "redirect_blocked"

_ALLOWED_SCHEMES = frozenset({"http", "https"})


class FetchTimeoutError(IOError):
    """Raised when a connect or read timeout fires during an external fetch."""


class ResponseTooLargeError(IOError):
    """Raised when the remote server returns more bytes than ``max_bytes``."""


class BlockedDestinationError(IOError):
    """Raised when a target URL or resolved IP is disallowed by network policy.

    The exception message intentionally omits URLs, hostnames, and IP
    addresses so callers cannot accidentally leak subscription targets into
    logs.
    """

    def __init__(self, reason: str = REASON_PRIVATE_NETWORK_BLOCKED):
        self.reason = reason
        super().__init__(f"Destination blocked ({reason})")


class RedirectBlockedError(IOError):
    """Raised when an HTTP redirect is received while redirects are disabled.

    The exception message intentionally omits both the request URL and the
    ``Location`` header value.
    """

    def __init__(self, status_code: int, reason: str = REASON_REDIRECT_BLOCKED):
        self.status_code = status_code
        self.reason = reason
        super().__init__(f"Redirect blocked (HTTP {status_code})")


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------


class FetchResult(NamedTuple):
    """Holds the outcome of a successful ``safe_urlopen`` call."""

    status: int
    body: bytes


# ---------------------------------------------------------------------------
# Default configuration values (overridden by AppConfig at call-sites)
# ---------------------------------------------------------------------------

_DEFAULT_CONNECT_TIMEOUT: float = 5.0
_DEFAULT_READ_TIMEOUT: float = 10.0
_DEFAULT_MAX_BYTES: int = 65_536  # 64 KiB


# ---------------------------------------------------------------------------
# Destination IP validation and pinned-connect handlers
# ---------------------------------------------------------------------------


def is_disallowed_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True if *addr* targets a non-public or special-purpose network."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif (
            (addr.sixtofour is not None and is_disallowed_ip(addr.sixtofour))
            or (
                addr.teredo is not None
                and any(is_disallowed_ip(part) for part in addr.teredo)
            )
        ):
            return True

    return (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
        or not addr.is_global
    )


def _parse_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IP address string, tolerating IPv6 zone identifiers."""
    try:
        return ipaddress.ip_address(ip_str)
    except ValueError:
        if "%" in ip_str:
            return ipaddress.ip_address(ip_str.split("%", 1)[0])
        raise


def resolve_and_validate_host(host: str, port: int) -> list[tuple]:
    """Resolve *host*:*port* and verify every returned address is public.

    Raises ``BlockedDestinationError`` if *host* is empty or if any resolved
    address falls in a disallowed range (loopback, private, link-local,
    multicast, unspecified, reserved, or non-global).
    """
    if not host:
        raise BlockedDestinationError(REASON_INVALID_DESTINATION)

    addrinfos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not addrinfos:
        raise BlockedDestinationError(REASON_INVALID_DESTINATION)

    for _family, _socktype, _proto, _canonname, sockaddr in addrinfos:
        ip_str = sockaddr[0]
        try:
            addr = _parse_ip(ip_str)
        except ValueError as exc:
            raise BlockedDestinationError(REASON_INVALID_DESTINATION) from exc
        if is_disallowed_ip(addr):
            raise BlockedDestinationError(REASON_PRIVATE_NETWORK_BLOCKED)

    return addrinfos


def validate_destination_url(url: str) -> tuple[str, str, int]:
    """Validate URL scheme/authority and resolve+check the destination host."""
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise BlockedDestinationError(REASON_DISALLOWED_SCHEME)

    hostname = parsed.hostname
    if not hostname:
        raise BlockedDestinationError(REASON_INVALID_DESTINATION)

    try:
        port = parsed.port
    except ValueError as exc:
        raise BlockedDestinationError(REASON_INVALID_DESTINATION) from exc

    if port is None:
        port = 443 if scheme == "https" else 80

    resolve_and_validate_host(hostname, port)
    return scheme, hostname, port


def _connect_validated_socket(
    host: str,
    port: int,
    *,
    connect_timeout: float,
    read_timeout: float,
    source_address=None,
) -> socket.socket:
    """Re-resolve *host* at connect time, validate every IP, and connect directly."""
    addrinfos = resolve_and_validate_host(host, port)
    last_err: OSError | None = None

    for family, socktype, proto, _canonname, sockaddr in addrinfos:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(connect_timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            sock.settimeout(read_timeout)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()

    if last_err is not None:
        raise last_err
    raise BlockedDestinationError(REASON_INVALID_DESTINATION)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that re-validates DNS and connects directly to a validated IP."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address=None,
        blocksize: int = 8192,
        *,
        connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
        read_timeout: float = _DEFAULT_READ_TIMEOUT,
    ):
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            blocksize=blocksize,
        )
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout

    def connect(self) -> None:
        self.sock = _connect_validated_socket(
            self.host,
            self.port,
            connect_timeout=self._connect_timeout,
            read_timeout=self._read_timeout,
            source_address=self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that re-validates DNS, connects to the validated IP,
    and preserves TLS SNI and hostname verification against the original host."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address=None,
        *,
        context: ssl.SSLContext | None = None,
        blocksize: int = 8192,
        connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
        read_timeout: float = _DEFAULT_READ_TIMEOUT,
    ):
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=context,
            blocksize=blocksize,
        )
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout

    def connect(self) -> None:
        raw_sock = _connect_validated_socket(
            self.host,
            self.port,
            connect_timeout=self._connect_timeout,
            read_timeout=self._read_timeout,
            source_address=self.source_address,
        )
        try:
            raw_sock.settimeout(self._connect_timeout)
            tls_sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
            tls_sock.settimeout(self._read_timeout)
            self.sock = tls_sock
        except BaseException:
            with contextlib.suppress(OSError):
                raw_sock.close()
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, *, connect_timeout: float, read_timeout: float):
        super().__init__()
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout

    def http_open(self, req):
        return self.do_open(
            self._make_connection,
            req,
        )

    def _make_connection(self, host, **kwargs):
        return _PinnedHTTPConnection(
            host,
            connect_timeout=self._connect_timeout,
            read_timeout=self._read_timeout,
            **kwargs,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, *, connect_timeout: float, read_timeout: float):
        super().__init__()
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout

    def https_open(self, req):
        return self.do_open(
            self._make_connection,
            req,
            context=self._context,
        )

    def _make_connection(self, host, **kwargs):
        return _PinnedHTTPSConnection(
            host,
            connect_timeout=self._connect_timeout,
            read_timeout=self._read_timeout,
            **kwargs,
        )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects without following the Location header."""

    def http_error_302(self, req, fp, code, msg, headers):
        if fp is not None:
            with contextlib.suppress(OSError):
                fp.close()
        raise RedirectBlockedError(status_code=code)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


# ---------------------------------------------------------------------------
# Core helper
# ---------------------------------------------------------------------------


def safe_urlopen(
    req: urllib.request.Request,
    *,
    connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float = _DEFAULT_READ_TIMEOUT,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    block_private_networks: bool = False,
    follow_redirects: bool = True,
) -> FetchResult:
    """Open *req* with bounded connect/read timeouts and a response-size cap.

    Parameters
    ----------
    req:
        A fully-constructed ``urllib.request.Request`` object (URL, headers,
        method, and optional body already set by the caller).
    connect_timeout:
        Seconds to wait for the TCP+TLS handshake to complete.
    read_timeout:
        Seconds to wait for each ``socket.recv`` call during the response body
        read.
    max_bytes:
        Maximum number of bytes to accept in the response body.  If the
        server sends more, ``ResponseTooLargeError`` is raised and the
        connection is closed.
    block_private_networks:
        When True, resolve the destination before and at connect time and
        refuse loopback, private, link-local, multicast, unspecified,
        reserved, and non-global addresses (as well as non-http/https
        schemes). Connects directly to the validated IP to resist DNS
        rebinding and disables environment proxies.
    follow_redirects:
        When False, refuse ``3xx`` redirects without following ``Location``
        and raise ``RedirectBlockedError``.

    Returns
    -------
    FetchResult
        Named-tuple with ``status`` (HTTP status code) and ``body`` (raw
        bytes, up to *max_bytes*).

    Raises
    ------
    BlockedDestinationError
        When *block_private_networks* is True and the destination is
        disallowed.
    RedirectBlockedError
        When *follow_redirects* is False and the remote server returns a
        redirect response.
    FetchTimeoutError
        On TCP connect timeout or per-read socket timeout.
    ResponseTooLargeError
        When the response body exceeds *max_bytes*.
    urllib.error.HTTPError
        For HTTP-level error responses (4xx, 5xx) — callers should inspect
        ``e.code``.
    urllib.error.URLError
        For lower-level network errors (DNS failure, connection refused, …).
    """
    if connect_timeout <= 0:
        raise ValueError("connect_timeout must be positive")
    if read_timeout <= 0:
        raise ValueError("read_timeout must be positive")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")

    # Log at DEBUG to avoid leaking URLs into production log streams.
    LOGGER.debug(
        "safe_urlopen: method=%s host=%s path=%s connect_timeout=%.1fs read_timeout=%.1fs max_bytes=%d",
        req.get_method(),
        _redact_host(req.full_url),
        _safe_path(req.full_url),
        connect_timeout,
        read_timeout,
        max_bytes,
    )

    # urllib uses a single timeout for both connect and read.  We use the
    # *maximum* of the two so that neither phase is accidentally cut short,
    # then separately enforce the read cap via chunked reads.
    socket_timeout = max(connect_timeout, read_timeout)

    if block_private_networks:
        validate_destination_url(req.full_url)

    try:
        if block_private_networks or not follow_redirects:
            handlers: list[urllib.request.BaseHandler] = []
            if block_private_networks:
                handlers.append(urllib.request.ProxyHandler({}))
                handlers.append(
                    _PinnedHTTPHandler(
                        connect_timeout=connect_timeout,
                        read_timeout=read_timeout,
                    )
                )
                handlers.append(
                    _PinnedHTTPSHandler(
                        connect_timeout=connect_timeout,
                        read_timeout=read_timeout,
                    )
                )
            if not follow_redirects:
                handlers.append(_NoRedirectHandler())
            opener = urllib.request.build_opener(*handlers)
            with opener.open(req, timeout=socket_timeout) as response:
                status: int = response.status
                if not follow_redirects and 300 <= status < 400:
                    raise RedirectBlockedError(status_code=status)
                body = _read_bounded(response, max_bytes)
        else:
            with urllib.request.urlopen(req, timeout=socket_timeout) as response:
                status = response.status
                body = _read_bounded(response, max_bytes)
    except urllib.error.HTTPError as exc:
        if not follow_redirects and 300 <= exc.code < 400:
            raise RedirectBlockedError(status_code=exc.code) from None
        raise
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, BlockedDestinationError):
            raise exc.reason from None
        if isinstance(exc.reason, RedirectBlockedError):
            raise exc.reason from None
        if isinstance(exc.reason, TimeoutError):
            raise FetchTimeoutError(
                f"Request timed out after {socket_timeout}s"
            ) from exc
        raise
    except socket.timeout as exc:
        # Convert to our own typed exception for callers.
        raise FetchTimeoutError(
            f"Request timed out after {socket_timeout}s"
        ) from exc
    except TimeoutError as exc:
        raise FetchTimeoutError(
            f"Request timed out after {socket_timeout}s"
        ) from exc

    return FetchResult(status=status, body=body)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_CHUNK_SIZE = 8_192  # 8 KiB per read


def _read_bounded(response, max_bytes: int) -> bytes:
    """Read *response* in chunks, raising ``ResponseTooLargeError`` if the
    accumulated data exceeds *max_bytes*."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLargeError(
                f"Response body exceeded {max_bytes} byte limit "
                f"(received at least {total} bytes)"
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _redact_host(url: str) -> str:
    """Return just the scheme+host portion of *url* for safe logging."""
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}"
    except Exception:
        return "<url>"


def _safe_path(url: str) -> str:
    """Return the path component of *url* with no query-string or fragment."""
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        return parsed.path or "/"
    except Exception:
        return "/"
