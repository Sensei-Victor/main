import threading
import time
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple


class ProbeResult(NamedTuple):
    ok: bool
    status: str
    timestamp: float


class Dependency(NamedTuple):
    name: str
    check_fn: Callable[[], bool]
    critical: bool
    ok_status: str = "connected"
    fail_status: str = "disconnected"


class _InFlightProbe:
    """Tracks a single active probe execution shared by concurrent callers."""

    __slots__ = ("done_event", "result")

    def __init__(self) -> None:
        self.done_event = threading.Event()
        self.result: Optional[ProbeResult] = None


class ReadinessManager:
    """Manages bounded, single-flight dependency health checks.

    At most one probe thread runs per dependency at a time. Concurrent callers
    join the active probe and share its result once it completes, while
    repeated polls against a hung dependency reuse the existing in-flight probe
    without spawning additional threads. Cache freshness is tracked using
    ``time.monotonic()`` so wall-clock jumps cannot prematurely expire or
    prolong cached readiness results.
    """

    def __init__(self, timeout_seconds: float = 1.0, cache_ttl_seconds: float = 5.0):
        self.timeout_seconds = timeout_seconds
        self.cache_ttl_seconds = cache_ttl_seconds
        self.deps: List[Dependency] = []
        self.cache: Dict[str, ProbeResult] = {}
        self._in_flight: Dict[str, _InFlightProbe] = {}
        self._lock = threading.Lock()

    def add_dependency(
        self,
        name: str,
        check_fn: Callable[[], bool],
        critical: bool = True,
        ok_status: str = "connected",
        fail_status: str = "disconnected",
    ):
        with self._lock:
            self.deps.append(Dependency(name, check_fn, critical, ok_status, fail_status))
            # Initialize cache with -inf so monotonic clocks starting near 0
            # always trigger an initial probe.
            self.cache[name] = ProbeResult(False, "initializing", float("-inf"))

    def _run_probe(self, dep: Dependency) -> ProbeResult:
        try:
            ok = dep.check_fn()
            status = dep.ok_status if ok else dep.fail_status
            return ProbeResult(ok, status, time.monotonic())
        except Exception:
            return ProbeResult(False, "error", time.monotonic())

    def _execute_probe(self, dep: Dependency, flight: _InFlightProbe) -> None:
        result: Optional[ProbeResult] = None
        try:
            result = self._run_probe(dep)
        finally:
            if result is None:
                result = ProbeResult(False, "error", time.monotonic())
            with self._lock:
                flight.result = result
                self.cache[dep.name] = result
                if self._in_flight.get(dep.name) is flight:
                    del self._in_flight[dep.name]
            flight.done_event.set()

    def _is_cache_stale(self, cached_res: Optional[ProbeResult], now: float) -> bool:
        if cached_res is None:
            return True
        if self.cache_ttl_seconds <= 0.0:
            return True
        return (now - cached_res.timestamp) > self.cache_ttl_seconds

    def check(self) -> dict:
        now = time.monotonic()
        to_start: List[Tuple[Dependency, _InFlightProbe]] = []
        joined_flights: Dict[str, _InFlightProbe] = {}

        with self._lock:
            for dep in self.deps:
                existing = self._in_flight.get(dep.name)
                if existing is not None:
                    joined_flights[dep.name] = existing
                    continue
                cached_res = self.cache.get(dep.name)
                if self._is_cache_stale(cached_res, now):
                    flight = _InFlightProbe()
                    self._in_flight[dep.name] = flight
                    to_start.append((dep, flight))
                    joined_flights[dep.name] = flight

        for dep, flight in to_start:
            worker = threading.Thread(
                target=self._execute_probe,
                args=(dep, flight),
                name=f"readiness-probe-{dep.name}",
                daemon=True,
            )
            worker.start()

        if joined_flights:
            deadline = time.monotonic() + max(0.0, self.timeout_seconds)
            for flight in joined_flights.values():
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                flight.done_event.wait(timeout=remaining)

        # Build response. Timed-out probes preserve the last known cache value
        # (in particular, a first probe remains "initializing").
        with self._lock:
            overall_ok = True
            response: Dict[str, object] = {}
            for dep in self.deps:
                flight = joined_flights.get(dep.name)
                if flight is not None and flight.result is not None:
                    res = flight.result
                else:
                    res = self.cache[dep.name]
                if dep.critical and not res.ok:
                    overall_ok = False
                response[dep.name] = res.status

            response["ok"] = overall_ok
            return response
