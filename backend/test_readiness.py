import time
import unittest
from readiness import ReadinessManager, Dependency

class TestReadinessManager(unittest.TestCase):
    def test_all_healthy(self):
        manager = ReadinessManager(timeout_seconds=0.5, cache_ttl_seconds=1.0)
        manager.add_dependency("db", lambda: True, critical=True)
        manager.add_dependency("api", lambda: True, critical=False)
        
        status = manager.check()
        self.assertTrue(status["ok"])
        self.assertEqual(status["db"], "connected")
        self.assertEqual(status["api"], "connected")

    def test_critical_failure(self):
        manager = ReadinessManager(timeout_seconds=0.5, cache_ttl_seconds=1.0)
        manager.add_dependency("db", lambda: False, critical=True)
        
        status = manager.check()
        self.assertFalse(status["ok"])
        self.assertEqual(status["db"], "disconnected")

    def test_non_critical_failure(self):
        manager = ReadinessManager(timeout_seconds=0.5, cache_ttl_seconds=1.0)
        manager.add_dependency("db", lambda: True, critical=True)
        manager.add_dependency("api", lambda: False, critical=False)
        
        status = manager.check()
        self.assertTrue(status["ok"]) # overall ok is True because api is non-critical
        self.assertEqual(status["db"], "connected")
        self.assertEqual(status["api"], "disconnected")

    def test_timeout(self):
        def slow_check():
            time.sleep(1.0)
            return True

        manager = ReadinessManager(timeout_seconds=0.2, cache_ttl_seconds=1.0)
        manager.add_dependency("slow", slow_check, critical=True)
        
        start = time.time()
        status = manager.check()
        duration = time.time() - start
        
        # Should timeout around 0.2s, definitely < 1.0s
        self.assertLess(duration, 0.8)
        self.assertFalse(status["ok"])
        self.assertEqual(status["slow"], "initializing") # the default cache status because no successful response yet

    def test_cache(self):
        counter = {"count": 0}
        
        def count_check():
            counter["count"] += 1
            return True

        manager = ReadinessManager(timeout_seconds=0.5, cache_ttl_seconds=1.0)
        manager.add_dependency("counter", count_check, critical=True)
        
        # First check
        status = manager.check()
        self.assertTrue(status["ok"])
        self.assertEqual(counter["count"], 1)
        
        # Second check immediately should use cache
        status = manager.check()
        self.assertTrue(status["ok"])
        self.assertEqual(counter["count"], 1)
        
        # Wait for TTL to expire
        time.sleep(1.1)
        
        # Third check should run again
        status = manager.check()
        self.assertTrue(status["ok"])
        self.assertEqual(counter["count"], 2)

    def test_status_values_are_bounded_for_metrics_consumers(self):
        manager = ReadinessManager(timeout_seconds=0.5, cache_ttl_seconds=1.0)
        manager.add_dependency("db", lambda: False, critical=True)

        status = manager.check()

        self.assertEqual(set(status), {"db", "ok"})
        self.assertIn(status["db"], {"connected", "disconnected", "error", "initializing", "not_configured"})

    def test_default_labels_are_connected_and_disconnected(self):
        manager = ReadinessManager(timeout_seconds=0.5, cache_ttl_seconds=0.0)
        manager.add_dependency("up", lambda: True)
        manager.add_dependency("down", lambda: False, critical=False)

        status = manager.check()

        self.assertEqual(status, {"up": "connected", "down": "disconnected", "ok": True})

    def test_custom_labels_are_reported_per_dependency(self):
        manager = ReadinessManager(timeout_seconds=0.5, cache_ttl_seconds=0.0)
        manager.add_dependency("cache", lambda: True, ok_status="warm", fail_status="cold")
        manager.add_dependency("queue", lambda: False, critical=False, ok_status="warm", fail_status="cold")

        status = manager.check()

        self.assertEqual(status, {"cache": "warm", "queue": "cold", "ok": True})

    def test_readiness_module_does_not_reference_dependency_names(self):
        import inspect
        import readiness

        source = inspect.getsource(readiness)
        self.assertNotIn("video_tools", source)
        self.assertNotIn("database", source)

    def test_single_flight_coalesces_concurrent_callers(self):
        import threading

        started = threading.Event()
        release = threading.Event()
        calls = {"count": 0}
        calls_lock = threading.Lock()

        def slow_healthy():
            with calls_lock:
                calls["count"] += 1
            started.set()
            release.wait(timeout=2.0)
            return True

        manager = ReadinessManager(timeout_seconds=1.0, cache_ttl_seconds=0.0)
        manager.add_dependency("upstream", slow_healthy, critical=True)

        results = []
        results_lock = threading.Lock()

        def caller():
            res = manager.check()
            with results_lock:
                results.append(res)

        threads = [threading.Thread(target=caller) for _ in range(6)]
        for t in threads:
            t.start()

        self.assertTrue(started.wait(timeout=1.0))
        # Give remaining callers time to join the in-flight probe.
        time.sleep(0.05)
        release.set()

        for t in threads:
            t.join(timeout=2.0)

        self.assertEqual(len(results), 6)
        self.assertEqual(calls["count"], 1)
        for res in results:
            self.assertEqual(res, {"upstream": "connected", "ok": True})

    def test_hung_dependency_does_not_accumulate_threads_and_recovers(self):
        import threading

        release = threading.Event()
        started = threading.Event()
        calls = {"count": 0}
        calls_lock = threading.Lock()

        def hung_check():
            with calls_lock:
                calls["count"] += 1
            started.set()
            release.wait(timeout=5.0)
            return True

        manager = ReadinessManager(timeout_seconds=0.03, cache_ttl_seconds=0.0)
        manager.add_dependency("hung", hung_check, critical=True)

        try:
            for _ in range(10):
                status = manager.check()
                self.assertFalse(status["ok"])
                self.assertEqual(status["hung"], "initializing")

            self.assertTrue(started.wait(timeout=1.0))
            self.assertEqual(calls["count"], 1)
            probe_threads = [
                t for t in threading.enumerate() if t.name == "readiness-probe-hung"
            ]
            self.assertEqual(len(probe_threads), 1)
        finally:
            release.set()

        # Once the in-flight probe finishes, its result populates the cache
        # and subsequent checks see the recovered state without hanging.
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if not manager._in_flight:
                break
            time.sleep(0.01)

        manager.cache_ttl_seconds = 5.0
        recovered = manager.check()
        self.assertEqual(recovered, {"hung": "connected", "ok": True})
        self.assertEqual(calls["count"], 1)

    def test_probe_exception_clears_in_flight_and_reports_error_status(self):
        attempts = {"count": 0}

        def flaky_check():
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise RuntimeError("synthetic probe boom")
            return True

        manager = ReadinessManager(timeout_seconds=0.5, cache_ttl_seconds=0.0)
        manager.add_dependency("flaky", flaky_check, critical=True)

        first = manager.check()
        self.assertEqual(first, {"flaky": "error", "ok": False})
        self.assertEqual(manager._in_flight, {})

        second = manager.check()
        self.assertEqual(second, {"flaky": "connected", "ok": True})
        self.assertEqual(attempts["count"], 2)

    def test_cache_freshness_uses_monotonic_clock_across_wall_clock_jumps(self):
        from unittest import mock
        import readiness

        mono_now = {"value": 10.0}
        wall_now = {"value": 2_000_000.0}
        calls = {"count": 0}

        def counted():
            calls["count"] += 1
            return True

        manager = ReadinessManager(timeout_seconds=0.5, cache_ttl_seconds=5.0)
        manager.add_dependency("svc", counted, critical=True)

        with (
            mock.patch.object(readiness.time, "monotonic", side_effect=lambda: mono_now["value"]),
            mock.patch.object(readiness.time, "time", side_effect=lambda: wall_now["value"]),
        ):
            self.assertEqual(manager.check(), {"svc": "connected", "ok": True})
            self.assertEqual(calls["count"], 1)

            # Wall clock jumps forward by 1 hour, monotonic only advances 2s (< 5s TTL)
            wall_now["value"] += 3600.0
            mono_now["value"] += 2.0
            self.assertEqual(manager.check(), {"svc": "connected", "ok": True})
            self.assertEqual(calls["count"], 1)

            # Wall clock jumps backward by 2 hours, monotonic advances past 5s TTL
            wall_now["value"] -= 7200.0
            mono_now["value"] += 4.0
            self.assertEqual(manager.check(), {"svc": "connected", "ok": True})
            self.assertEqual(calls["count"], 2)

if __name__ == "__main__":
    unittest.main()
