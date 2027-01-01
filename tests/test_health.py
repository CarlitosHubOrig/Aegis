import unittest
from unittest.mock import patch
from core.health import (HealthTracker, FaultNotifier, guarded, coverage, SPECS,
                         OK, LIMITED, NO_DATA, ERROR, PENDING, OFF, STALE)

class HealthTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.wall = "10:00:00"
        self.h = HealthTracker(lambda: self.now, lambda: self.wall)

    def row(self, key):
        return next(r for r in self.h.snapshot() if r.spec.key == key)

    def test_every_monitor_has_unique_key_and_valid_page(self):
        self.assertEqual(len({s.key for s in SPECS}), len(SPECS))
        self.assertTrue(all(0 <= s.page < 29 for s in SPECS))

    def test_initial_pending_and_optional(self):
        self.assertEqual(self.row("process").state, PENDING)
        self.assertEqual(self.row("etw").state, OFF)
        self.now = 1000
        self.assertEqual(self.row("process").state, STALE)
        self.assertEqual(self.row("etw").state, OFF)

    def test_sample_and_staleness(self):
        self.h.record("process", OK, "0 warnings")
        self.now = 15
        self.assertEqual(self.row("process").state, OK)
        self.now = 16
        self.assertEqual(self.row("process").state, STALE)
        self.assertEqual(self.row("process").last_usable, "10:00:00")
        self.wall = "10:00:16"
        self.h.record("process", LIMITED, "partial")
        self.assertEqual(self.row("process").state, LIMITED)
        self.assertEqual(self.row("process").last_usable, "10:00:16")

    def test_failed_attempt_does_not_replace_last_good_read(self):
        self.h.record("network", OK, "empty list is valid")
        self.now = 5
        self.wall = "10:00:05"
        self.h.record("network", NO_DATA, "query failed")
        r = self.row("network")
        self.assertEqual(r.state, NO_DATA)
        self.assertEqual(r.last_attempt, "10:00:05")
        self.assertEqual(r.last_usable, "10:00:00")

    def test_manual_stop_never_stales(self):
        self.h.record("etw", PENDING, "starting")
        self.now = 16
        self.assertEqual(self.row("etw").state, STALE)
        self.h.record("etw", OFF, "stopped")
        self.now += 500
        self.assertEqual(self.row("etw").state, OFF)

    def test_coverage(self):
        self.assertEqual(coverage(0, 5), NO_DATA)
        self.assertEqual(coverage(0, 0), NO_DATA)
        self.assertEqual(coverage(4, 5), LIMITED)
        self.assertEqual(coverage(5, 5), OK)

    def test_notifier_ignores_partial_and_manual(self):
        self.h.record("terminal", LIMITED, "polling")
        n = FaultNotifier()
        self.assertEqual(n.update(self.h.snapshot(), 0), [])
        self.assertEqual(n.update(self.h.snapshot(), 1), [])

    def test_notifier_rate_limit_and_recovery(self):
        n = FaultNotifier(threshold=2, cooldown=60)
        self.h.record("network", NO_DATA, "failed")
        self.assertEqual(n.update(self.h.snapshot(), 0), [])
        self.assertEqual([r.spec.key for r in n.update(self.h.snapshot(), 1)], ["network"])
        self.assertEqual(n.update(self.h.snapshot(), 2), [])
        self.h.record("network", OK, "working")
        self.assertEqual(n.update(self.h.snapshot(), 3), [])
        self.h.record("network", ERROR, "failed again")
        self.assertEqual(n.update(self.h.snapshot(), 4), [])
        self.assertEqual(n.update(self.h.snapshot(), 5), [])
        self.assertEqual([r.spec.key for r in n.update(self.h.snapshot(), 61)], ["network"])

    def test_guard_reports_failure_and_invalidates_network_snapshot(self):
        class Owner:
            network_valid = True
            network_snapshot_at = 10
            health = self.h
            @guarded("network")
            def refresh(self):
                raise RuntimeError("local test")
        obj = Owner()
        with patch("core.health.logging.exception") as log:
            obj.refresh(False) # simulates clicked(bool)
            obj.refresh()
        self.assertFalse(obj.network_valid)
        self.assertIsNone(obj.network_snapshot_at)
        self.assertEqual(self.row("network").state, ERROR)
        self.assertEqual(log.call_count, 1)

    def test_guard_does_not_change_return_value(self):
        class Owner:
            health = self.h
            @guarded("process")
            def refresh(self):
                return 42
        self.assertEqual(Owner().refresh(), 42)

    def test_invalid_state(self):
        with self.assertRaises(ValueError):
            self.h.record("process", OFF, "not manual")

    def test_protection_first_query_has_shorter_deadline(self):
        self.now = 76
        self.assertEqual(self.row("protection").state, STALE)
        self.h.record("protection", OK, "read")
        self.now = 400
        self.assertEqual(self.row("protection").state, OK)
