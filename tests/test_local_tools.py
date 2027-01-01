import unittest
from datetime import datetime
from core.local_tools import compare_sha256, diagnostic_report
from core.reputation import ReputationError
from core.health import HealthTracker, ERROR

class LocalToolsTests(unittest.TestCase):
    def test_equal_hashes(self):
        self.assertTrue(compare_sha256("a" * 64, " A" + "A" * 63 + " "))

    def test_different_hashes(self):
        self.assertFalse(compare_sha256("a" * 64, "b" * 64))

    def test_invalid_hashes(self):
        for candidate in ("", "f" * 63, "X" * 64):
            with self.assertRaises(ReputationError):
                compare_sha256("a" * 64, candidate)

    def test_report_keeps_status_but_omits_sensitive_detail(self):
        tracker = HealthTracker(wall=lambda: "15:00:00")
        tracker.record("process", ERROR, "private-data C:\\Users\\example 192.168.1.1")
        text = diagnostic_report(tracker.snapshot(), 3, "RAM: 30 MiB", datetime(2026, 12, 31, 15))
        self.assertIn("Procesos | Error | 15:00:00", text)
        self.assertIn("Grupos de avisos pendientes: 3", text)
        self.assertNotIn("private-data", text)
        self.assertNotIn("192.168.1.1", text)
        self.assertNotIn("example", text)
        self.assertIn("no garantiza ausencia de amenazas", text)
