"""Pruebas deterministas: no requieren conectarse a internet ni a Windows."""
import os
import tempfile
import unittest
from types import SimpleNamespace
from socket import SOCK_STREAM
from core.network_monitor import NetworkMonitor
from unittest.mock import patch
from core.network_rules import NetworkRules
from core.event_store import EventStore
from core.alert_rules import explain

def sample(**overrides):
    c = dict(name="prueba.exe", pid=123, process_started=1000,
             path=r"C:\Users\Test\AppData\Local\Temp\prueba.exe",
             protocol="TCP", local="192.168.1.2:12345", local_ip="192.168.1.2",
             remote="8.8.8.8:443", scope="Externa", status="ESTABLISHED",
             new=True, destination=("fixture", "8.8.8.8"))
    c.update(overrides)
    return c

class TestNetworkRules(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.rules = NetworkRules(clock=lambda: self.now)

    def observe(self, rows, delay=4):
        result = self.rules.observe(rows)
        self.now += delay
        return result

    def test_repeat_and_dedup(self):
        a = sample()
        self.assertEqual(self.observe([a]), [])
        self.assertEqual(a["assessment"], "Observando")
        b = sample()
        findings = self.observe([a,b])
        self.assertEqual(len(findings), 1)
        self.assertEqual(a["assessment"], "Revisar")
        self.assertIn("temporal", findings[0]["details"])
        self.assertEqual(self.observe([a]), [])
        self.assertEqual(self.observe([]), [])
        self.assertEqual(self.observe([a]), [])
        self.assertEqual(self.observe([a]), [])

    def test_normal_new_and_downloads(self):
        rows = [sample(path=r"C:\Program Files\Browser\browser.exe"),
                sample(path=r"C:\Users\Test\Downloads\app.exe"),
                sample(path=r"C:\Windows\System32\svchost.exe")]
        with patch.dict(os.environ, {"SystemRoot": r"C:\Windows"}):
            self.assertEqual(self.observe(rows), [])
            self.assertEqual(self.observe(rows), [])
        self.assertTrue(all(c["assessment"]=="Sin avisos" for c in rows))

    def test_unknown_udp_local_and_loopback_listener(self):
        rows = [sample(path="No disponible"), sample(protocol="UDP"),
                sample(scope="Local / privada"), sample(status="LISTEN",local_ip="127.0.0.1"),
                sample(status="SYN_SENT")]
        self.assertEqual(self.observe(rows), [])
        self.assertEqual(self.observe(rows), [])
        self.assertEqual(rows[0]["assessment"], "Sin datos")
        self.assertTrue(all(c["assessment"]=="No evaluado" for c in rows[1:]))

    def test_wildcard_and_system_name(self):
        a = sample(name="svchost.exe", path=r"C:\Users\Test\svchost.exe",
                   scope="Escucha", status="LISTEN", local_ip="::")
        self.assertEqual(self.observe([a]), [])
        found = self.observe([a])
        self.assertEqual(len(found),1)
        self.assertIn("Puerto en escucha", found[0]["title"])
        self.assertIn("no demuestra", found[0]["details"])

    def test_instant_click_and_failed_sample(self):
        a = sample()
        self.assertEqual(self.observe([a], delay=0), [])
        self.assertEqual(self.observe([a]), [])
        self.rules.reset_samples()
        self.assertEqual(self.observe([a]), [])
        self.assertEqual(len(self.observe([a])),1)

    def test_pid_reuse_and_large_gap(self):
        a = sample()
        self.observe([a])
        b = sample(process_started=2000)
        self.assertEqual(self.observe([b], delay=20), [])
        self.assertEqual(self.observe([b]), [])
        self.assertEqual(len(self.observe([b])),1)

    def test_monitor_metadata(self):
        address = lambda ip,port: SimpleNamespace(ip=ip,port=port)
        socket = SimpleNamespace(pid=123,type=SOCK_STREAM,
            laddr=address("0.0.0.0",5050),raddr=(),status="LISTEN")
        process = SimpleNamespace(name=lambda: "prueba.exe", exe=lambda: sample()["path"],
                                  create_time=lambda: 1234)
        with patch("core.network_monitor.psutil.net_connections", return_value=[socket]), \
                patch("core.network_monitor.psutil.Process",return_value=process):
            rows,error = NetworkMonitor().scan()
        self.assertIsNone(error)
        self.assertEqual(rows[0]["local_ip"],"0.0.0.0")
        self.assertEqual(rows[0]["process_started"],1234)
        self.assertEqual(rows[0]["scope"],"Escucha")
        self.assertEqual(self.observe(rows),[])
        self.assertEqual(len(self.observe(rows)),1)

    def test_history_and_review(self):
        a = sample()
        self.observe([a])
        found = self.observe([a])[0]
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"LOCALAPPDATA": temp}):
            store = EventStore()
            store.add("Conexiones","Revisar",found["title"],found["details"],found["pid"])
            groups = store.alert_groups()
            self.assertEqual(len(groups),1)
            self.assertEqual(groups[0]["severity"],"Precaución")
            self.assertIn("No confirma malware",explain(groups[0])[0])
            store.mark_alert_group_reviewed(groups[0])
            self.assertEqual(store.alert_groups(),[])
            store.close()

if __name__ == "__main__":
    unittest.main()
