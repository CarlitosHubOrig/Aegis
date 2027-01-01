"""Pruebas de reputación sin conexión a proveedores ni claves reales."""
import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlsplit, parse_qs
from core.reputation import (normalize, make_request, interpret, ReputationClient,
                             ReputationError, local_hash, fetch_json, NoRedirect, VT, ABUSE)
from core.event_store import EventStore
from core.alert_rules import explain

VALUE = "example.com"
SHA = "ab" * 32

def vt(malicious=0, suspicious=0, harmless=20, undetected=30):
    return {"data": {"attributes": {"last_analysis_stats": {
        "malicious": malicious, "suspicious": suspicious, "harmless": harmless,
        "undetected": undetected}, "last_analysis_date": 1700000000}}}

def abuse(score=0, reports=0):
    return {"data": {"ipAddress":"8.8.8.8","abuseConfidenceScore":score,"totalReports":reports}}

class ReputationTests(unittest.TestCase):
    def test_domain_and_url_privacy(self):
        self.assertEqual(normalize("domain", "EXAMPLE.COM."), VALUE)
        self.assertEqual(normalize("url", "https://example.com/a"), "https://example.com/a")
        for text in ("http://localhost", "http://127.0.0.1/a", "http://[::1]/",
                     "http://user:password@example.com/", "https://example.com/?token=private",
                     "https://example.com/#private", "file:///C:/temp/a",
                     "https://example.com\\@example.org"):
            with self.subTest(text=text), self.assertRaises(ReputationError):
                normalize("url", text)
        for text in ("one", "192.168.1.2", "foo.local", "example.com/path"):
            with self.assertRaises(ReputationError): normalize("domain", text)

    def test_public_ip(self):
        self.assertEqual(normalize("ip", "8.8.8.8"), "8.8.8.8")
        self.assertEqual(normalize("ip", "2001:4860:4860::8888"), "2001:4860:4860::8888")
        for value in ("127.0.0.1","10.0.0.1","224.0.0.1","::1","192.168.1.1","fe80::1%2"):
            with self.assertRaises(ReputationError): normalize("ip", value)

    def test_request_only_get_fixed_endpoints(self):
        for kind, value in (("domain", VALUE), ("hash", SHA), ("url", "https://example.com/a")):
            request = make_request(kind,value,"test-key")
            self.assertEqual(request.get_method(),"GET")
            self.assertIsNone(request.data)
            self.assertEqual(urlsplit(request.full_url).hostname,"www.virustotal.com")
            self.assertNotIn("test-key", request.full_url)
            self.assertEqual(request.get_header("X-apikey"),"test-key")
        url = make_request("url","https://example.com/a","test-key").full_url
        self.assertEqual(base64.urlsafe_b64decode(url.rsplit("/",1)[1]+"==").decode(),"https://example.com/a")
        request = make_request("ip","8.8.8.8","test-key")
        self.assertEqual(urlsplit(request.full_url).hostname,"api.abuseipdb.com")
        self.assertEqual(parse_qs(urlsplit(request.full_url).query),{"ipAddress":["8.8.8.8"],"maxAgeInDays":["90"]})
        self.assertEqual(request.get_header("Key"),"test-key")
        self.assertIsNone(NoRedirect().redirect_request(request, None, 302, "", {}, "https://example.com/"))
        with self.assertRaises(ReputationError): make_request("domain",VALUE,"key\nsecret")

    def test_vt_reports(self):
        self.assertEqual(interpret("domain",VALUE,vt()).status,"Sin detecciones en el informe")
        self.assertTrue(interpret("domain",VALUE,vt(malicious=1)).review)
        self.assertTrue(interpret("hash",SHA,vt(suspicious=1)).review)
        self.assertEqual(interpret("domain",VALUE,vt(harmless=0,undetected=0)).status,"No concluyente")
        self.assertEqual(interpret("domain",VALUE,None).status,"Sin informe")
        with self.assertRaises(ReputationError): interpret("domain",VALUE,{"data":{}})
        with self.assertRaises(ReputationError): interpret("domain",VALUE,vt(malicious=True))

    def test_abuse_reports(self):
        self.assertFalse(interpret("ip","8.8.8.8",abuse(10,2)).review)
        self.assertTrue(interpret("ip","8.8.8.8",abuse(75,8)).review)
        self.assertEqual(interpret("ip","8.8.8.8",abuse()).status,"Sin reportes recientes")
        with self.assertRaises(ReputationError): interpret("ip","8.8.4.4",abuse(75,8))
        with self.assertRaises(ReputationError): interpret("ip","8.8.8.8",abuse(101,1))

    def test_rate_limits_and_no_auto_requests(self):
        calls = []
        clock = [0]
        client = ReputationClient(lambda req: calls.append(req) or vt(), lambda:clock[0])
        self.assertEqual(calls, [])
        client.lookup("domain",VALUE,"test-key")
        with self.assertRaises(ReputationError): client.lookup("hash",SHA,"test-key")
        self.assertEqual(len(calls),1)
        clock[0] = 16
        client.lookup("hash",SHA,"test-key")
        self.assertEqual(len(calls),2)

    def test_http_error_paths(self):
        request = make_request("domain",VALUE,"test-key")
        for code in (401,403,429,500,302):
            with patch("core.reputation.build_opener") as opener:
                opener.return_value.open.side_effect = HTTPError(request.full_url,code,"test",{},None)
                with self.assertRaises(ReputationError) as error: fetch_json(request)
                self.assertNotIn("test-key",str(error.exception))
        with patch("core.reputation.build_opener") as opener:
            opener.return_value.open.side_effect = HTTPError(request.full_url,404,"",{},None)
            self.assertIsNone(fetch_json(request))

    def test_local_hash_no_upload(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)/"sample.txt"
            p.write_bytes(b"Aegis test")
            with patch("core.reputation.fetch_json") as net:
                self.assertEqual(local_hash(p),hashlib.sha256(b"Aegis test").hexdigest())
                net.assert_not_called()
            with self.assertRaises(ReputationError): local_hash(p.with_name("missing"))

    def test_alert_store(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ,{"LOCALAPPDATA":temp}):
            store = EventStore()
            result = interpret("domain",VALUE,vt(malicious=1))
            store.add("Reputación","Revisar","Informe para revisar",result.details)
            group = store.alert_groups()[0]
            self.assertEqual(group["severity"],"Precaución")
            self.assertIn("externo",explain(group)[0])
            store.close()

if __name__ == "__main__":
    unittest.main()
