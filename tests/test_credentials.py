"""Simulación de Credential Manager: ninguna clave real ni acceso a Windows."""
import unittest
from core.credential_store import CredentialStore, CredentialError, TARGETS
from core.reputation import link_indicator, ReputationError

class FakeCred:
    CRED_TYPE_GENERIC = 1
    CRED_PERSIST_LOCAL_MACHINE = 2
    def __init__(self):
        self.records = {}
        self.fail = False
    def CredRead(self, target, kind, flags):
        if self.fail: raise OSError(5, "Access denied")
        if target not in self.records: raise OSError(1168, "Not found")
        return self.records[target]
    def CredWrite(self, dictionary, flags):
        if self.fail: raise OSError(5, "Access denied")
        # Replica el contrato de la biblioteca real, no acepta bytes al escribir.
        if not isinstance(dictionary["CredentialBlob"], str):
            raise TypeError("CredWrite requiere Unicode")
        self.records[dictionary["TargetName"]] = dictionary.copy()
        self.records[dictionary["TargetName"]]["CredentialBlob"] = dictionary["CredentialBlob"].encode("utf-16-le")
    def CredDelete(self, target, kind, flags):
        if self.fail: raise OSError(5, "Access denied")
        if target not in self.records: raise OSError(1168, "Not found")
        del self.records[target]

class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeCred()
        self.store = CredentialStore(self.backend)
    def test_save_and_restore_different_instances(self):
        self.store.save("VirusTotal","test-key")
        self.store.save("AbuseIPDB","another-test")
        restored = CredentialStore(self.backend)
        self.assertEqual(restored.read("VirusTotal"),"test-key")
        self.assertEqual(restored.read("AbuseIPDB"),"another-test")
        self.assertEqual(self.backend.records[TARGETS["VirusTotal"]]["Persist"],2)
    def test_update_and_delete(self):
        self.store.save("VirusTotal","old-test")
        self.store.save("AbuseIPDB","other-test")
        self.store.save("VirusTotal","new-test")
        self.assertEqual(self.store.read("VirusTotal"),"new-test")
        self.store.delete("VirusTotal")
        self.store.delete("VirusTotal")
        self.assertIsNone(self.store.read("VirusTotal"))
        self.assertEqual(self.store.read("AbuseIPDB"),"other-test")
    def test_errors_are_not_reported_as_success(self):
        self.backend.fail = True
        for fn in (lambda: self.store.save("VirusTotal","test"),lambda: self.store.read("VirusTotal"),lambda:self.store.delete("VirusTotal")):
            with self.assertRaises(CredentialError): fn()
    def test_error_code_without_secret(self):
        self.backend.fail = True
        with self.assertRaises(CredentialError) as error:
            self.store.save("VirusTotal", "private-test-key")
        self.assertIn("5", str(error.exception))
        self.assertNotIn("private-test-key", str(error.exception))

    def test_validation(self):
        for key in ("","with spaces","line\nbreak"):
            with self.assertRaises(CredentialError): self.store.save("VirusTotal",key)
        with self.assertRaises(CredentialError): self.store.save("unknown","test")
        self.assertEqual(self.backend.records,{})
    def test_link_query_selection(self):
        self.assertEqual(link_indicator("https://example.com/path"),("url","https://example.com/path"))
        self.assertEqual(link_indicator("example.com"),("domain","example.com"))
        self.assertEqual(link_indicator("https://example.com/path?private=1",True),("domain","example.com"))
        with self.assertRaises(ReputationError): link_indicator("https://example.com/path?private=1")
        with self.assertRaises(ReputationError): link_indicator("https://user:pass@example.com",True)

if __name__ == "__main__":
    unittest.main()
