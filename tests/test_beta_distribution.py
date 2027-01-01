"""Validación local del paquete; no sustituye pruebas de instalación en Windows."""
from pathlib import Path
import tempfile
import unittest

from core.version import APP_ID, MUTEX_NAME, VERSION_LABEL
from setup.install import SOURCE, copy_payload, marker_data
from core.single_instance import InstanceLock

class DistributionTests(unittest.TestCase):
    def test_marker_does_not_record_terms_acceptance(self):
        root = Path(r"C:\Users\A Person\AppData\Local\Programs\Aegis")
        marker = marker_data(root, "2027-01-01T00:00:00+00:00")
        self.assertEqual(marker["app_id"], APP_ID)
        self.assertEqual(marker["version"], VERSION_LABEL)
        self.assertNotIn("terms_sha256", marker)
        self.assertNotIn("accepted_at_utc", marker)
        self.assertEqual(marker["installed_at_utc"], "2027-01-01T00:00:00+00:00")
        self.assertEqual(VERSION_LABEL, "BETA 1")
        self.assertEqual(len(marker["startup_commands"]), 3)
        self.assertIn("pythonw.exe", marker["startup_commands"][1])
        self.assertIn("Aegis.exe", marker["startup_commands"][2])

    def test_payload_is_complete_and_no_private_data(self):
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder) / "app"
            copy_payload(SOURCE, dest)
            for name in ("main.py", "core/version.py", "ui/assistant_page.py", "ui/terms_dialog.py", "core/terms_acceptance.py",
                         "assets/aegis.ico", "docs/TERMINOS.txt", "docs/GUIA.txt",
                         "docs/CREDITOS.txt", "requirements.txt"):
                self.assertTrue((dest / name).is_file(), name)
            self.assertFalse(list(dest.rglob("__pycache__")))
            self.assertFalse(list(dest.rglob("*.db")))
            self.assertFalse((dest / ".venv").exists())

    def test_docs_and_uninstaller_identity(self):
        for name in ("TERMINOS.txt", "GUIA.txt", "CREDITOS.txt"):
            self.assertIn(VERSION_LABEL, (SOURCE / "docs" / name).read_text(encoding="utf-8"))
        self.assertIn("CarlitosOrig", (SOURCE / "docs" / "CREDITOS.txt").read_text(encoding="utf-8"))
        uninstall = (SOURCE / "setup" / "uninstall.ps1").read_text(encoding="utf-8-sig")
        self.assertIn(APP_ID, uninstall)
        self.assertIn(MUTEX_NAME, uninstall)
        self.assertIn("Assert-NoReparse", uninstall)

    def test_lock_lifetime(self):
        lock = InstanceLock()
        self.assertTrue(lock.acquired)
        lock.close()
        lock.close()
