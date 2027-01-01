import ast
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import Mock
from core.terms_acceptance import TermsAcceptance, require_acceptance

ROOT = Path(__file__).resolve().parents[1]

class TermsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.document = Path(self.tmp.name) / "terms.txt"
        self.record = Path(self.tmp.name) / "profile" / "terms_acceptance.json"
        self.document.write_text("Términos de prueba", encoding="utf-8")

    def store(self):
        return TermsAcceptance(self.document, self.record)

    def test_decline_does_not_record_acceptance(self):
        store = self.store()
        prompt = Mock(return_value=False)
        self.assertFalse(require_acceptance(store, prompt))
        prompt.assert_called_once_with("Términos de prueba")
        self.assertFalse(self.record.exists())

    def test_accept_then_no_prompt_on_next_launch(self):
        prompt = Mock(return_value=True)
        self.assertTrue(require_acceptance(self.store(), prompt))
        data = json.loads(self.record.read_text(encoding="utf-8"))
        self.assertTrue(data["accepted"])
        self.assertEqual(data["app_version"], "BETA 1")
        self.assertTrue(require_acceptance(self.store(), prompt))
        prompt.assert_called_once()

    def test_modified_terms_require_new_acceptance(self):
        self.store().accept()
        self.document.write_text("Condiciones actualizadas", encoding="utf-8")
        prompt = Mock(return_value=False)
        self.assertFalse(require_acceptance(self.store(), prompt))
        prompt.assert_called_once_with("Condiciones actualizadas")
        self.assertFalse(self.store().is_accepted())

    def test_invalid_or_missing_record_is_not_acceptance(self):
        self.record.parent.mkdir()
        for text in ("", "{}", "null", '{"accepted": true}', '{"accepted_at_utc": 4}'):
            self.record.write_text(text, encoding="utf-8")
            self.assertFalse(self.store().is_accepted())

    def test_unreadable_document_invalid_document_fail_closed(self):
        self.document.unlink()
        with self.assertRaises(OSError):
            self.store()
        self.document.write_text("   ", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.store()

    def test_acceptance_write_failure_does_not_start(self):
        self.record.parent.write_text("not a directory", encoding="utf-8")
        with self.assertRaises(OSError):
            require_acceptance(self.store(), lambda _: True)

    def test_main_gate_precedes_monitor_construction_and_import(self):
        source = (ROOT / "main.py").read_text(encoding="utf-8")
        self.assertLess(source.index("if not confirm_terms()"), source.index("from ui.aegis_window import AegisWindow"))
        self.assertLess(source.index("if not confirm_terms()"), source.index("window = AegisWindow()"))
        ast.parse(source)

    def test_installer_no_terms_dialog_and_main_icon(self):
        installer = (ROOT / "setup/install.py").read_text(encoding="utf-8")
        self.assertNotIn("TERMINOS.txt", installer)
        self.assertNotIn("accepted_at_utc", installer)
        self.assertNotIn("self.consent", installer)
        main = (ROOT / "ui/main_window.py").read_text(encoding="utf-8")
        self.assertIn("self.setWindowIcon(aegis_icon())", main)
        self.assertNotIn("self.setWindowIcon(blank_window_icon())", main)
