"""Pruebas offline del análisis de archivos: nunca ejecutan Defender."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from core.file_scan import (
    find_defender, command, selected_file, scan_file, interpret_scan, FileScanError,
    decode_output
)

class FileScanTests(unittest.TestCase):
    def test_latest_version_and_fallback(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            data, programs = base / "Data", base / "Programs"
            root = data / "Microsoft" / "Windows Defender" / "Platform"
            for version in ("4.18.9.1-0", "4.18.10.1-0", "not-a-version"):
                folder = root / version
                folder.mkdir(parents=True)
                (folder / "MpCmdRun.exe").touch()
            expected = root / "4.18.10.1-0" / "MpCmdRun.exe"
            self.assertEqual(find_defender(data, programs), expected.resolve())
            fallback = programs / "Windows Defender" / "MpCmdRun.exe"
            fallback.parent.mkdir(parents=True)
            fallback.touch()
            self.assertEqual(find_defender(base / "missing", programs), fallback.resolve())

    def test_missing_and_invalid_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaises(FileScanError): find_defender(root, root)
            with self.assertRaises(FileScanError): selected_file(root)
            with self.assertRaises(FileScanError): selected_file(root / "missing.txt")
        with self.assertRaises(FileScanError): selected_file(r"\\server\share\sample.txt")

    def test_arguments_preserve_path_no_shell(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "archivo con espacios & signos.txt"
            p.write_text("prueba")
            mock = Mock(return_value=subprocess.CompletedProcess([], 0, b"Scan finished", b""))
            result = scan_file(p, runner=mock, locator=lambda: Path(temp) / "MpCmdRun.exe")
            args, kwargs = mock.call_args
            self.assertEqual(args[0], command(Path(temp) / "MpCmdRun.exe", p.resolve()))
            self.assertIn("-DisableRemediation", args[0])
            self.assertFalse(kwargs["shell"])
            self.assertEqual(kwargs["timeout"], 180)
            self.assertEqual(result.status, "Análisis completado")
            self.assertIn("Scan finished", result.output)
            self.assertFalse(result.review)

    def test_codes_do_not_claim_infection(self):
        self.assertEqual(interpret_scan(0, "").status, "Análisis completado")
        result = interpret_scan(2, "Error or detection")
        self.assertTrue(result.review)
        self.assertIn("error", result.message)
        self.assertIn("No confirma malware", result.message)
        self.assertEqual(interpret_scan(5, "").status, "No confirmado")

    def test_explicit_no_threats_only_for_requested_file(self):
        path = r"C:\Windows\System32\svchost.exe"
        output = f"Scan starting...\r\n\r\nScan finished.\r\n\r\nScanning {path} found no threats.\r\n"
        result = interpret_scan(0, output, path)
        self.assertTrue(result.confirmed_no_threats)
        self.assertEqual(result.status, "No se detectaron amenazas")
        self.assertEqual(result.output, output)
        self.assertFalse(interpret_scan(0, output, r"C:\other.exe").confirmed_no_threats)
        self.assertFalse(interpret_scan(0, output, path, True).confirmed_no_threats)
        self.assertFalse(interpret_scan(2, output, path).confirmed_no_threats)
        self.assertFalse(interpret_scan(0, output + "Error desconocido", path).confirmed_no_threats)
        self.assertFalse(interpret_scan(0, "Scan finished.", path).confirmed_no_threats)
        self.assertFalse(interpret_scan(0, "No se encontraron amenazas", path).confirmed_no_threats)

    def test_runner_preserves_explicit_result(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "prueba.txt"
            p.touch()
            output = f"Scan starting...\nScan finished.\nScanning {p.resolve()} found no threats.\n".encode()
            result = scan_file(p, runner=Mock(return_value=subprocess.CompletedProcess([], 0, output, b"")),
                               locator=lambda: Path(temp) / "MpCmdRun.exe")
            self.assertTrue(result.confirmed_no_threats)

    def test_timeout_and_permission(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "archivo.txt"
            p.touch()
            for error, expected in ((subprocess.TimeoutExpired(["test"], 180), "No confirmado"),
                                    (PermissionError(), "Sin permisos"), (OSError(), "No confirmado")):
                result = scan_file(p, runner=Mock(side_effect=error), locator=lambda: Path(temp)/"MpCmdRun.exe")
                self.assertEqual(result.status, expected)
                self.assertFalse(result.review)

    def test_output_decode(self):
        self.assertEqual(decode_output("Análisis".encode("utf-16")), "Análisis")
        self.assertEqual(decode_output("Análisis".encode("utf-8")), "Análisis")
        self.assertIn("Salida recortada", decode_output(b"a" * 17000))

if __name__ == "__main__":
    unittest.main()
