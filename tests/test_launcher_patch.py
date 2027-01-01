from pathlib import Path
import tempfile
import unittest
import json
from setup.launcher_build import launcher_command, copy_launcher, verify_launcher
from core import user_settings
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]

class LauncherDistributionTests(unittest.TestCase):
    def test_launcher_command_with_spaces(self):
        with tempfile.TemporaryDirectory(prefix="Aegis Test ") as tmp:
            self.assertEqual(launcher_command(Path(tmp)), '"' + str(Path(tmp).resolve() / "Aegis.exe") + '"')

    def test_copy_precompiled_launcher(self):
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "Aegis.exe"
            copy_launcher(SOURCE / "Aegis.exe", destination)
            self.assertEqual(destination.read_bytes(), (SOURCE / "Aegis.exe").read_bytes())
            self.assertEqual(verify_launcher(destination), verify_launcher(SOURCE / "Aegis.exe"))

    def test_reject_console_or_nonpe_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "invalid.exe"
            p.write_bytes(b"not an executable")
            with self.assertRaises(ValueError):
                verify_launcher(p)
            data = bytearray((SOURCE / "Aegis.exe").read_bytes())
            offset = int.from_bytes(data[60:64], "little")
            data[offset + 24 + 68:offset + 24 + 70] = bytes([3,0])
            p.write_bytes(data)
            with self.assertRaises(ValueError):
                verify_launcher(p)

    def test_startup_prefers_installed_launcher(self):
        with tempfile.TemporaryDirectory(prefix="Aegis Test ") as tmp:
            root = Path(tmp)
            script = root / "app/core/user_settings.py"
            script.parent.mkdir(parents=True)
            (root / "Aegis.exe").touch()
            (root / ".aegis-install.json").write_text(
                json.dumps({"app_id": "Aegis.CarlitosOrig", "install_path": str(root)}))
            with patch.object(user_settings, "__file__", str(script)):
                self.assertEqual(user_settings.startup_command(), launcher_command(root))

    def test_startup_prefers_launcher_next_to_main_in_project(self):
        with tempfile.TemporaryDirectory(prefix="Aegis Test ") as tmp:
            root = Path(tmp)
            script = root / "core/user_settings.py"
            script.parent.mkdir()
            (root / "Aegis.exe").touch()
            (root / "main.py").touch()
            with patch.object(user_settings, "__file__", str(script)):
                self.assertEqual(user_settings.startup_command(), launcher_command(root))

    def test_launcher_source_suppresses_console(self):
        source = (SOURCE / "setup/native_launcher/launcher.c").read_text()
        self.assertIn("0x08000000U", source)
        self.assertIn("GetOpenFileNameW", source)
        self.assertIn("SHGetFolderPathW", source)
        self.assertEqual(verify_launcher(SOURCE / "Aegis.exe"), verify_launcher(SOURCE / "setup/native_launcher/Aegis.exe"))
