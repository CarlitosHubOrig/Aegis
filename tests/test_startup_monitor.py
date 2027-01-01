import unittest
from unittest.mock import MagicMock
from core.startup_monitor import Entry, StartupBaseline, executable_path, read_registry, RUN, RUN_ONCE, fingerprint

class StartupTests(unittest.TestCase):
    def entry(self, name, command="test", source="Usuario", once=False):
        return Entry(source, name, r"C:\Apps\test.exe", fingerprint(command), once)

    def test_paths(self):
        self.assertEqual(executable_path(r'"C:\Program Files\App\app.exe" --flag'), r"C:\Program Files\App\app.exe")
        self.assertEqual(executable_path(r"C:\Apps\app.exe -x"), r"C:\Apps\app.exe")
        self.assertEqual(executable_path(r'"%LOCALAPPDATA%\App\app.exe"',
                         lambda x:x.replace("%LOCALAPPDATA%",r"C:\User")), r"C:\User\App\app.exe")

    def test_ambiguous_paths(self):
        for command in (r"C:\Program Files\App\app.exe", r"\\server\share\x.exe",
                        "app.exe", r"C:\App\..\x.exe", r"C:\Scripts\foo.bat", 'C:\\foo.exeX',
                        r'"C:\Apps\*.exe"', r'"C:\Apps\x.exe"bad'):
            self.assertEqual(executable_path(command), "", command)

    def test_baseline_and_new(self):
        b = StartupBaseline()
        a, new = self.entry("a"), self.entry("new")
        self.assertEqual(b.update({"Usuario":[a]}), [])
        self.assertEqual(b.update({"Usuario":[a,new]}), [(new,"Nueva entrada de inicio")])
        self.assertIn(("Usuario","new"), b.changed)
        self.assertEqual(b.update({"Usuario":[a,new]}), [])

    def test_modified_and_removed(self):
        b = StartupBaseline()
        a, new = self.entry("App"), self.entry("app","different")
        b.update({"Usuario":[a]})
        self.assertEqual(b.update({"Usuario":[new]}), [(new,"Entrada de inicio modificada")])
        self.assertEqual(b.update({"Usuario":[]}), [(new,"Entrada de inicio retirada")])
        self.assertFalse(b.changed)

    def test_unreadable_source(self):
        b = StartupBaseline()
        a = self.entry("a")
        b.update({"Usuario":[a]})
        self.assertEqual(b.update({}), [])
        self.assertEqual(b.update({"Usuario":[a]}), [])
        self.assertEqual(b.update({"Usuario":[]}), [(a,"Entrada de inicio retirada")])

    def test_once(self):
        b = StartupBaseline()
        n = self.entry("a", once=True)
        b.update({"Usuario":[]})
        self.assertTrue(b.update({"Usuario":[n]}))
        self.assertFalse(b.changed)

    def test_registry_read_and_hash(self):
        reg = MagicMock(KEY_QUERY_VALUE=1, REG_SZ=1, REG_EXPAND_SZ=2)
        reg.QueryInfoKey.return_value = (0,1,2)
        reg.EnumValue.return_value = ("Test", r'"C:\Apps\app.exe" secret', 1)
        entries = read_registry(reg, 1, RUN_ONCE, 256, "test")
        self.assertEqual(entries[0].path,r"C:\Apps\app.exe")
        self.assertTrue(entries[0].once)
        self.assertNotIn("secret",repr(entries))
        reg.OpenKey.assert_called_once_with(1,RUN_ONCE,0,257)

    def test_registry_missing_and_denied(self):
        reg = MagicMock(KEY_QUERY_VALUE=1)
        reg.OpenKey.side_effect = FileNotFoundError()
        self.assertEqual(read_registry(reg,1,RUN,0,"test"),[])
        reg.OpenKey.side_effect = PermissionError()
        with self.assertRaises(PermissionError):
            read_registry(reg,1,RUN,0,"test")

    def test_registry_changed_mid_read(self):
        reg = MagicMock(KEY_QUERY_VALUE=1)
        reg.QueryInfoKey.side_effect = [(0,0,2),(0,0,3)]
        with self.assertRaises(OSError):
            read_registry(reg,1,RUN,0,"test")

if __name__ == "__main__":
    unittest.main()
