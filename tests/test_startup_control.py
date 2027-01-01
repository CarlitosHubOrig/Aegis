import tempfile
import unittest
from contextlib import contextmanager, nullcontext
from pathlib import Path
from core.startup_monitor import Entry, fingerprint
from core.startup_control import StartupControl, StartupControlError, USER_RUN, BACKUP_SOURCE, eligible

NAME = "AppTest"
PATH = r"C:\Apps\app.exe"
VALUE = '"' + PATH + '" --normal'

class RegistryMock:
    def __init__(self):
        self.values = {NAME: (VALUE, 1)}
        self.writes = []
        self.fail_delete = False
        self.before_delete = None

    @contextmanager
    def access(self, write=False):
        yield None

    def get(self, key, name):
        return self.values.get(name)

    def delete(self, key, name):
        if self.before_delete:
            self.before_delete()
        if self.fail_delete:
            raise PermissionError()
        self.writes.append(("delete", name))
        del self.values[name]

    def restore(self, key, name, value, kind):
        self.writes.append(("restore", name))
        self.values[name] = (value, kind)

def entry(name=NAME, path=PATH, value=VALUE, kind=1, source=USER_RUN, once=False):
    return Entry(source, name, path, fingerprint([kind, value]), once)

class StartupControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.reg = RegistryMock()
        self.db_path = Path(self.temp.name)/"recovery.db"
        self.control = self.new_control()

    def new_control(self, **kwargs):
        opts = dict(path=self.db_path,registry=self.reg,seal=lambda x:b"mock"+x,
                    unseal=lambda x:x[4:],lock=nullcontext,validate=lambda n,p:p)
        opts.update(kwargs)
        return StartupControl(**opts)

    def test_disable_and_restore_persistent(self):
        self.control.disable(entry())
        self.assertNotIn(NAME,self.reg.values)
        rec = self.new_control().list()[0]
        self.assertEqual(rec.status,"missing")
        self.assertEqual(rec.entry.source,BACKUP_SOURCE)
        self.new_control().enable(rec.entry)
        self.assertEqual(self.reg.values[NAME],(VALUE,1))
        self.assertEqual(self.control.list(),[])
        self.assertEqual(self.reg.writes,[("delete",NAME),("restore",NAME)])

    def test_durable_copy_before_delete(self):
        def check():
            self.assertEqual(self.control.list()[0].status,"present")
        self.reg.before_delete = check
        self.control.disable(entry())

    def test_delete_denied_preserves_copy(self):
        self.reg.fail_delete = True
        with self.assertRaises(PermissionError):
            self.control.disable(entry())
        self.assertEqual(self.control.list()[0].status,"present")
        self.assertEqual(self.reg.values[NAME],(VALUE,1))

    def test_failed_encryption_no_write(self):
        def fail(_):
            raise RuntimeError()
        with self.assertRaises(RuntimeError):
            self.new_control(seal=fail).disable(entry())
        self.assertEqual(self.reg.writes,[])
        self.assertEqual(self.control.list(),[])

    def test_stale_entry_no_write(self):
        self.reg.values[NAME] = (VALUE+" --changed",1)
        with self.assertRaises(StartupControlError):
            self.control.disable(entry())
        self.assertEqual(self.reg.writes,[])
        self.assertEqual(self.control.list(),[])

    def test_no_overwrite_existing(self):
        self.control.disable(entry())
        rec = self.control.list()[0].entry
        self.reg.values[NAME] = (VALUE+" --changed",1)
        self.assertEqual(self.control.list()[0].status,"conflict")
        with self.assertRaises(StartupControlError):
            self.control.enable(rec)
        self.assertEqual(self.reg.values[NAME],(VALUE+" --changed",1))
        self.assertEqual(self.reg.writes,[("delete",NAME)])

    def test_existing_original_no_write_on_recovery(self):
        self.control.disable(entry())
        rec = self.control.list()[0].entry
        self.reg.values[NAME]=(VALUE,1)
        self.control.enable(rec)
        self.assertEqual(self.reg.writes,[("delete",NAME)])
        self.assertEqual(self.control.list(),[])

    def test_protected_and_other_sources(self):
        for e in [entry(source="Equipo / Run (64 bits)"),entry(once=True),
                  entry(path=r"C:\Windows\System32\notepad.exe"),entry(name="Antivirus"),
                  entry(path=r"C:\Apps\powershell.exe"),entry(path=""),
                  entry(path=r"\\server\app.exe")]:
            self.assertFalse(eligible(e))
            with self.assertRaises(StartupControlError):
                self.control.disable(e)
        self.assertEqual(self.reg.writes,[])

    def test_no_fabricated_restore(self):
        with self.assertRaises(StartupControlError):
            self.control.enable(entry(source=BACKUP_SOURCE))
        self.assertEqual(self.reg.writes,[])

    def test_no_restore_if_target_invalid(self):
        self.control.disable(entry())
        rec=self.control.list()[0].entry
        def fail(n,p):
            raise StartupControlError("Archivo no disponible")
        with self.assertRaises(StartupControlError):
            self.new_control(validate=fail).enable(rec)
        self.assertEqual(self.control.list()[0].status,"missing")
        self.assertEqual(self.reg.writes,[("delete",NAME)])

if __name__ == "__main__":
    unittest.main()
