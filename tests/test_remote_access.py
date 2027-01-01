import unittest
from unittest.mock import MagicMock
from core.remote_access import (match_exe,match_label,correlate,Installation,
    RemoteAlertTracker,read_install_scope,executable_candidate,UNINSTALL)
from core.startup_monitor import Entry

PATH=r"C:\Program Files\AnyDesk\AnyDesk.exe"
P={"name":"AnyDesk.exe","path":PATH,"pid":123,"started":12345.5}
C={"pid":123,"process_started":12345.5,"path":PATH,"status":"ESTABLISHED","protocol":"TCP","local":"10.0.0.2:1234","remote":"192.0.2.1:443"}
I=Installation("AnyDesk","AnyDesk","Vendor","1","Equipo")
S=Entry("Usuario / Run","AnyDesk",PATH,"hash")
class RemoteTests(unittest.TestCase):
    def test_names_and_context(self):
        self.assertEqual(match_exe("AnyDesk.exe"),"AnyDesk")
        self.assertEqual(match_exe("TeamViewer_Service.exe"),"TeamViewer")
        self.assertEqual(match_exe("rustdesk.exe"),"RustDesk")
        self.assertIsNone(match_exe("notanydesk.exe"))
        self.assertIsNone(match_exe("anydesk.exe",r"C:\Apps\other.exe"))
        self.assertIsNone(match_exe("srserver.exe",r"C:\Apps\srserver.exe"))
        self.assertEqual(match_exe("srserver.exe",r"C:\Splashtop\srserver.exe"),"Splashtop")

    def test_install_labels(self):
        self.assertEqual(match_label("TeamViewer Host"),"TeamViewer")
        self.assertEqual(match_label("AnyDesk (MSI)"),"AnyDesk")
        self.assertIsNone(match_label("FakeAnyDesk"))
        self.assertIsNone(match_label("AnyDeskXYZ"))

    def test_correlate_sources(self):
        result=correlate([P],[C],[S],[I])
        self.assertEqual(len(result),1)
        f=result[0]
        self.assertEqual(f.product,"AnyDesk")
        self.assertEqual(len(f.processes),1)
        self.assertEqual(len(f.connections),1)
        self.assertEqual(f.installed,[I])
        self.assertEqual(f.startup,[S])
        self.assertEqual(f.paths(),[PATH])
        self.assertTrue(f.network_known)

    def test_pid_reused_or_wrong_path(self):
        f=correlate([P],[dict(C,process_started=5),dict(C,path=r"C:\Other\AnyDesk.exe")],[],[])[0]
        self.assertEqual(f.connections,[])
        self.assertTrue(f.network_partial)

    def test_only_established_tcp_and_dedup(self):
        f=correlate([P],[C,C,dict(C,status="LISTEN"),dict(C,protocol="UDP")],[],[])[0]
        self.assertEqual(len(f.connections),1)

    def test_missing_data(self):
        f=correlate([dict(P,started=None)],None,[],[])[0]
        self.assertFalse(f.network_known)
        self.assertTrue(f.network_partial)
        f=correlate(None,None,[],[I])[0]
        self.assertFalse(f.network_known)
        self.assertEqual(f.processes,[])

    def test_startup_disabled_copy_excluded(self):
        backup=Entry("Aegis / Copia de inicio","AnyDesk",PATH,"hash")
        self.assertEqual(correlate([],[],[backup],[]),[])

    def test_path_validation(self):
        self.assertTrue(executable_candidate(PATH))
        for path in ("",r"\\server\file.exe",r"C:\App\..\app.exe","app.exe",r"C:\App\app.exe|foo"):
            self.assertFalse(executable_candidate(path))

    def test_alert_once_and_installed_only(self):
        t=RemoteAlertTracker()
        self.assertEqual(t.new(correlate([],[],[],[I])),[])
        active=correlate([P],[],[],[])
        self.assertEqual(t.new(active)[0][1],"Revisar")
        self.assertEqual(t.new(active),[])
        client=correlate([dict(P,name="mstsc.exe",path=r"C:\Windows\System32\mstsc.exe")],[],[],[])
        self.assertEqual(t.new(client)[0][1],"Info")

    def test_registry_missing_denied(self):
        reg=MagicMock(KEY_READ=1)
        reg.OpenKey.side_effect=FileNotFoundError()
        self.assertEqual(read_install_scope(reg,1,0,"x"),([],True))
        reg.OpenKey.side_effect=PermissionError()
        self.assertEqual(read_install_scope(reg,1,0,"x"),([],False))

if __name__=="__main__":
    unittest.main()
