import unittest
import subprocess
from core.system_audit import CHECKS, SCRIPTS, evaluate, scan_one

class AuditTests(unittest.TestCase):
    def test_updates_offline_empty_not_safe(self):
        data = dict(Code=2,Count=0,Security=0,Critical=0)
        self.assertEqual(evaluate("updates",data).state,"Sin datos")
        self.assertEqual(evaluate("updates",data,True).state,"Correcto")

    def test_updates_pending(self):
        data = dict(Code=2,Count=3,Security=2,Critical=1)
        r=evaluate("updates",data)
        self.assertEqual(r.state,"Revisar")
        self.assertIn("caché",r.summary)
        self.assertIn("seguridad: 2",r.detail)

    def test_updates_incomplete_or_invalid(self):
        for data in [dict(Code=3,Count=0,Security=0,Critical=0),dict(Code=2,Count=1,Security=2,Critical=0),{},dict(Code=True,Count=0,Security=0,Critical=0)]:
            self.assertEqual(evaluate("updates",data,True).state,"Sin datos")

    def test_uac(self):
        self.assertEqual(evaluate("uac",dict(LUA=0)).state,"Revisar")
        self.assertEqual(evaluate("uac",dict(LUA=1,Admin=0,Desktop=1)).state,"Revisar")
        self.assertEqual(evaluate("uac",dict(LUA=1,Admin=5,Desktop=0)).state,"Revisar")
        self.assertEqual(evaluate("uac",dict(LUA=1,Admin=5,Desktop=1)).state,"Correcto")
        self.assertEqual(evaluate("uac",dict(LUA=1)).state,"Sin datos")

    def test_rdp(self):
        self.assertEqual(evaluate("rdp",dict(Source="CIM",Allow=0)).state,"Correcto")
        self.assertEqual(evaluate("rdp",dict(Source="CIM",Allow=1)).state,"Revisar")
        self.assertEqual(evaluate("rdp",dict(Source="Registry",Local=1,Policy=0)).state,"Revisar")
        self.assertEqual(evaluate("rdp",dict(Source="Registry",Local=1,Policy=None)).state,"Correcto")
        self.assertEqual(evaluate("rdp",dict(Source="CIM",Allow=None)).state,"Sin datos")

    def test_smb_requires_client_and_server(self):
        self.assertEqual(evaluate("smb",dict(ServerConfig=False)).state,"Sin datos")
        self.assertEqual(evaluate("smb",dict(ServerConfig=False,Parent="Disabled")).state,"Correcto")
        self.assertEqual(evaluate("smb",dict(ServerConfig=False,Client="Enabled")).state,"Revisar")
        self.assertEqual(evaluate("smb",dict(ServerConfig=True,Parent="Disabled")).state,"Revisar")
        self.assertEqual(evaluate("smb",dict(ServerConfig=False,Parent="DisablePending")).state,"Revisar")

    def test_bitlocker_all_disks(self):
        data=dict(Drives=["C:","D:"],Volumes=[dict(Drive="C:",Protection="On",Volume="FullyEncrypted"),
                    dict(Drive="D:",Protection="On",Volume="FullyEncrypted")])
        self.assertEqual(evaluate("bitlocker",data).state,"Correcto")
        data["Volumes"].pop()
        self.assertEqual(evaluate("bitlocker",data).state,"Sin datos")
        data["Volumes"][0]["Protection"]="Off"
        self.assertEqual(evaluate("bitlocker",data).state,"Revisar")
        self.assertNotIn("recovery",evaluate("bitlocker",data).detail.lower())

    def test_bitlocker_encryption_progress(self):
        data=dict(Drives=["C:"],Volumes=[dict(Drive="C:",Protection="On",Volume="EncryptionInProgress")])
        self.assertEqual(evaluate("bitlocker",data).state,"Revisar")

    def test_shares(self):
        data={"Shares":[dict(Name="C$",Path="C:\\",Special=True),dict(Name="IPC$",Path="",Special=True)]}
        self.assertEqual(evaluate("shares",data).state,"Correcto")
        data["Shares"].append(dict(Name="Docs$",Path="C:\\Docs",Special=False))
        r=evaluate("shares",data)
        self.assertEqual(r.state,"Revisar")
        self.assertIn("Docs$",r.detail)
        self.assertNotIn("C$",r.detail)
        self.assertEqual(evaluate("shares",{"Shares":None}).state,"Sin datos")

    def test_secureboot_strict_boolean(self):
        self.assertEqual(evaluate("secureboot",{"Enabled":True}).state,"Correcto")
        self.assertEqual(evaluate("secureboot",{"Enabled":False}).state,"Revisar")
        for value in (None,1,0,"True","False"):
            self.assertEqual(evaluate("secureboot",{"Enabled":value}).state,"Sin datos")

    def test_all_checks_fail_closed(self):
        for k in CHECKS:
            self.assertEqual(evaluate(k,{}).state,"Sin datos")
        self.assertEqual(set(CHECKS),set(SCRIPTS))

    def test_transport_errors(self):
        def timeout(key, online):
            raise subprocess.TimeoutExpired("test",1)
        def denied(key,online):
            raise PermissionError()
        self.assertEqual(scan_one("updates",query=timeout).state,"Sin datos")
        self.assertEqual(scan_one("secureboot",query=denied).state,"Sin datos")

    def test_read_only_scripts(self):
        for script in SCRIPTS.values():
            for prohibited in ("Set-ItemProperty","Set-SmbServerConfiguration","Enable-BitLocker","Disable-WindowsOptionalFeature","Set-SecureBootUEFI","CreateUpdateDownloader","CreateUpdateInstaller"):
                self.assertNotIn(prohibited,script)
        self.assertIn("CanAutomaticallyUpgradeService=$false",SCRIPTS["updates"])

if __name__=="__main__":
    unittest.main()
