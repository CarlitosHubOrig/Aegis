"""Pruebas offline: no ejecutan PowerShell ni modifican reglas reales."""
import unittest
from unittest.mock import Mock
from core.firewall_control import FirewallControl, FirewallError, normalize_ip, normalize_app, rule_name, SCRIPT

class FirewallTests(unittest.TestCase):
    def test_only_public_single_ip(self):
        self.assertEqual(normalize_ip("8.8.8.8"),"8.8.8.8")
        self.assertEqual(normalize_ip("2001:4860:4860::8888"),"2001:4860:4860::8888")
        for value in ("192.168.1.1","10.0.0.1","127.0.0.1","::1","224.0.0.1","0.0.0.0","8.8.8.0/24","Any","8.8.8.8,1.1.1.1","8.8.8.8;exit",None,123):
            with self.subTest(value=value), self.assertRaises(FirewallError):
                normalize_ip(value)

    def test_protected_and_unsafe_paths(self):
        for path in (r"C:\Windows\System32\svchost.exe",r"C:\Program Files\Windows Defender\MsMpEng.exe",
                     r"C:\Tools\python.exe",r"C:\Tools\python3.13.exe",r"\\server\share\app.exe",
                     r"C:\Program Files\Malwarebytes\scanner.exe",r"C:\Temp\..\Windows\system32\app.exe",
                     r"C:\Temp\*.exe",r"C:\Temp\foo.exe;command",r"relative.exe"):
            with self.subTest(path=path), self.assertRaises(FirewallError):
                normalize_app(path, system_root=r"C:\Windows")
        self.assertEqual(normalize_app(r"C:\Program Files\Waterfox\waterfox.exe"),r"C:\Program Files\Waterfox\waterfox.exe")
        with self.assertRaises(FirewallError):
            normalize_app(r"C:\Tools\a.exe",current_executable=r"C:\Tools\a.exe")

    def test_stable_exact_rule_identity(self):
        self.assertEqual(rule_name("app",r"C:\Tools\App.exe"),rule_name("app",r"c:\tools\app.exe"))
        self.assertNotEqual(rule_name("ip","8.8.8.8"),rule_name("ip","8.8.4.4"))
        self.assertNotEqual(rule_name("ip","8.8.8.8"),rule_name("app","8.8.8.8"))

    def test_manual_operations_and_exact_removal(self):
        transport = Mock(return_value={"Ok":True,"Changed":True,"Snapshot":{"Rules":[]}})
        control = FirewallControl(transport=transport,file_exists=lambda p:True)
        self.assertEqual(transport.call_count,0)
        control.list()
        transport.assert_called_with("list")
        control.add_ip("8.8.8.8")
        transport.assert_called_with("add",rule_name("ip","8.8.8.8"),"ip","8.8.8.8")
        path = r"C:\Tools\sample.exe"
        control.add_app(path)
        transport.assert_called_with("add",rule_name("app",path),"app",path)
        name = rule_name("app",path)
        control.remove(name)
        transport.assert_called_with("remove",name)
        for bad in ("*","ExistingFirewallRule","Aegis-Block-*","Aegis-Block-abc"):
            with self.assertRaises(FirewallError):
                control.remove(bad)
        self.assertEqual(transport.call_count,4)

    def test_missing_file_no_operation(self):
        transport = Mock()
        control = FirewallControl(transport=transport,file_exists=lambda p:False)
        with self.assertRaises(FirewallError):
            control.add_app(r"C:\Tools\missing.exe")
        transport.assert_not_called()

    def test_script_scope_and_confirmation(self):
        self.assertIn("PolicyStore='PersistentStore'",SCRIPT)
        self.assertIn("Direction='Outbound'; Action='Block'",SCRIPT)
        self.assertIn("$_.Group -ceq $group",SCRIPT)
        self.assertIn("$_.Name -ceq $name",SCRIPT)
        self.assertIn("$ownedRule[0] | Remove-NetFirewallRule",SCRIPT)
        self.assertIn("Could not confirm rule",SCRIPT)
        self.assertIn("Rule still present",SCRIPT)
        self.assertNotIn("Invoke-Expression",SCRIPT)
        self.assertNotIn("Set-NetFirewallProfile",SCRIPT)

if __name__ == "__main__":
    unittest.main()
