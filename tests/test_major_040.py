import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from core.inventory import Baseline, Snapshot, make_row, from_ps, collect, SOURCES
from core.event_store import EventStore
from core.alert_rules import NotificationQueue, group_key
from core.process_monitor import process_parent_map
from core.network_monitor import matches_connection
from core.user_settings import Preferences, TrustStore, stat_token, INTERVALS
from core.health import HealthTracker, OK
from core.presentation import PAGE_TAB

def row(key, value, state="Estado"):
    return make_row(key,key,state,str(value),value)

class InventoryTests(unittest.TestCase):
    def test_baseline_new_removed_changed(self):
        b=Baseline()
        self.assertEqual(b.update("services",Snapshot((row("a",1),row("b",1)))),[])
        result=b.update("services",Snapshot((row("a",2),row("c",1))))
        self.assertEqual({(a,r.key) for a,r in result},{("Nuevo","c"),("Modificado","a"),("Retirado","b")})

    def test_failures_do_not_erase_snapshot(self):
        b=Baseline(); b.update("tasks",Snapshot((row("a",1),)))
        self.assertEqual(b.update("tasks",Snapshot((),False)),[])
        self.assertEqual(b.update("tasks",Snapshot((row("a",1),))),[])

    def test_partial_reads_compare_visible_rows_without_removals(self):
        b=Baseline(); b.update("services",Snapshot((row("a",1),row("b",1))))
        diff=b.update("services",Snapshot((row("a",2),row("c",1)),False))
        self.assertEqual({(a,r.key) for a,r in diff},{("Modificado","a"),("Observado","c")})
        self.assertEqual(b.update("services",Snapshot((row("a",2),row("b",1),row("c",1)))),[])

    def test_runtime_state_not_configuration_change(self):
        b=Baseline(); b.update("services",Snapshot((row("a",1,"Stopped"),)))
        self.assertEqual(b.update("services",Snapshot((row("a",1,"Running"),))),[])

    def test_partial_sources_only_update_confirmed_subset(self):
        b=Baseline()
        b.update("storage",Snapshot((row("volume:C",1),row("disk:1",1))))
        result=b.update("storage",Snapshot((row("volume:C",2),),False,covered=("volume:",)))
        self.assertEqual([(a,r.key) for a,r in result],[("Modificado","volume:C")])
        result=b.update("storage",Snapshot((row("volume:C",2),row("disk:1",1))))
        self.assertEqual(result,[])

    def test_dns_order_is_not_change(self):
        data={"Key":"1:2","Name":"Ethernet","Family":"IPv4","Servers":["1.2.3.4","2.3.4.5"]}
        with patch("core.inventory.powershell",return_value=[data]):
            a=from_ps("dns_proxy")
        with patch("core.inventory.powershell",return_value=[dict(data,Servers=list(reversed(data["Servers"])))]):
            b=from_ps("dns_proxy")
        baseline=Baseline(); baseline.update("dns_proxy",a)
        self.assertEqual(baseline.update("dns_proxy",b),[])

    def test_task_arguments_not_displayed(self):
        with patch("core.inventory.powershell",return_value=[{"Key":"a","Name":"a","Config":'{"Arguments":"private arguments"}',"Path":"\\","Enabled":True,"State":"Ready"}]):
            snap=from_ps("tasks")
        self.assertNotIn("private",snap.rows[0].detail)

    def test_unavailable_collector_does_not_fabricate_data(self):
        with patch("core.inventory.READERS",{"services":lambda: (_ for _ in ()).throw(OSError())}),patch("core.inventory.os.name","nt"):
            out=collect("services")
        self.assertFalse(out.complete); self.assertEqual(out.rows,())

    def test_all_new_pages_reachable(self):
        for page,_,_,_ in SOURCES.values(): self.assertIn(page,PAGE_TAB)
        self.assertIn(28,PAGE_TAB)

class PreferencesTests(unittest.TestCase):
    def test_save_and_reload_intervals(self):
        with tempfile.TemporaryDirectory() as dir:
            p=Preferences(dir); scales={k:2 for k in INTERVALS}; p.set_scales(scales)
            self.assertEqual(Preferences(dir).scales,scales)
            with self.assertRaises(ValueError): p.set_scales(dict(scales,process=0))
            self.assertEqual(Preferences(dir).scales,scales)

    def test_corrupt_preferences_default(self):
        with tempfile.TemporaryDirectory() as dir:
            Path(dir,"preferences_040.json").write_text("[broken",encoding="utf-8")
            self.assertEqual(set(Preferences(dir).scales.values()),{1})

    def test_trust_only_unchanged_file(self):
        with tempfile.TemporaryDirectory() as dir:
            p=Path(dir,"app.exe"); p.write_bytes(b"old")
            trust=TrustStore(dir); trust.add({"path":str(p),"sha256":"a"*64,"identity":stat_token(p)})
            self.assertTrue(TrustStore(dir).matches(p))
            p.write_bytes(b"new content")
            self.assertFalse(TrustStore(dir).matches(p))
            trust.remove(p); self.assertFalse(TrustStore(dir).matches(p))

class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.env=patch.dict(os.environ,{"LOCALAPPDATA":self.temp.name}); self.env.start()
        self.store=EventStore()
    def tearDown(self):
        self.store.close(); self.env.stop(); self.temp.cleanup()

    def test_trust_suppresses_popup_not_pending_alert(self):
        self.store.add("Procesos","Revisar","exe","heurística",123,notify=False)
        self.assertEqual(self.store.new_alerts(0,100),[])
        self.assertEqual(len(self.store.alert_groups()),1)
        self.store.add("Protección","Revisar","Defender","amenaza",priority="Crítico",notify=False)
        self.assertEqual(len(self.store.new_alerts(0,100)),1)

    def test_correlates_only_same_creation_time(self):
        self.store.add("Procesos","Revisar","a","x",7,process_started=100)
        self.store.add("Conexiones","Revisar","b","y",7,process_started=200)
        self.assertEqual(self.store.get_events(module="Correlación"),[])
        self.store.add("Terminal","Revisar","c","z",7,process_started=100)
        self.assertEqual(len(self.store.get_events(module="Correlación")),1)

    def test_combines_filters_and_date_range(self):
        self.store.add("Privacidad","Info","camera","x")
        self.store.add("Procesos","Revisar","exe","y",priority="Alto")
        self.store.add("Procesos","Revisar","exe2","y")
        self.assertEqual(len(self.store.get_events(module="Procesos",severity="Alto")),1)
        self.assertEqual(len(self.store.get_events(module="Privacidad",severity="Info")),1)
        self.assertEqual(len(self.store.get_events(module="Procesos",until=1)),0)
        self.assertEqual(self.store.get_events(module="' OR 1=1"),[])

    def test_notification_group_preserves_critical_and_rank(self):
        q=NotificationQueue(clock=lambda:0)
        def event(module,severity,title,pid=7,started=100):
            return dict(module=module,severity=severity,title=title,details=title,pid=pid,process_started=started)
        events=[event("Procesos","Precaución","a"),event("Terminal","Precaución","b"),event("Correlación","Alto","c"),event("Protección","Crítico","d")]
        q.ingest(events); output=q.take({group_key(v) for v in events})
        self.assertEqual([v["severity"] for v in output],["Crítico","Alto"])

class ProcessNetworkTests(unittest.TestCase):
    def test_tree_avoids_reused_parent_pid(self):
        rows=[dict(pid=1,ppid=0,started=10),dict(pid=2,ppid=1,started=5),dict(pid=3,ppid=1,started=20)]
        self.assertEqual(process_parent_map(rows),{3:1})

    def test_network_exact_ports_ipv6(self):
        connection=dict(name="app.exe",path="C:\\App\\app.exe",pid=123,local="[::1]:443",remote="1.2.3.4:8888")
        self.assertTrue(matches_connection(connection,"443","Puerto"))
        self.assertFalse(matches_connection(connection,"44","Puerto"))
        self.assertTrue(matches_connection(connection,"::1","IP"))
        self.assertTrue(matches_connection(connection,"app","Programa"))

    def test_health_timeout_scales_with_schedule(self):
        t=[0]; h=HealthTracker(clock=lambda:t[0])
        h.record("process",OK,"ok"); h.timeout_scale["process"]=3; t[0]=20
        self.assertEqual(next(r.state for r in h.snapshot() if r.spec.key=="process"),OK)

class StartupPreferenceTests(unittest.TestCase):
    def test_explicit_enable_disable_and_conflict(self):
        import types,sys
        from core.user_settings import startup_state, set_startup, RUN_NAME
        values={}
        class Handle:
            def __enter__(self): return self
            def __exit__(self,*args): pass
        def query(h,name):
            if name not in values: raise FileNotFoundError
            return values[name]
        fake=types.SimpleNamespace(HKEY_CURRENT_USER=1,KEY_QUERY_VALUE=1,KEY_SET_VALUE=2,REG_SZ=1,
            OpenKey=lambda *args:Handle(),CreateKeyEx=lambda *args:Handle(),QueryValueEx=query,
            SetValueEx=lambda h,n,r,k,v:values.__setitem__(n,(v,k)),DeleteValue=lambda h,n:values.pop(n))
        with patch.dict(sys.modules,{"winreg":fake}),patch("core.user_settings.startup_command",return_value="aegis command"):
            self.assertEqual(startup_state(),"off")
            set_startup(True);self.assertEqual(startup_state(),"on")
            set_startup(False);self.assertEqual(startup_state(),"off")
            values[RUN_NAME]=("different",1)
            with self.assertRaises(ValueError):set_startup(True)
            with self.assertRaises(ValueError):set_startup(False)
            self.assertEqual(values[RUN_NAME],("different",1))
