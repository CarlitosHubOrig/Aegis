import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import subprocess
from core.usb_probe import group_devices, physical_match, root_id, category, drive_letter
from core.usb_monitor import Device, Volume, Snapshot, parse_snapshot, RecognizedStore, Tracker, scan_volume

A="a"*64
B="b"*64
ROOT=r"USB\VID_1234&PID_5678\ROOT"
ROOT2=r"USB\VID_1234&PID_5678\OTHER"
CHILD=r"USB\VID_1234&PID_5678&MI_00\CHILD"
DISK=r"USBSTOR\DISK&VEN_TEST\123"
D=Device(A,"USB test","Vendor","1234:5678","Almacenamiento")
V=Volume(B,"E:","USB disk")

class UsbTests(unittest.TestCase):
    def test_group_root_and_child_no_serial_exposure(self):
        rows=[dict(id=ROOT,name="USB composite",manufacturer="Vendor",**{"class":"USB"},service="usbccgp"),
              dict(id=CHILD,name="Camera",manufacturer="Vendor",**{"class":"Camera"},service="usbvideo"),
              dict(id=DISK,name="Disk",manufacturer="Vendor",**{"class":"DiskDrive"},service="usbstor")]
        result=group_devices(rows,lambda p:{CHILD:ROOT,DISK:ROOT}.get(p))
        self.assertEqual(len(result),1)
        self.assertIn("Cámara",result[0]["type"])
        self.assertIn("Almacenamiento",result[0]["type"])
        self.assertEqual(result[0]["name"],"USB composite")
        self.assertNotIn(ROOT,repr(result))

    def test_same_vid_different_devices(self):
        rows=[dict(id=ROOT,name="USB1"),dict(id=ROOT2,name="USB2")]
        result=group_devices(rows,lambda p:None)
        self.assertEqual(len(result),2)
        self.assertNotEqual(result[0]["id"],result[1]["id"])

    def test_skip_root_hub_or_unresolved_interface(self):
        self.assertIsNone(physical_match(r"USB\ROOT_HUB30\1"))
        self.assertIsNone(root_id(CHILD,lambda x:x))
        self.assertEqual(group_devices([dict(id=CHILD)],lambda x:None),[])

    def test_portable_class_and_drive_letter(self):
        self.assertEqual(category("WPD","","Phone"),"Dispositivo portátil")
        self.assertEqual(drive_letter(69),"E")
        self.assertEqual(drive_letter("e"),"E")
        self.assertIsNone(drive_letter(0))
        self.assertIsNone(drive_letter("E:"))

    def test_tracker_initial_and_events(self):
        tracker=Tracker()
        self.assertEqual(tracker.update([D],set()),[])
        self.assertEqual(tracker.update([],set()),[("Desconectado",D,"Info")])
        self.assertEqual(tracker.update([D],set()),[("Conectado",D,"Revisar")])
        tracker.update([],set())
        self.assertEqual(tracker.update([D],{A}),[("Conectado",D,"Info")])

    def test_tracker_failed_read_not_disconnection(self):
        t=Tracker()
        t.update([D],set())
        self.assertEqual(t.update(None,set()),[])
        self.assertEqual(t.update([D],set()),[])

    def test_recognized_persistent(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"usb.db"
            store=RecognizedStore(path)
            store.set(A,True)
            self.assertEqual(RecognizedStore(path).all(),{A})
            store.set(A,False)
            self.assertEqual(store.all(),set())
            with self.assertRaises(ValueError):
                store.set("not-id",True)

    def test_parse_partial(self):
        raw={"devices":[vars(D)],"volumes":[vars(V)]}
        self.assertEqual(parse_snapshot(raw),Snapshot((D,),(V,)))
        self.assertEqual(parse_snapshot({"devices":None,"volumes":[]}),Snapshot(None,()))
        self.assertIsNone(parse_snapshot({"volumes":[{"id":B,"drive":"\\\\network","name":"x"}]}).volumes)

    def test_scan_only_verified_usb(self):
        runner=Mock(return_value=SimpleNamespace(returncode=0,stdout=b"Scan finished.",stderr=b""))
        result=scan_volume(V,probe=lambda:Snapshot((),(V,)),runner=runner,locator=lambda:"MpCmdRun.exe",live_id=lambda x:B)
        self.assertEqual(result.status,"Análisis completado")
        args=runner.call_args.args[0]
        self.assertEqual(args,["MpCmdRun.exe","-Scan","-ScanType","3","-File","E:\\","-DisableRemediation"])
        self.assertFalse(runner.call_args.kwargs["shell"])
        runner.reset_mock()
        with self.assertRaises(ValueError):
            scan_volume(V,probe=lambda:Snapshot((),()),runner=runner,locator=lambda:"MpCmdRun.exe",live_id=lambda x:B)
        runner.assert_not_called()

    def test_scan_identity_changed(self):
        runner=Mock(return_value=SimpleNamespace(returncode=0,stdout=b"Scan finished.",stderr=b""))
        live=Mock(side_effect=[B,A])
        result=scan_volume(V,probe=lambda:Snapshot((),(V,)),runner=runner,locator=lambda:"MpCmdRun.exe",live_id=live)
        self.assertEqual(result.status,"No confirmado")

    def test_scan_root_and_detection(self):
        runner=Mock(return_value=SimpleNamespace(returncode=2,stdout=b"Detection or error",stderr=b""))
        r=scan_volume(V,probe=lambda:Snapshot((),(V,)),runner=runner,locator=lambda:"MpCmdRun.exe",live_id=lambda x:B)
        self.assertTrue(r.review)
        runner.reset_mock()
        with self.assertRaises(ValueError):
            scan_volume(Volume(B,"C:","system"),probe=lambda:Snapshot((),(V,)),runner=runner,locator=lambda:"MpCmdRun.exe",live_id=lambda x:B)
        runner.assert_not_called()

    def test_scan_timeout(self):
        runner=Mock(side_effect=subprocess.TimeoutExpired("test",300))
        r=scan_volume(V,probe=lambda:Snapshot((),(V,)),runner=runner,locator=lambda:"MpCmdRun.exe",live_id=lambda x:B)
        self.assertEqual(r.status,"No confirmado")

if __name__=="__main__":
    unittest.main()
