"""Sondeo Windows aislado. Solo exporta identificadores resumidos."""
import ctypes
import hashlib
import json
import re

PHYSICAL = re.compile(r"^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})([^\\]*)\\", re.I)

def digest(text):
    return hashlib.sha256(text.casefold().encode("utf-8", "replace")).hexdigest()

def physical_match(value):
    m = PHYSICAL.match(value or "")
    return m if m and "&MI_" not in m[3].upper() else None

def root_id(value, parent):
    """Agrupa interfaces por ancestro real, no por coincidencia de VID/PID."""
    seen = set()
    for _ in range(12):
        if not value or value.casefold() in seen:
            break
        if physical_match(value):
            return value
        seen.add(value.casefold())
        value = parent(value)
    return None

def cm_parent(value):
    cfg = ctypes.windll.cfgmgr32
    node, parent = ctypes.c_ulong(), ctypes.c_ulong()
    if cfg.CM_Locate_DevNodeW(ctypes.byref(node), ctypes.c_wchar_p(value), 0) != 0:
        return None
    if cfg.CM_Get_Parent(ctypes.byref(parent), node, 0) != 0:
        return None
    buf = ctypes.create_unicode_buffer(4096)
    if cfg.CM_Get_Device_IDW(parent, buf, len(buf), 0) != 0:
        return None
    return buf.value

def category(pnp_class, service, name):
    cls, svc, n = (str(x or "").casefold() for x in (pnp_class,service,name))
    if cls in ("diskdrive","volume") or svc in ("usbstor","uaspstor"):
        return "Almacenamiento"
    if cls in ("wpd","portabledevices") or svc in ("wpdmtp","mtp") or "mtp" in n:
        return "Dispositivo portátil"
    if cls in ("camera","image"):
        return "Cámara / imagen"
    if cls in ("keyboard","mouse","hidclass"):
        return "Periférico (HID)"
    if cls in ("media","audioendpoint") or svc.startswith("usbaudio"):
        return "Audio"
    if cls == "net":
        return "Adaptador de red"
    if "hub" in svc:
        return "Concentrador USB"
    if cls in ("ports","modem"):
        return "Comunicación"
    return "USB / compuesto"

def group_devices(rows, parent):
    groups = {}
    for row in rows:
        identifier = row.get("id","")
        root = root_id(identifier,parent)
        if not root:
            continue
        m = physical_match(root)
        key = digest("pnp:"+root)
        entry = groups.setdefault(key, {"id":key,"name":"Dispositivo USB","manufacturer":"No disponible",
                                        "vidpid":f"{m[1].upper()}:{m[2].upper()}","types":[]})
        typ = category(row.get("class"),row.get("service"),row.get("name"))
        if typ not in entry["types"]:
            entry["types"].append(typ)
        # Prefiere el nombre del dispositivo físico; los hijos aportan su tipo.
        is_root = identifier.casefold() == root.casefold()
        if row.get("name") and (is_root or entry["name"] == "Dispositivo USB"):
            entry["name"] = str(row["name"])[:200]
        if row.get("manufacturer") and (is_root or entry["manufacturer"] == "No disponible"):
            entry["manufacturer"] = str(row["manufacturer"])[:200]
    for entry in groups.values():
        types = [v for v in entry.pop("types") if v != "USB / compuesto"]
        entry["type"] = ", ".join(sorted(types)) if types else "USB / compuesto"
    return list(groups.values())

def volume_guid(root):
    if not re.fullmatch(r"[A-Z]:\\",root):
        return None
    buf = ctypes.create_unicode_buffer(128)
    if not ctypes.windll.kernel32.GetVolumeNameForVolumeMountPointW(ctypes.c_wchar_p(root),buf,len(buf)):
        return None
    value = buf.value
    return value.casefold() if re.fullmatch(r"\\\\\?\\Volume\{[0-9a-f-]{36}\}\\",value,re.I) else None

def drive_letter(value):
    if type(value) is int and 65 <= value <= 90:
        return chr(value)
    if isinstance(value,str) and re.fullmatch(r"[A-Za-z]",value):
        return value.upper()
    return None

def get_volumes(storage):
    disks = {}
    for disk in storage.ExecQuery("SELECT Number, BusType, IsBoot, IsSystem, IsOffline, FriendlyName FROM MSFT_Disk"):
        if disk.BusType == 7 and disk.IsBoot is False and disk.IsSystem is False and disk.IsOffline is False:
            disks[int(disk.Number)] = str(disk.FriendlyName or "Almacenamiento USB")[:200]
    output = []
    import os
    system_drive = os.getenv("SystemDrive","C:").upper()
    for part in storage.ExecQuery("SELECT DiskNumber, DriveLetter, IsBoot, IsSystem FROM MSFT_Partition"):
        letter = drive_letter(part.DriveLetter)
        if not letter or int(part.DiskNumber) not in disks or part.IsBoot is not False or part.IsSystem is not False:
            continue
        drive = letter+":"
        root = drive+"\\"
        if drive == system_drive or ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)) not in (2,3):
            continue
        guid = volume_guid(root)
        if not guid:
            continue
        output.append({"id":digest("volume:"+guid),"drive":drive,"name":disks[int(part.DiskNumber)]})
    return output

def main():
    import pythoncom
    import win32com.client
    pythoncom.CoInitialize()
    try:
        locator = win32com.client.Dispatch("WbemScripting.SWbemLocator")
        response = {"devices":None,"volumes":None}
        try:
            service = locator.ConnectServer(".",r"root\cimv2")
            rows = [{"id":str(p.PNPDeviceID or ""), "name":p.Name,"manufacturer":p.Manufacturer,
                     "class":p.PNPClass,"service":p.Service} for p in service.ExecQuery(
                         "SELECT PNPDeviceID, Name, Manufacturer, PNPClass, Service FROM Win32_PnPEntity WHERE Present=TRUE AND PNPDeviceID LIKE 'USB%'")]
            response["devices"] = group_devices(rows, cm_parent)
        except Exception:
            pass
        try:
            storage = locator.ConnectServer(".", r"root\Microsoft\Windows\Storage")
            response["volumes"] = get_volumes(storage)
        except Exception:
            pass
        print(json.dumps(response,ensure_ascii=True))
    finally:
        pythoncom.CoUninitialize()

if __name__ == "__main__":
    main()
