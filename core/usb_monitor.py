"""Inventario USB y reconocimiento local; sin acceso al contenido de dispositivos."""
from dataclasses import dataclass
from pathlib import Path
import os
import subprocess
import sys
import json
import re
import sqlite3
from contextlib import closing
from core.file_scan import find_defender, command, decode_output, ScanResult, explicitly_no_threats

ID_PATTERN = re.compile(r"[0-9a-f]{64}")

@dataclass(frozen=True)
class Device:
    id: str
    name: str
    manufacturer: str
    vidpid: str
    type: str

@dataclass(frozen=True)
class Volume:
    id: str
    drive: str
    name: str

@dataclass(frozen=True)
class Snapshot:
    devices: tuple[Device,...] | None
    volumes: tuple[Volume,...] | None

def parse_snapshot(data):
    def parse(field, maker):
        values = data.get(field)
        if not isinstance(values,list):
            return None
        output={}
        try:
            for r in values:
                item=maker(**r)
                if not all(isinstance(v,str) for v in vars(item).values()) or not ID_PATTERN.fullmatch(item.id):
                    raise ValueError()
                if isinstance(item,Volume) and not re.fullmatch(r"[A-Z]:",item.drive):
                    raise ValueError()
                output[item.id]=item
        except (TypeError,ValueError):
            return None
        return tuple(output.values())
    if not isinstance(data,dict):
        return Snapshot(None,None)
    return Snapshot(parse("devices",Device),parse("volumes",Volume))

def collect():
    if os.name != "nt":
        return Snapshot(None,None)
    root = Path(__file__).resolve().parent.parent
    try:
        result = subprocess.run([sys.executable,"-m","core.usb_probe"],cwd=str(root),
            shell=False,capture_output=True,timeout=15,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        if result.returncode:
            return Snapshot(None,None)
        return parse_snapshot(json.loads(result.stdout.decode("utf-8-sig")))
    except (OSError,ValueError,subprocess.TimeoutExpired):
        return Snapshot(None,None)

class RecognizedStore:
    def __init__(self,path=None):
        self.path = Path(path) if path is not None else Path(os.environ["LOCALAPPDATA"])/"Atlas"/"usb_recognized.db"
    def open(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        db = sqlite3.connect(self.path,timeout=3)
        db.execute("CREATE TABLE IF NOT EXISTS recognized (id TEXT PRIMARY KEY)")
        db.commit()
        return db
    def all(self):
        with closing(self.open()) as db:
            return {r[0] for r in db.execute("SELECT id FROM recognized")}
    def set(self,identity,known):
        if not isinstance(identity,str) or not ID_PATTERN.fullmatch(identity):
            raise ValueError("Identificador no válido")
        with closing(self.open()) as db:
            if known:
                db.execute("INSERT OR IGNORE INTO recognized VALUES (?)",(identity,))
            else:
                db.execute("DELETE FROM recognized WHERE id=?",(identity,))
            db.commit()

class Tracker:
    def __init__(self):
        self.devices = None
    def update(self,devices,recognized):
        if devices is None:
            return []
        current = {d.id:d for d in devices}
        old = self.devices
        self.devices = current
        if old is None:
            return []
        changes = []
        for uid in current.keys()-old.keys():
            changes.append(("Conectado",current[uid],"Info" if uid in recognized else "Revisar"))
        for uid in old.keys()-current.keys():
            changes.append(("Desconectado",old[uid],"Info"))
        return changes

def same_volume(volume,snapshot):
    if not snapshot or snapshot.volumes is None:
        return False
    return any(v.id==volume.id and v.drive==volume.drive for v in snapshot.volumes)

def scan_volume(volume,probe=collect,runner=subprocess.run,locator=find_defender,live_id=None):
    """Solo una unidad USB local confirmada; verifica identidad antes y después."""
    if not isinstance(volume,Volume) or not re.fullmatch(r"[A-Z]:",volume.drive) or not ID_PATTERN.fullmatch(volume.id):
        raise ValueError("Unidad no válida")
    if volume.drive==os.getenv("SystemDrive","C:").upper():
        raise ValueError("No se admite el volumen del sistema")
    if not same_volume(volume,probe()):
        raise ValueError("La unidad ya no está disponible o cambió")
    root = volume.drive+"\\"
    if live_id is None:
        from core.usb_probe import volume_guid,digest
        def live_id(path):
            guid=volume_guid(path)
            return digest("volume:"+guid) if guid else None
    executable=locator()
    if live_id(root)!=volume.id:
        raise ValueError("La unidad cambió antes del análisis")
    try:
        result=runner(command(executable,root),shell=False,capture_output=True,timeout=300,
                      creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    except subprocess.TimeoutExpired:
        return ScanResult("No confirmado","Se agotaron cinco minutos de espera. Defender podría seguir trabajando; comprueba su estado antes de repetir.","")
    except OSError:
        return ScanResult("No confirmado","No se pudo iniciar Defender; revisa permisos y Seguridad de Windows.","")
    output=decode_output(result.stdout)+("\n"+decode_output(result.stderr) if result.stderr else "")
    if live_id(root)!=volume.id or not same_volume(volume,probe()):
        return ScanResult("No confirmado","La unidad desapareció o cambió durante la comprobación. No se puede confirmar el resultado.",output,result.returncode==2,result.returncode)
    if result.returncode==0:
        if not result.stderr and explicitly_no_threats(output,root):
            return ScanResult("No se detectaron amenazas","Defender no informó de amenazas en este análisis de la unidad. No garantiza su seguridad.",output,False,0,True)
        return ScanResult("Análisis completado","Defender terminó el análisis, pero no confirmó explícitamente la ausencia de amenazas. Revisa los detalles.",output,False,0)
    if result.returncode==2:
        return ScanResult("Revisar resultado","Defender devolvió una detección o un error. Revisa los detalles técnicos y no abras archivos sospechosos.",output,True,2)
    return ScanResult("No confirmado","Windows no confirmó un resultado del análisis.",output,False,result.returncode)
