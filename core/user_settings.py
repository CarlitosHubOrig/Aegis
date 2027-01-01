"""Preferencias locales y confianza limitada a avisos heurísticos, no a Defender."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from core.startup_monitor import local_executable

def settings_dir():
    return Path(os.getenv("LOCALAPPDATA",str(Path.home())))/"Atlas"

def load_json(path, default):
    try:
        with path.open("r",encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError,ValueError):
        return default

def save_json(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8",dir=path.parent,delete=False) as handle:
            tmp=Path(handle.name); json.dump(value,handle,ensure_ascii=False,indent=2)
        os.replace(tmp,path)
    finally:
        if tmp is not None:
            try: tmp.unlink(missing_ok=True)
            except OSError: pass

INTERVALS={
 "process":(3000,"Procesos"), "terminal":(1000,"Terminal"), "registry":(500,"Registro"),
 "privacy":(2000,"Privacidad"), "network":(4000,"Conexiones"), "traffic":(1000,"Tráfico"),
 "startup":(15000,"Arranque"), "usb":(8000,"USB"), "remote":(2000,"Acceso remoto"),
 "inventory":(0,"Nuevos inventarios"),
}

class Preferences:
    def __init__(self,folder=None):
        self.path=(Path(folder) if folder is not None else settings_dir())/"preferences_040.json"
        data=load_json(self.path,{})
        if not isinstance(data,dict): data={}
        self.scales={name: data.get(name,1) if type(data.get(name)) is int and data[name] in (1,2,3) else 1 for name in INTERVALS}

    def set_scales(self,values):
        if set(values)!=set(INTERVALS) or any(type(v) is not int or v not in (1,2,3) for v in values.values()):
            raise ValueError("Intervalo no permitido")
        save_json(self.path,values); self.scales=dict(values)

def stat_token(path):
    s=Path(path).stat()
    return [s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_ino,s.st_dev]

def trusted_entry(path):
    path=local_executable(str(path))
    before=stat_token(path)
    if before[0]>256*1024**2:
        raise ValueError("Solo ejecutables de hasta 256 MiB")
    with open(path,"rb") as handle:
        digest=hashlib.file_digest(handle,"sha256").hexdigest()
    if before!=stat_token(path):
        raise ValueError("El ejecutable cambió durante la lectura")
    return {"path":path,"sha256":digest,"identity":before}

def path_key(path):
    return os.path.normcase(os.path.normpath(str(path)))

class TrustStore:
    """La coincidencia silencia solo la notificación de heurística de procesos.
    El aviso sigue pendiente en Historial/Centro de alertas. No cambia reglas.
    """
    def __init__(self,folder=None):
        self.path=(Path(folder) if folder is not None else settings_dir())/"trusted_040.json"
        raw=load_json(self.path,[])
        self.entries={}
        if isinstance(raw,list):
            for r in raw:
                if isinstance(r,dict) and isinstance(r.get("path"),str) and isinstance(r.get("sha256"),str) and isinstance(r.get("identity"),list):
                    self.entries[path_key(r["path"])]=r

    def add(self,entry):
        updated=dict(self.entries); updated[path_key(entry["path"])]=entry
        save_json(self.path,list(updated.values())); self.entries=updated

    def remove(self,path):
        updated=dict(self.entries); updated.pop(path_key(path),None)
        save_json(self.path,list(updated.values())); self.entries=updated

    def matches(self,path):
        record=self.entries.get(path_key(path))
        if not record: return False
        try:
            # La huella se calcula al autorizar; metadata identifica cambios
            # posteriores sin recalcular hashes en cada actualización.
            return stat_token(path)==record["identity"]
        except OSError: return False

RUN_KEY=r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME="Aegis Security Monitor"

def startup_command():
    exe=Path(sys.executable).resolve()
    script=Path(__file__).resolve().parents[1]/"main.py"
    root=script.parent.parent
    launcher=root/"Aegis.exe"
    marker=load_json(root/".aegis-install.json",{})
    if (launcher.is_file() and isinstance(marker,dict)
            and marker.get("app_id")=="Aegis.CarlitosOrig"
            and path_key(marker.get("install_path",""))==path_key(root)):
        command=subprocess.list2cmdline([str(launcher)])
    elif (script.parent/"Aegis.exe").is_file() and script.is_file():
        # En la distribución de proyecto, el lanzador está junto a main.py.
        command=subprocess.list2cmdline([str(script.parent/"Aegis.exe")])
    else:
        quiet=exe.with_name("pythonw.exe")
        if quiet.is_file(): exe=quiet
        if not exe.is_file() or not script.is_file():
            raise OSError("No se encuentra el intérprete o main.py")
        command=subprocess.list2cmdline([str(exe),str(script)])
    if len(command)>260: raise ValueError("La ruta de inicio excede el límite de la entrada Run")
    return command

def startup_state():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,RUN_KEY,0,winreg.KEY_QUERY_VALUE) as handle:
            value,kind=winreg.QueryValueEx(handle,RUN_NAME)
    except FileNotFoundError:
        return "off"
    return "on" if kind==winreg.REG_SZ and value==startup_command() else "other"

def set_startup(enabled):
    import winreg
    state=startup_state()
    if state=="other":
        raise ValueError("Existe una entrada distinta; no se sobrescribe ni elimina.")
    if enabled and state=="off":
        command=startup_command()
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,RUN_KEY,0,winreg.KEY_QUERY_VALUE|winreg.KEY_SET_VALUE) as handle:
            try:
                previous,kind=winreg.QueryValueEx(handle,RUN_NAME)
            except FileNotFoundError:
                winreg.SetValueEx(handle,RUN_NAME,0,winreg.REG_SZ,command)
            else:
                if previous!=command or kind!=winreg.REG_SZ:
                    raise ValueError("La entrada cambió durante la operación")
    elif not enabled and state=="on":
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,RUN_KEY,0,winreg.KEY_QUERY_VALUE|winreg.KEY_SET_VALUE) as handle:
            previous,kind=winreg.QueryValueEx(handle,RUN_NAME)
            if previous!=startup_command() or kind!=winreg.REG_SZ:
                raise ValueError("La entrada cambió durante la operación")
            winreg.DeleteValue(handle,RUN_NAME)
    if startup_state()!=("on" if enabled else "off"):
        raise OSError("Windows no confirmó el cambio")
