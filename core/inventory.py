"""Inventarios locales bajo demanda/sondeo. Nunca ejecuta los comandos inventariados."""
from dataclasses import dataclass
from pathlib import Path
import base64
import hashlib
import json
import os
import ntpath
import subprocess
import time
import stat
import psutil

@dataclass(frozen=True)
class Row:
    key: str
    name: str
    state: str
    detail: str
    fingerprint: str
    path: str = ""

@dataclass(frozen=True)
class Snapshot:
    rows: tuple
    complete: bool = True
    note: str = ""
    covered: tuple = ()

# Índices de página estables. Intervalos en segundos, sin actividades de red externas.
SOURCES = {
    "services": (18, "Servicios", 60, "Servicios visibles de Windows; cambios de configuración, no transiciones normales de ejecución."),
    "tasks": (19, "Tareas", 120, "Tareas programadas visibles; acciones registradas, no ejecuciones confirmadas."),
    "programs": (20, "Programas", 120, "Inventario Uninstall de usuario y equipo; no incluye todas las aplicaciones portables ni Store."),
    "dns_proxy": (21, "DNS y proxy", 60, "DNS por adaptador y configuración WinINET del usuario / política; no confirma todo el enrutamiento ni todos los proxies de aplicaciones."),
    "hosts": (22, "Hosts", 30, "Huella y número de entradas del archivo Hosts; no lo modifica."),
    "shares": (23, "Compartidas", 90, "Recursos SMB locales visibles; no prueba acceso de terceros ni permisos efectivos."),
    "downloads": (24, "Descargas", 45, "Archivos visibles de la carpeta Descargas actual, sin subcarpetas; no es historial del navegador."),
    "certificates": (25, "Certificados", 180, "Certificados raíz del equipo y usuario; no indica si son maliciosos."),
    "sessions": (26, "Sesiones", 60, "Sesiones visibles y eventos recientes 4624/4634/4647 si hay permiso de lectura."),
    "storage": (27, "Discos", 120, "Espacio de unidades fijas y salud informada por Windows, si está disponible."),
}
MAX_ROWS = 5000

def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True, default=str).encode()).hexdigest()

def make_row(key, name, state, detail, stable=None, path=""):
    return Row(str(key)[:2048], str(name)[:512], str(state)[:200], str(detail)[:1500],
               fingerprint(detail if stable is None else stable), str(path))

class Baseline:
    """Las lecturas parciales nunca implican retiradas; solo comparan filas legibles."""
    def __init__(self):
        self.previous = {}
        self.complete = {}

    def update(self, source, snapshot):
        buckets={"dns_proxy":("dns:","proxy:"), "sessions":("session:","event:","user:"),
                 "storage":("volume:","disk:")}.get(source,("",))
        changes=[]
        for prefix in buckets:
            reliable=snapshot.complete or prefix in snapshot.covered
            current={row.key:row for row in snapshot.rows if row.key.startswith(prefix)}
            identity=(source,prefix)
            old=self.previous.get(identity)
            if old is None:
                if reliable or current:
                    self.previous[identity]=current
                    self.complete[identity]=reliable
                continue
            for key,row in current.items():
                if key not in old:
                    changes.append(("Nuevo" if reliable and self.complete[identity] else "Observado",row))
                elif old[key].fingerprint!=row.fingerprint: changes.append(("Modificado",row))
            if reliable:
                changes.extend(("Retirado",row) for key,row in old.items() if key not in current)
                self.previous[identity]=current
                self.complete[identity]=True
            elif current:
                self.previous[identity]={**old,**current}
                self.complete[identity]=False
        return changes


# Salidas con campos limitados. Los scripts no interpolan datos del usuario.
SCRIPTS = {
"tasks": r"""
$items=@(Get-ScheduledTask | ForEach-Object {
  $t=$_
  $cfg=@{Actions=@($t.Actions | Select-Object Execute,Arguments,WorkingDirectory,ClassId,Data); Triggers=@($t.Triggers | ForEach-Object { @{Type=[string]$_.CimClass.CimClassName; Enabled=$_.Enabled; StartBoundary=$_.StartBoundary; EndBoundary=$_.EndBoundary; Interval=$_.Repetition.Interval; Duration=$_.Repetition.Duration; StopAtDurationEnd=$_.Repetition.StopAtDurationEnd; DaysInterval=$_.DaysInterval; WeeksInterval=$_.WeeksInterval; DaysOfWeek=$_.DaysOfWeek; DaysOfMonth=$_.DaysOfMonth; MonthsOfYear=$_.MonthsOfYear; UserId=$_.UserId; Subscription=$_.Subscription; Delay=$_.Delay; RandomDelay=$_.RandomDelay; Id=$_.Id} }); Principal=@($t.Principal | Select-Object UserId,GroupId,RunLevel,LogonType); Settings=@($t.Settings | Select-Object Enabled,Hidden,AllowDemandStart,RunOnlyIfNetworkAvailable,ExecutionTimeLimit,WakeToRun)}
  @{Key=([string]$t.TaskPath+[string]$t.TaskName); Name=[string]$t.TaskName; Path=[string]$t.TaskPath; State=[string]$t.State; Enabled=$t.Settings.Enabled; Config=($cfg | ConvertTo-Json -Depth 10 -Compress)}
})
@{Items=$items}
""",
"dns_proxy": r"""
$dns=@(Get-DnsClientServerAddress | ForEach-Object {
  @{Key=([string]$_.InterfaceIndex+':'+[string]$_.AddressFamily); Name=[string]$_.InterfaceAlias; Family=[string]$_.AddressFamily; Servers=@($_.ServerAddresses)}
})
@{Items=$dns}
""",
"shares": r"""
$shares=@(Get-CimInstance -ClassName Win32_Share -OperationTimeoutSec 8 | ForEach-Object {
  @{Key=[string]$_.Name; Name=[string]$_.Name; Path=[string]$_.Path; Type=[string]$_.Type; Description=[string]$_.Description}
})
@{Items=$shares}
""",
"certificates": r"""
$certs=@(foreach ($scope in @('CurrentUser','LocalMachine')) {
  Get-ChildItem -LiteralPath ('Cert:\'+$scope+'\Root') | ForEach-Object {
    @{Key=($scope+':'+[string]$_.Thumbprint); Name=[string]$_.Subject; Scope=$scope; Issuer=[string]$_.Issuer; Thumbprint=[string]$_.Thumbprint; Expires=$_.NotAfter.ToString('yyyy-MM-dd')}
  }
})
@{Items=$certs}
""",
"session_events": r"""
$start=(Get-Date).AddHours(-24)
try {
  $events=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4634,4647;StartTime=$start} -MaxEvents 200 -ErrorAction Stop)
} catch {
  if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {$events=@()} else {throw}
}
$items=@($events | ForEach-Object {
  $e=$_; $values=@{}; $xml=[xml]$e.ToXml()
  foreach ($v in $xml.Event.EventData.Data) {$values[[string]$v.Name]=[string]$v.'#text'}
  $user=$values['TargetUserName']; if (!$user) {$user=$values['SubjectUserName']}
  @{Key=([string]$e.RecordId+':'+$e.TimeCreated.ToUniversalTime().ToString('o')); Name=[string]$user; Id=[string]$e.Id; Type=[string]$values['LogonType']; Time=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')}
})
@{Items=$items}
""",
"physical_disks": r"""
$items=@(Get-PhysicalDisk | ForEach-Object {
 @{Key=[string]$_.DeviceId; Name=[string]$_.FriendlyName; Status=[string]$_.HealthStatus; Operational=(@($_.OperationalStatus) -join ', '); Size=[string]$_.Size}
})
@{Items=$items}
""",
}

def powershell(key):
    if os.name != "nt" or key not in SCRIPTS:
        raise OSError("Consulta Windows no disponible")
    import win32api
    exe = Path(win32api.GetWindowsDirectory()) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    script = ("[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)\n"
              "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; $WarningPreference='SilentlyContinue'\n"
              "try { $data = & {\n" + SCRIPTS[key] + "\n}; @{Ok=$true; Data=$data} | ConvertTo-Json -Depth 12 -Compress } "
              "catch { @{Ok=$false} | ConvertTo-Json -Compress }")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    result = subprocess.run([str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                            shell=False, capture_output=True, timeout=25,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode or len(result.stdout) > 8 * 1024 * 1024:
        raise OSError("Windows no confirmó la consulta")
    payload = json.loads(result.stdout.decode("utf-8-sig"))
    if not isinstance(payload, dict) or payload.get("Ok") is not True:
        raise OSError("Consulta no disponible o permisos insuficientes")
    data = payload.get("Data")
    if not isinstance(data, dict) or not isinstance(data.get("Items"), list):
        raise ValueError("Respuesta inesperada")
    return data["Items"]

def from_ps(key):
    raw = powershell(key)
    rows = []
    for v in raw[:MAX_ROWS]:
        if not isinstance(v, dict) or not v.get("Key"):
            raise ValueError("Identidad no disponible")
        k, name = v["Key"], v.get("Name") or "Sin nombre"
        if key == "tasks":
            if "Config" not in v:
                raise ValueError("Configuración incompleta")
            config=json.loads(v["Config"])
            actions=config.get("Actions",[]) if isinstance(config,dict) else []
            executables=", ".join(ntpath.basename(str(action.get("Execute") or ""))[:100] for action in actions if isinstance(action,dict) and action.get("Execute"))
            rows.append(make_row(k, name, v.get("State"), f"Carpeta: {v.get('Path')} | Habilitada: {v.get('Enabled')} | Ejecutables: {executables or 'No identificado'}", config))
        elif key == "dns_proxy":
            servers = v.get("Servers")
            if not isinstance(servers, list):
                raise ValueError("DNS no confirmado")
            rows.append(make_row("dns:"+k, name, "DNS "+str(v.get("Family")), ", ".join(map(str, servers)) or "Sin servidores informados", sorted(map(str, servers))))
        elif key == "shares":
            rows.append(make_row(k, name, "Tipo "+str(v.get("Type")), f"Ruta: {v.get('Path') or 'Sin ruta'} | {v.get('Description','')}", [v.get("Type"),v.get("Path"),v.get("Description")]))
        elif key == "certificates":
            rows.append(make_row(k, name, v.get("Scope"), f"Emisor: {v.get('Issuer')} | Vence: {v.get('Expires')} | Huella: {v.get('Thumbprint')}", v.get("Thumbprint")))
        elif key == "session_events":
            rows.append(make_row("event:"+k, name, "Evento "+str(v.get("Id")), f"{v.get('Time')} | Tipo de inicio: {v.get('Type') or '—'}", k))
        elif key == "physical_disks":
            rows.append(make_row("disk:"+k, name, v.get("Status"), f"Estado informado: {v.get('Operational')} | Capacidad: {v.get('Size')} bytes", [v.get("Status"),v.get("Operational")]))
    return Snapshot(tuple(rows), len(raw) <= MAX_ROWS, "Inventario limitado" if len(raw)>MAX_ROWS else "")

def services():
    rows=[]; complete=True
    for srv in psutil.win_service_iter():
        if len(rows) >= MAX_ROWS:
            complete=False; break
        try:
            v=srv.as_dict()
            rows.append(make_row(v["name"].casefold(), v["display_name"], v["status"],
                f"Servicio: {v['name']} | Inicio: {v['start_type']} | Cuenta: {v['username'] or '—'}",
                [v["binpath"],v["start_type"],v["username"],v["display_name"]]))
        except (psutil.Error, OSError, KeyError):
            complete=False
    return Snapshot(tuple(rows), complete, "" if complete else "Algunos servicios no fueron legibles")

def programs():
    import winreg as r
    key=r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
    rows=[]; complete=True
    specs=[(r.HKEY_CURRENT_USER,0,"Usuario"),(r.HKEY_LOCAL_MACHINE,r.KEY_WOW64_64KEY,"Equipo 64"),(r.HKEY_LOCAL_MACHINE,r.KEY_WOW64_32KEY,"Equipo 32")]
    for root, view, scope in specs:
        try:
            handle=r.OpenKey(root,key,0,r.KEY_READ|view)
        except FileNotFoundError:
            continue
        except OSError:
            complete=False; continue
        with handle:
            count=r.QueryInfoKey(handle)[0]
            for i in range(count):
                if len(rows)>=MAX_ROWS:
                    return Snapshot(tuple(rows),False,"Inventario limitado")
                try:
                    sub=r.EnumKey(handle,i)
                    with r.OpenKey(handle,sub,0,r.KEY_READ|view) as h:
                        def value(n):
                            try: return str(r.QueryValueEx(h,n)[0])
                            except FileNotFoundError: return ""
                        name=value("DisplayName")
                        if not name: continue
                        ver,pub,date=value("DisplayVersion"),value("Publisher"),value("InstallDate")
                        rows.append(make_row(scope+":"+sub.casefold(),name,ver or "Sin versión",
                                             f"{scope} | {pub or 'Editor no informado'} | Fecha: {date or '—'}",[name,ver,pub,date]))
                except OSError:
                    complete=False
            if r.QueryInfoKey(handle)[0]!=count:
                complete=False
    return Snapshot(tuple(rows),complete,"Cobertura parcial de registro" if not complete else "")

def proxy_dns():
    import winreg as r
    rows=[]; complete=True; notes=[]; covered=[]
    try:
        snap=from_ps("dns_proxy"); rows.extend(snap.rows); complete &= snap.complete
        if snap.complete: covered.append("dns:")
    except Exception:
        complete=False; notes.append("DNS no disponible")
    proxy_ok=True
    for root, scope, key in [
        (r.HKEY_CURRENT_USER,"Usuario",r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"),
        (r.HKEY_LOCAL_MACHINE,"Equipo (política)",r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"),
    ]:
        try:
            with r.OpenKey(root,key,0,r.KEY_READ) as h:
                values={}
                for field in ("ProxyEnable","ProxyServer","AutoConfigURL","AutoDetect","ProxySettingsPerUser"):
                    try: values[field]=r.QueryValueEx(h,field)[0]
                    except FileNotFoundError: values[field]=None
                # No mostrar URL de PAC o credenciales potenciales; la huella detecta cambios.
                detail=f"Manual: {values['ProxyEnable']} | Servidor configurado: {'Sí' if values['ProxyServer'] else 'No'} | PAC: {'Sí' if values['AutoConfigURL'] else 'No'} | Autodetección: {values['AutoDetect']}"
                rows.append(make_row("proxy:"+scope,scope,"Configuración proxy",detail,values))
        except FileNotFoundError:
            rows.append(make_row("proxy:"+scope,scope,"No configurado","Clave no presente"))
        except OSError:
            complete=False; proxy_ok=False; notes.append("Proxy no legible: "+scope)
    # WinHTTP guarda una representación binaria; detectar cambios sin
    # inferir su significado ni exponer la configuración de servidores.
    try:
        with r.OpenKey(r.HKEY_LOCAL_MACHINE,r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections",0,r.KEY_READ) as h:
            try: value=r.QueryValueEx(h,"WinHttpSettings")[0]
            except FileNotFoundError: value=None
        rows.append(make_row("proxy:winhttp","WinHTTP","Configuración local", "Configuración registrada" if value is not None else "Sin valor explícito", value.hex() if isinstance(value,bytes) else value))
    except FileNotFoundError:
        rows.append(make_row("proxy:winhttp","WinHTTP","No configurado","Clave no presente"))
    except OSError:
        complete=False; proxy_ok=False; notes.append("WinHTTP no legible")
    if proxy_ok: covered.append("proxy:")
    return Snapshot(tuple(rows),complete,"; ".join(notes),tuple(covered))

def hosts():
    import win32api
    path=Path(win32api.GetWindowsDirectory())/"System32"/"drivers"/"etc"/"hosts"
    try:
        with path.open("rb") as handle:
            data=handle.read(1024*1024+1)
        if len(data)>1024*1024:
            return Snapshot((),False,"Archivo supera el límite de lectura de 1 MiB")
    except FileNotFoundError:
        return Snapshot((make_row("hosts","hosts","No presente","Archivo no encontrado"),))
    count=sum(bool(line.split(b"#",1)[0].strip()) for line in data.splitlines())
    digest=hashlib.sha256(data).hexdigest()
    return Snapshot((make_row("hosts","hosts","Presente",f"Entradas no comentadas: {count} | SHA-256: {digest}",digest),))

def downloads_folder():
    import winreg as r
    try:
        with r.OpenKey(r.HKEY_CURRENT_USER,r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as h:
            value=r.QueryValueEx(h,"{374DE290-123F-4565-9164-39C4925E467B}")[0]
            return Path(os.path.expandvars(value))
    except FileNotFoundError:
        return Path.home()/"Downloads"

def fixed_local(path):
    import win32file
    import ntpath
    raw=str(path)
    drive, tail=ntpath.splitdrive(raw)
    if len(drive)!=2 or not tail.startswith("\\") or win32file.GetDriveType(drive+"\\")!=3:
        raise ValueError("Solo se admiten archivos en discos locales fijos")
    real=Path(path).resolve(strict=True)
    real_drive=real.drive
    if len(real_drive)!=2 or win32file.GetDriveType(real_drive+"\\")!=3:
        raise ValueError("Ruta resuelta fuera de un disco local fijo")
    return real

def fixed_file(path):
    original=Path(path)
    local=fixed_local(original)
    info=original.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or getattr(info,"st_file_attributes",0)&0x400 or not local.is_file():
        raise ValueError("No se confirmó un archivo regular local")
    return local

def downloads():
    folder=fixed_local(downloads_folder())
    rows=[]; complete=True
    with os.scandir(folder) as entries:
        for e in entries:
            if len(rows)>=MAX_ROWS:
                complete=False; break
            try:
                s=e.stat(follow_symlinks=False)
                if not stat.S_ISREG(s.st_mode) or getattr(s,"st_file_attributes",0)&0x400:
                    continue
                stamp=time.strftime("%Y-%m-%d %H:%M",time.localtime(s.st_mtime))
                rows.append(make_row(e.name.casefold(),e.name,"Archivo visible",f"{s.st_size:,} bytes | Modificado: {stamp}",[s.st_size,s.st_mtime_ns],e.path))
            except OSError:
                complete=False
    return Snapshot(tuple(rows),complete,"Lectura parcial; subcarpetas y enlaces excluidos" if not complete else "Subcarpetas y enlaces excluidos")

def sessions():
    rows=[]; complete=True; notes=[]; covered=[]
    try:
        import win32ts
        for session in win32ts.WTSEnumerateSessions(0):
            sid=session["SessionId"]
            name=win32ts.WTSQuerySessionInformation(0,sid,win32ts.WTSUserName)
            if not name: continue
            domain=win32ts.WTSQuerySessionInformation(0,sid,win32ts.WTSDomainName)
            state={0:"Activa",1:"Conectada",2:"Consulta de conexión",3:"Control remoto (estado WTS)",4:"Desconectada",5:"Inactiva",6:"Escucha",7:"Restablecer",8:"No disponible",9:"Inicializando"}.get(session.get("State"),str(session.get("State")))
            rows.append(make_row("session:"+str(sid),f"{domain}\\{name}",state,f"ID de sesión: {sid} | Estación: {session.get('WinStationName','—')}",[name,domain,state]))
        covered.append("session:")
    except Exception:
        complete=False; notes.append("Sesiones WTS incompletas")
        try:
            for u in psutil.users():
                rows.append(make_row("user:"+str(u.name)+":"+str(u.started),u.name,"Sesión observada",str(u.terminal or "—")))
        except Exception: pass
    try:
        result=from_ps("session_events"); rows.extend(result.rows); complete &= result.complete
        if result.complete: covered.append("event:")
    except Exception:
        complete=False; notes.append("Registro de seguridad no disponible (permisos/auditoría)")
    return Snapshot(tuple(rows),complete,"; ".join(notes) or "Máximo 200 eventos de las últimas 24 horas",tuple(covered))

def storage():
    import win32file
    rows=[]; complete=True; notes=[]; covered=[]
    for p in psutil.disk_partitions(all=False):
        try:
            if win32file.GetDriveType(p.mountpoint)!=3: continue
            u=psutil.disk_usage(p.mountpoint)
            state="Poco espacio" if u.free < 5*1024**3 or u.percent >= 95 else "Espacio disponible"
            rows.append(make_row("volume:"+p.mountpoint.casefold(),p.mountpoint,state,
              f"Libre: {u.free/1024**3:.1f} GiB / {u.total/1024**3:.1f} GiB | Uso: {u.percent:.1f}% | {p.fstype}",state))
        except OSError:
            complete=False; notes.append("Una unidad no fue legible")
    if complete: covered.append("volume:")
    try:
        snap=from_ps("physical_disks"); rows.extend(snap.rows); complete &= snap.complete
        if snap.complete: covered.append("disk:")
    except Exception:
        # El espacio sigue siendo útil; no afirmar estado físico.
        complete=False; notes.append("Salud física no disponible")
    return Snapshot(tuple(rows),complete,"; ".join(set(notes)),tuple(covered))

READERS = {"services":services,"tasks":lambda:from_ps("tasks"),"programs":programs,
           "dns_proxy":proxy_dns,"hosts":hosts,"shares":lambda:from_ps("shares"),
           "downloads":downloads,"certificates":lambda:from_ps("certificates"),"sessions":sessions,"storage":storage}

def collect(source):
    if os.name!="nt":
        return Snapshot((),False,"Disponible en Windows")
    try:
        result=READERS[source]()
        if len({r.key for r in result.rows})!=len(result.rows):
            return Snapshot((),False,"Identidades duplicadas; lectura no confirmada")
        return result
    except Exception as exc:
        return Snapshot((),False,f"Consulta no confirmada ({type(exc).__name__}); comprueba permisos.")
