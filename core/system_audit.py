"""Auditoría local de configuración. Solo consultas; sin acciones de remediación."""
import base64
import json
import os
import subprocess
from pathlib import Path
from dataclasses import dataclass

@dataclass(frozen=True)
class AuditResult:
    key: str
    state: str
    summary: str
    detail: str

# Títulos y acciones fijas, nunca controlados por la salida de PowerShell.
CHECKS = {
    "updates": ("Actualizaciones de Windows", "Abre Windows Update y comprueba las actualizaciones. Instala las recomendadas por Windows.", "windowsupdate"),
    "uac": ("Control de cuentas (UAC)", "Busca «Cambiar configuración de Control de cuentas de usuario» en Inicio. Conserva las notificaciones recomendadas; no reduzcas la protección.", "uac"),
    "rdp": ("Escritorio remoto", "Si no utilizas Escritorio remoto, revisa su configuración. Si es un equipo administrado, consulta a tu administrador.", "remotedesktop"),
    "smb": ("Protocolo antiguo SMBv1", "Si SMBv1 está habilitado, revisa su necesidad en Características de Windows. Consulta antes si dependes de equipos antiguos; no desactives SMBv2/3.", "features"),
    "bitlocker": ("Cifrado de discos", "Consulta Cifrado del dispositivo o BitLocker. Antes de cambiar el cifrado, asegúrate de tener copia de tus archivos y de la clave de recuperación en un lugar seguro.", "bitlocker"),
    "shares": ("Carpetas compartidas", "Revisa las carpetas compartidas que reconoces y sus permisos. No elimines recursos del sistema ni compartas archivos privados sin necesidad.", "sharing"),
    "secureboot": ("Arranque seguro", "Consulta Información del sistema. No cambies opciones de BIOS/UEFI sin confirmar compatibilidad y conservar la clave de recuperación de BitLocker.", "msinfo"),
}

# No concatenar texto de entrada en comandos. Los scripts son constantes.
SCRIPTS = {
    "uac": r"""
$p = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
@{LUA=$p.EnableLUA; Admin=$p.ConsentPromptBehaviorAdmin; Desktop=$p.PromptOnSecureDesktop}
""",
    "rdp": r"""
try {
  $v = @(Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TerminalServiceSetting -OperationTimeoutSec 8)
  if ($v.Count -ne 1 -or $null -eq $v[0].AllowTSConnections) {throw 'No data'}
  @{Allow=$v[0].AllowTSConnections; Source='CIM'}
} catch {
  $local=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
  $policyPath='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
  $policy=$null
  if (Test-Path -LiteralPath $policyPath) {
    $policy=(Get-ItemProperty -LiteralPath $policyPath).fDenyTSConnections
  }
  @{Local=$local.fDenyTSConnections; Policy=$policy; Source='Registry'}
}
""",
    "smb": r"""
$r=@{ServerConfig=$null; Client=$null; Server=$null; Parent=$null}
try {$r.ServerConfig=(Get-SmbServerConfiguration).EnableSMB1Protocol} catch {}
try {$r.Parent=[string](Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State} catch {}
try {$r.Client=[string](Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol-Client).State} catch {}
try {$r.Server=[string](Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol-Server).State} catch {}
$r
""",
    "bitlocker": r"""
$fixed=@(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -OperationTimeoutSec 8 | ForEach-Object {[string]$_.DeviceID})
$vols=@(Get-BitLockerVolume | ForEach-Object {
    @{Drive=[string]$_.MountPoint; Protection=[string]$_.ProtectionStatus; Volume=[string]$_.VolumeStatus}
})
@{Drives=$fixed; Volumes=$vols}
""",
    "shares": r"""
try {
  $shares=@(Get-SmbShare -IncludeHidden | ForEach-Object {
      @{Name=[string]$_.Name; Path=$_.Path; Special=$_.Special}
  })
  # IPC/impresoras pueden no tener ruta; los especiales se filtran.
  $shares=@($shares | ForEach-Object {
      if ($null -eq $_.Path -and $_.Special -eq $true) {$_.Path=''}
      $_
  })
} catch {
  $shares=@(Get-CimInstance -ClassName Win32_Share -OperationTimeoutSec 8 | ForEach-Object {
    if ($null -eq $_.Type) {throw 'No data'}
    if ($_.Type -eq 0 -or $_.Type -eq 2147483648) {
        if ($null -eq $_.Path) {throw 'No data'}
        @{Name=[string]$_.Name; Path=[string]$_.Path; Special=($_.Type -eq 2147483648)}
    }
  })
}
@{Shares=$shares}
""",
    "secureboot": r"""
@{Enabled=(Confirm-SecureBootUEFI)}
""",
    "updates": r"""
$session=New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID='Aegis Security Audit'
$searcher=$session.CreateUpdateSearcher()
$searcher.CanAutomaticallyUpgradeService=$false
$searcher.Online=($env:AEGIS_AUDIT_ONLINE -eq '1')
$result=$searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$security=0
$critical=0
foreach ($u in $result.Updates) {
    $cats=@($u.Categories | ForEach-Object {[string]$_.CategoryID})
    if ($cats -contains '0fa1201d-4330-4fa8-8ae9-b877473b6441') {$security++}
    if ($cats -contains 'e6cf1350-c01b-414d-a61f-263d14d133b4') {$critical++}
}
@{Code=[int]$result.ResultCode; Count=[int]$result.Updates.Count; Security=$security; Critical=$critical}
""",
}

def run_query(key, online=False):
    if os.name != "nt" or key not in SCRIPTS:
        raise OSError("Consulta no disponible")
    import win32api
    exe = Path(win32api.GetWindowsDirectory()) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not exe.is_file():
        raise OSError("PowerShell no disponible")
    script = ("[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)\n"
              "$ErrorActionPreference='Stop'\n$ProgressPreference='SilentlyContinue'\n"
              "$WarningPreference='SilentlyContinue'\n"
              "try { $data = & {\n" + SCRIPTS[key] + "\n}; "
              "@{Ok=$true; Data=$data} | ConvertTo-Json -Depth 6 -Compress } "
              "catch { @{Ok=$false} | ConvertTo-Json -Compress }")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    env = os.environ.copy()
    env["AEGIS_AUDIT_ONLINE"] = "1" if key == "updates" and online else "0"
    result = subprocess.run([str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                            shell=False, env=env, capture_output=True, timeout=120 if key == "updates" else 40,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode:
        raise OSError("Windows no confirmó la consulta")
    response = json.loads(result.stdout.decode("utf-8-sig"))
    if not isinstance(response, dict) or response.get("Ok") is not True or not isinstance(response.get("Data"), dict):
        raise ValueError("Datos no confirmados")
    return response["Data"]

def make(key, state, summary, detail=""):
    return AuditResult(key, state, summary, detail or summary)

def unknown(key, detail="Windows no confirmó esta comprobación. Puede requerir permisos de administrador o no estar disponible en esta edición."):
    return make(key, "Sin datos", "No se pudo confirmar", detail)

def number(value):
    return value if type(value) is int else None

def evaluate(key, data, online=False):
    if not isinstance(data, dict):
        return unknown(key)
    if key == "updates":
        total, sec, crit, code = [number(data.get(k)) for k in ("Count", "Security", "Critical", "Code")]
        if code != 2 or any(v is None or v < 0 for v in (total, sec, crit)) or sec > total or crit > total:
            return unknown(key, "Windows Update no devolvió una búsqueda completa y válida.")
        mode = "Consulta en línea al servicio configurado" if online else "Consulta local de metadatos disponibles; pueden estar desactualizados"
        detail = f"{mode}.\nActualizaciones de software no instaladas y no ocultas: {total}.\nClasificadas como seguridad: {sec}; como críticas: {crit}. Las clasificaciones pueden solaparse."
        if total:
            return make(key, "Revisar", f"{total} pendientes" + ("" if online else " en caché"), detail)
        if not online:
            return unknown(key, detail + "\nUna caché vacía no confirma que el equipo esté actualizado.")
        return make(key, "Correcto", "Sin pendientes detectadas", detail + "\nNo garantiza que el equipo tenga todas las correcciones de seguridad.")
    if key == "uac":
        lua, admin, desktop = [number(data.get(k)) for k in ("LUA", "Admin", "Desktop")]
        if lua == 0:
            return make(key, "Revisar", "UAC deshabilitado", "Windows indica que el modo de aprobación de administrador está desactivado.")
        if lua == 1 and (admin == 0 or desktop == 0):
            return make(key, "Revisar", "Notificaciones reducidas", "La configuración permite elevar sin aviso o no usa escritorio seguro. Revisa la configuración de UAC.")
        if lua == 1 and admin in (1, 2, 3, 4, 5) and desktop == 1:
            return make(key, "Correcto", "UAC y escritorio seguro configurados", "La configuración consultada indica peticiones de elevación y escritorio seguro; no verifica cada cuenta individual.")
        return unknown(key)
    if key == "rdp":
        if data.get("Source") == "CIM":
            allow = number(data.get("Allow"))
            if allow == 0:
                return make(key, "Correcto", "No admite nuevas conexiones", "Windows informa que no se permiten nuevas conexiones de Escritorio remoto. No evalúa otros programas de acceso remoto.")
            if allow == 1:
                return make(key, "Revisar", "Permite conexiones remotas", "Windows permite nuevas conexiones de Escritorio remoto. No demuestra exposición a internet ni una sesión activa.")
        elif data.get("Source") == "Registry":
            local, policy = number(data.get("Local")), number(data.get("Policy"))
            if local == 0 or policy == 0:
                return make(key, "Revisar", "Configuración permite acceso remoto", "Una configuración consultada permite Escritorio remoto; no se confirmó el estado efectivo ni la exposición.")
            if local == 1 and (data.get("Policy") is None or policy == 1):
                return make(key, "Correcto", "Configurado para denegar", "Configuración del registro consultada; no se confirmó con el proveedor de Escritorio remoto. No evalúa otras herramientas de acceso.")
        return unknown(key)
    if key == "smb":
        config = data.get("ServerConfig")
        feature = [data.get(k) for k in ("Parent", "Client", "Server")]
        off = {"Disabled", "DisabledWithPayloadRemoved"}
        detail = "Se consultan características SMBv1 y configuración de su servidor. No se evalúa exposición externa."
        if config is True or any(v in ("Enabled", "EnablePending", "DisablePending") for v in feature):
            return make(key, "Revisar", "SMBv1 habilitado o pendiente", detail + " Comprueba si se necesita este protocolo antiguo.")
        if config is False and (feature[0] in off or (feature[1] in off and feature[2] in off)):
            return make(key, "Correcto", "SMBv1 deshabilitado", detail)
        return unknown(key, detail + " No se pudo confirmar cliente y servidor. Algunas consultas requieren administración.")
    if key == "bitlocker":
        drives, volumes = data.get("Drives"), data.get("Volumes")
        if not isinstance(drives, list) or not drives or not all(isinstance(v, str) and len(v)==2 and v[0].isalpha() and v[1]==":" for v in drives) or not isinstance(volumes, list):
            return unknown(key)
        by_drive = {v.get("Drive", "").upper():v for v in volumes if isinstance(v, dict) and isinstance(v.get("Drive"), str)}
        lines, issues, missing = [], 0, 0
        for drive in sorted(set(d.upper() for d in drives)):
            v = by_drive.get(drive, {})
            p, status = v.get("Protection"), v.get("Volume")
            if p == "On" and status == "FullyEncrypted":
                lines.append(f"{drive} Protección activa; cifrado completo")
            elif p == "Off" or status in ("FullyDecrypted","EncryptionInProgress","DecryptionInProgress","EncryptionPaused","DecryptionPaused"):
                issues += 1
                lines.append(f"{drive} Protección desactivada o cifrado incompleto")
            else:
                missing += 1
                lines.append(f"{drive} Estado no confirmado")
        detail = "Unidades fijas con letra de unidad (solo BitLocker/cifrado compatible):\n" + "\n".join(lines) + "\nNo se consultan claves de recuperación."
        if issues:
            return make(key, "Revisar", f"{issues} unidad(es) para revisar", detail)
        if missing:
            return unknown(key, detail)
        return make(key, "Correcto", "Protección activa en unidades consultadas", detail)
    if key == "shares":
        rows = data.get("Shares")
        if not isinstance(rows, list) or any(not isinstance(r, dict) or type(r.get("Special")) is not bool or not isinstance(r.get("Path"), str) or not isinstance(r.get("Name"), str) for r in rows):
            return unknown(key)
        ordinary = [r for r in rows if r["Path"] and r["Special"] is False]
        if ordinary:
            detail = "Recursos de archivos SMB no administrativos:\n" + "\n".join(f'{r["Name"]}: {r["Path"]}' for r in ordinary[:50])
            if len(ordinary)>50:
                detail += "\nSe muestran los primeros 50."
            return make(key, "Revisar", f"{len(ordinary)} carpeta(s) compartida(s)", detail + "\nCompartir no implica una amenaza. No se evaluaron permisos ni accesibilidad desde internet.")
        return make(key, "Correcto", "Sin carpetas SMB no administrativas", "No se observaron recursos SMB de archivos no administrativos en esta consulta; no se evalúan otros mecanismos de uso compartido.")
    if key == "secureboot":
        if data.get("Enabled") is True:
            return make(key, "Correcto", "Arranque seguro activo", "UEFI informa que Secure Boot está habilitado.")
        if data.get("Enabled") is False:
            return make(key, "Revisar", "Arranque seguro desactivado", "UEFI informa que Secure Boot está deshabilitado. No cambies el firmware sin revisar compatibilidad.")
        return unknown(key)
    raise ValueError("Comprobación desconocida")

def scan_one(key, online=False, query=run_query):
    try:
        return evaluate(key, query(key, online), online)
    except subprocess.TimeoutExpired:
        return unknown(key, "La consulta excedió el tiempo de espera. No se ha confirmado el resultado.")
    except Exception:
        return unknown(key)
