"""Reglas de salida específicas, manuales y reversibles en el Firewall de Windows."""
import base64
import hashlib
import ipaddress
import json
import ntpath
import os
from pathlib import Path
import re
import subprocess
import sys

GROUP = "Aegis - Bloqueos manuales"
PREFIX = "Aegis-Block-"
NAME_PATTERN = re.compile(r"Aegis-Block-[0-9a-f]{32}")
PROTECTED_NAMES = {
    "system", "svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "wininit.exe",
    "winlogon.exe", "smss.exe", "msmpeng.exe", "mpcmdrun.exe", "nissrv.exe",
    "securityhealthservice.exe", "securityhealthsystray.exe", "mssense.exe",
    "senseir.exe", "python.exe", "pythonw.exe", "powershell.exe", "pwsh.exe",
    "aegis.exe", "atlas.exe",
}
PROTECTED_WORDS = ("antivirus", "windows defender", "microsoft defender", "securityhealth",
                   "malwarebytes", "bitdefender", "kaspersky", "eset", "norton",
                   "mcafee", "avast", "avg antivirus", "crowdstrike", "sentinelone")

class FirewallError(Exception):
    pass

def normalize_ip(value):
    if not isinstance(value, str):
        raise FirewallError("Solo se admite una IP pública individual.")
    try:
        ip = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        raise FirewallError("Solo se admite una IP pública individual.") from None
    if not ip.is_global or ip.is_multicast or ip.is_reserved or "%" in value:
        raise FirewallError("No se pueden bloquear direcciones locales, reservadas o privadas desde aquí.")
    return str(ip)

def normalize_app(value, system_root=None, current_executable=None):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z]:\\[^\r\n\x00:*?<>|\"%/]+\.exe", value, re.I):
        raise FirewallError("Selecciona un ejecutable local con ruta completa.")
    path = ntpath.normpath(value)
    if path != value and ntpath.normcase(path) != ntpath.normcase(value):
        raise FirewallError("Ruta de aplicación no válida.")
    folded = ntpath.normcase(path)
    windows = ntpath.normcase(ntpath.normpath(system_root or os.getenv("SystemRoot", r"C:\Windows")))
    own = ntpath.normcase(ntpath.normpath(current_executable or sys.executable))
    if (folded == windows or folded.startswith(windows + "\\") or folded == own
            or ntpath.basename(folded) in PROTECTED_NAMES or ntpath.basename(folded).startswith("python")
            or any(word in folded for word in PROTECTED_WORDS)):
        raise FirewallError("Aegis no bloquea componentes de Windows, protección conocida ni sus propios ejecutables.")
    return path

def rule_name(kind, target):
    if kind not in ("ip", "app"):
        raise FirewallError("Tipo de bloqueo no admitido.")
    return PREFIX + hashlib.sha256((kind + ":" + target.casefold()).encode("utf-8")).hexdigest()[:32]

# Los datos de entrada viajan por variables de entorno. Ningún texto de usuario
# se concatena al script ni se interpreta como código PowerShell.
SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$group = 'Aegis - Bloqueos manuales'
$prefix = '^Aegis-Block-[0-9a-f]{32}$'
$marker = '^Aegis/manual/v1/(ip|app)$'
$op = $env:AEGIS_FW_OP
$name = $env:AEGIS_FW_NAME
$kind = $env:AEGIS_FW_KIND
$target = $env:AEGIS_FW_TARGET
$changed = $false
function Get-Owned {
    @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object {
        $_.Group -ceq $group -and $_.Name -cmatch $prefix -and $_.Description -cmatch $marker
    })
}
function Get-Snapshot {
    $owned = @(Get-Owned)
    $activeKnown = $true
    try {
        $active = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {
            $_.Group -ceq $group -and $_.Name -cmatch $prefix -and $_.Description -cmatch $marker -and
            $_.Direction -eq 'Outbound' -and $_.Action -eq 'Block' -and $_.Enabled -eq 'True'
        })
    } catch { $activeKnown = $false; $active = @() }
    $profilesKnown = $true
    try {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {$_.Enabled -eq 'False'} | ForEach-Object {[string]$_.Name})
    } catch { $profilesKnown = $false; $profiles = @() }
    $items = @(
        foreach ($rule in $owned) {
            $type = if ($rule.Description -ceq 'Aegis/manual/v1/ip') {'ip'} else {'app'}
            $value = 'No disponible'
            try {
                if ($type -eq 'ip') {
                    $filter = $rule | Get-NetFirewallAddressFilter -ErrorAction Stop
                    $value = @($filter.RemoteAddress) -join ', '
                } else {
                    $filter = $rule | Get-NetFirewallApplicationFilter -ErrorAction Stop
                    $value = [string]$filter.Program
                }
            } catch {}
            [pscustomobject]@{
                Name = [string]$rule.Name
                Kind = $type
                Target = $value
                Enabled = ($rule.Enabled -eq 'True')
                Expected = ($rule.Direction -eq 'Outbound' -and $rule.Action -eq 'Block')
                Active = ($activeKnown -and ($active.Name -contains $rule.Name))
            }
        }
    )
    return @{Rules=$items; ActiveKnown=$activeKnown; ProfilesKnown=$profilesKnown; DisabledProfiles=$profiles}
}
try {
    if ($op -eq 'add') {
        if ($name -cnotmatch $prefix -or $kind -notin @('ip','app') -or -not $target) {throw 'Invalid input'}
        $existing = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object {$_.Name -ceq $name})
        if ($existing.Count -gt 0) {
            if ($existing.Count -ne 1 -or $existing[0].Group -cne $group -or
                $existing[0].Description -cne ('Aegis/manual/v1/' + $kind)) {throw 'Name conflict'}
        } else {
            $params = @{
                Name=$name; DisplayName=('Aegis - Bloqueo ' + $kind + ' ' + $name.Substring(12,8))
                Group=$group; Description=('Aegis/manual/v1/' + $kind)
                Direction='Outbound'; Action='Block'; Enabled='True'
                Profile='Any'; PolicyStore='PersistentStore'; ErrorAction='Stop'
            }
            if ($kind -eq 'ip') {$params.RemoteAddress=$target} else {$params.Program=$target}
            New-NetFirewallRule @params | Out-Null
            $changed = $true
        }
    } elseif ($op -eq 'remove') {
        if ($name -cnotmatch $prefix) {throw 'Invalid rule name'}
        $ownedRule = @(Get-Owned | Where-Object {$_.Name -ceq $name})
        if ($ownedRule.Count -ne 1) {throw 'Rule not owned or no longer exists'}
        $ownedRule[0] | Remove-NetFirewallRule -Confirm:$false -ErrorAction Stop
        $changed = $true
    } elseif ($op -ne 'list') {throw 'Invalid operation'}
    $snapshot = Get-Snapshot
    if ($op -eq 'add' -and -not (@($snapshot.Rules.Name) -contains $name)) {throw 'Could not confirm rule'}
    if ($op -eq 'remove' -and (@($snapshot.Rules.Name) -contains $name)) {throw 'Rule still present'}
    @{Ok=$true; Changed=$changed; Snapshot=$snapshot} | ConvertTo-Json -Depth 6 -Compress
} catch {
    $code = [int]$_.Exception.HResult
    @{Ok=$false; ErrorCode=$code; Changed=$changed} | ConvertTo-Json -Compress
}
"""

def run_powershell(op, name="", kind="", target=""):
    if os.name != "nt":
        raise FirewallError("El firewall de Windows no está disponible en este equipo.")
    try:
        import win32api
        root = Path(win32api.GetWindowsDirectory())
    except Exception:
        raise FirewallError("No se pudo localizar la carpeta de Windows.") from None
    executable = root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not executable.is_file():
        raise FirewallError("No se encontró PowerShell de Windows.")
    env = os.environ.copy()
    env.update(AEGIS_FW_OP=op, AEGIS_FW_NAME=name, AEGIS_FW_KIND=kind, AEGIS_FW_TARGET=target)
    encoded = base64.b64encode(SCRIPT.encode("utf-16-le")).decode("ascii")
    try:
        result = subprocess.run([str(executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                                env=env, shell=False, capture_output=True, timeout=30,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if result.returncode != 0:
            raise FirewallError("Windows no confirmó la operación. Actualiza la lista y verifica los permisos.")
        data = json.loads(result.stdout.decode("utf-8-sig"))
    except subprocess.TimeoutExpired:
        raise FirewallError("Windows no respondió a tiempo. Actualiza la lista antes de repetir la operación.") from None
    except (OSError, ValueError):
        raise FirewallError("No se pudo consultar el firewall. Comprueba permisos de administrador.") from None
    if not isinstance(data, dict) or data.get("Ok") is not True:
        code = data.get("ErrorCode") if isinstance(data, dict) else None
        suffix = f" (código {code})" if type(code) is int else ""
        raise FirewallError("Windows no confirmó la operación" + suffix + ". Actualiza la lista y comprueba los permisos.")
    return data

class FirewallControl:
    def __init__(self, transport=run_powershell, file_exists=None):
        self.transport = transport
        self.file_exists = file_exists or (lambda p: Path(p).is_file())

    def list(self):
        return self.transport("list")

    def add_ip(self, value):
        target = normalize_ip(value)
        return self.transport("add", rule_name("ip", target), "ip", target)

    def add_app(self, value):
        target = normalize_app(value)
        if not self.file_exists(target):
            raise FirewallError("El ejecutable ya no está disponible.")
        if os.name == "nt":
            # Comprobar también la ruta resuelta para evitar enlaces a componentes protegidos.
            try:
                import win32api
                root = win32api.GetWindowsDirectory()
                resolved = str(Path(target).resolve(strict=True))
            except (OSError, ImportError):
                raise FirewallError("No se pudo verificar la ruta del ejecutable.") from None
            target = normalize_app(resolved, system_root=root)
        return self.transport("add", rule_name("app", target), "app", target)

    def remove(self, name):
        if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name):
            raise FirewallError("Aegis solo elimina sus propias reglas identificadas.")
        return self.transport("remove", name)
