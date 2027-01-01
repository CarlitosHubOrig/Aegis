"""Inventario de arranque de solo lectura. Nunca ejecuta comandos registrados."""
import hashlib
import json
import ntpath
import os
from pathlib import Path
import re
from dataclasses import dataclass

RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_ONCE = RUN + "Once"
SOURCES = ("Usuario / Run", "Usuario / RunOnce", "Equipo / Run (64 bits)",
           "Equipo / RunOnce (64 bits)", "Equipo / Run (32 bits)",
           "Equipo / RunOnce (32 bits)", "Carpeta de inicio personal",
           "Carpeta de inicio común")

@dataclass(frozen=True)
class Entry:
    source: str
    name: str
    path: str
    fingerprint: str
    once: bool = False

    @property
    def key(self):
        return self.name.casefold()

def fingerprint(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, sort_keys=True).encode()).hexdigest()

def executable_path(command, expand=lambda s: s):
    """No adivina rutas relativas ni comandos sin comillas con espacios."""
    if not isinstance(command, str):
        return ""
    command = expand(command).strip()
    pattern = r'^"([a-zA-Z]:\\[^"\r\n]+\.exe)"(?:\s|$)' if command.startswith('"') else r'^([a-zA-Z]:\\[^\s"\r\n]+\.exe)(?:\s|$)'
    match = re.match(pattern, command, re.I)
    if not match:
        return ""
    path = match.group(1)
    if any(c in path[2:] for c in '<>|*?:%/\x00'):
        return ""
    if ntpath.normpath(path) != path:
        return ""
    return path

def local_executable(path):
    """Comprueba al solicitar análisis, no durante el inventario."""
    if os.name != "nt" or not path or executable_path('"' + path + '"') != path:
        raise ValueError("No se identificó un ejecutable local inequívoco.")
    import win32file
    if win32file.GetDriveType(ntpath.splitdrive(path)[0] + "\\") != 3:
        raise ValueError("El análisis solo admite ejecutables de discos locales fijos.")
    resolved = str(Path(path).resolve(strict=True))
    if executable_path('"' + resolved + '"') != resolved or win32file.GetDriveType(ntpath.splitdrive(resolved)[0] + "\\") != 3:
        raise ValueError("La ruta resuelta no es un ejecutable local.")
    if not Path(resolved).is_file():
        raise ValueError("El ejecutable no está disponible.")
    return resolved

def read_registry(reg, root, key, view, source, expand=os.path.expandvars):
    rows = []
    try:
        handle = reg.OpenKey(root, key, 0, reg.KEY_QUERY_VALUE | view)
    except FileNotFoundError:
        return []
    with handle:
        before = reg.QueryInfoKey(handle)
        for index in range(before[1]):
            name, value, kind = reg.EnumValue(handle, index)
            path = executable_path(value, expand if kind == reg.REG_EXPAND_SZ else lambda s: s)
            if kind not in (reg.REG_SZ, reg.REG_EXPAND_SZ):
                path = ""
            # Solo se conserva la huella de los argumentos, no su texto.
            serial = value.hex() if isinstance(value, bytes) else value
            rows.append(Entry(source, name, path, fingerprint([kind, serial]), key == RUN_ONCE))
        if reg.QueryInfoKey(handle) != before:
            raise OSError("La clave cambió durante la consulta")
    return rows

def read_folder(csidl, source):
    import win32file
    from win32com.shell import shell
    folder = shell.SHGetFolderPath(0, csidl, 0, 0)
    if not re.fullmatch(r"[a-zA-Z]:\\.*", folder) or win32file.GetDriveType(ntpath.splitdrive(folder)[0] + "\\") != 3:
        raise OSError("Carpeta no local")
    resolved = str(Path(folder).resolve(strict=True))
    if not re.fullmatch(r"[a-zA-Z]:\\.*", resolved) or win32file.GetDriveType(ntpath.splitdrive(resolved)[0] + "\\") != 3:
        raise OSError("Carpeta no local")
    rows = []
    with os.scandir(resolved) as files:
        for file in files:
            if file.name.casefold() == "desktop.ini" or file.is_dir(follow_symlinks=False):
                continue
            stat = file.stat(follow_symlinks=False)
            # Los accesos directos se inventarían sin abrirlos ni resolverlos.
            path = file.path if file.name.lower().endswith(".exe") and not file.is_symlink() else ""
            rows.append(Entry(source, file.name, path, fingerprint([stat.st_size, stat.st_mtime_ns])))
    return rows

def collect():
    import winreg
    import win32api
    sources = {}
    errors = {}
    # En Windows de 64 bits Run de HKCU es compartida entre vistas.
    arch = win32api.GetNativeSystemInfo()[0]
    machine_views = [(winreg.KEY_WOW64_64KEY, "64")] if arch in (6, 9, 12) else []
    machine_views.append((winreg.KEY_WOW64_32KEY, "32"))
    specs = [(winreg.HKEY_CURRENT_USER, 0, "Usuario", "")]
    specs += [(winreg.HKEY_LOCAL_MACHINE, view, "Equipo", f" ({bits} bits)") for view, bits in machine_views]
    for root, view, scope, suffix in specs:
        for key, name in ((RUN, "Run"), (RUN_ONCE, "RunOnce")):
            source = f"{scope} / {name}{suffix}"
            try:
                sources[source] = read_registry(winreg, root, key, view, source)
            except Exception:
                errors[source] = "No se pudo consultar"
    for csidl, source in ((7, SOURCES[6]), (24, SOURCES[7])):
        try:
            sources[source] = read_folder(csidl, source)
        except Exception:
            errors[source] = "No se pudo consultar"
    return sources, errors

class StartupBaseline:
    """No confunde una fuente inaccesible con la eliminación de sus entradas."""
    def __init__(self):
        self.previous = {}
        self.changed = set()

    def update(self, sources):
        events = []
        for source, rows in sources.items():
            current = {entry.key: entry for entry in rows}
            previous = self.previous.get(source)
            if previous is not None:
                for key, entry in current.items():
                    old = previous.get(key)
                    if old is None or old.fingerprint != entry.fingerprint:
                        action = "Nueva entrada de inicio" if old is None else "Entrada de inicio modificada"
                        events.append((entry, action))
                        if not entry.once:
                            self.changed.add((source, key))
                for key in previous.keys() - current.keys():
                    self.changed.discard((source, key))
                    events.append((previous[key], "Entrada de inicio retirada"))
            self.previous[source] = current
        return events
