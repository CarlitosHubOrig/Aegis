"""Control reversible, limitado al valor elegido de HKCU Run.

No escribe StartupApproved ni crea entradas nuevas arbitrarias. La única
escritura de un valor es restaurar una copia previamente guardada por Aegis.
"""
from contextlib import contextmanager, closing
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sqlite3
import ntpath
from core.startup_monitor import Entry, RUN, SOURCES, fingerprint, executable_path, local_executable
from core.firewall_control import normalize_app, PROTECTED_NAMES, PROTECTED_WORDS, FirewallError

USER_RUN = SOURCES[0]
BACKUP_SOURCE = "Aegis / Copia de inicio"
ENTROPY = b"Aegis.StartupRecovery.v1"
PROTECTION = PROTECTED_WORDS + ("security", "defender", "antimalware", "firewall", "endpoint", "edr", "sophos", "safetydetective",
    "windows security", "securityhealth", "microsoft corporation", "driver", "credential", "authenticator", "bitlocker")
INTERPRETERS = {"cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe", "reg.exe", "schtasks.exe",
    "bash.exe", "wsl.exe", "node.exe", "java.exe", "javaw.exe", "perl.exe", "ruby.exe", "powershell_ise.exe"}

class StartupControlError(Exception):
    pass

def name_path_allowed(name, path):
    if not isinstance(name, str) or not name.strip() or len(name) > 260 or "\x00" in name or not path:
        return False
    combined = (name + " " + path).casefold()
    if any(w in combined for w in PROTECTION):
        return False
    if ntpath.basename(path).casefold() in INTERPRETERS | PROTECTED_NAMES:
        return False
    try:
        normalize_app(path)
    except FirewallError:
        return False
    return True

def eligible(entry):
    return bool(entry and entry.source == USER_RUN and not entry.once and name_path_allowed(entry.name, entry.path))

def validate_live(name, path):
    if not name_path_allowed(name, path):
        raise StartupControlError("Esta entrada no admite el control directo de Aegis.")
    try:
        resolved = local_executable(path)
        import win32api
        normalize_app(resolved, system_root=win32api.GetWindowsDirectory())
        if not name_path_allowed(name, resolved):
            raise ValueError()
    except Exception:
        raise StartupControlError("No se pudo verificar un ejecutable local no protegido.") from None
    return resolved

@dataclass(frozen=True)
class Recovery:
    entry: Entry
    status: str  # missing, conflict, present, unknown

class WindowsRegistry:
    @contextmanager
    def access(self, write=False):
        import winreg
        rights = winreg.KEY_QUERY_VALUE | (winreg.KEY_SET_VALUE if write else 0)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN, 0, rights) as key:
            yield key

    def get(self, key, name):
        import winreg
        try:
            return winreg.QueryValueEx(key, name)
        except FileNotFoundError:
            return None

    def delete(self, key, name):
        import winreg
        winreg.DeleteValue(key, name)
        winreg.FlushKey(key)

    def restore(self, key, name, value, kind):
        import winreg
        winreg.SetValueEx(key, name, 0, kind, value)
        winreg.FlushKey(key)

def protect(raw):
    import win32crypt
    return win32crypt.CryptProtectData(raw, "Aegis startup recovery", ENTROPY, None, None, 1)

def unprotect(raw):
    import win32crypt
    return win32crypt.CryptUnprotectData(raw, ENTROPY, None, None, 1)[1]

@contextmanager
def windows_lock():
    import win32event
    import win32api
    mutex = win32event.CreateMutex(None, False, r"Local\AegisStartupRecoveryV1")
    acquired = False
    try:
        acquired = win32event.WaitForSingleObject(mutex, 5000) in (0, 128)
        if not acquired:
            raise StartupControlError("Hay otra operación de arranque en curso.")
        yield
    finally:
        if acquired:
            win32event.ReleaseMutex(mutex)
        win32api.CloseHandle(mutex)

def db_path():
    return Path(os.environ["LOCALAPPDATA"]) / "Atlas" / "startup_recovery.db"

def payload(name, current):
    value, kind = current
    # Solo valores string, sin comandos relativos o ambiguos.
    if kind not in (1, 2) or not isinstance(value, str):
        raise StartupControlError("Tipo de entrada no compatible.")
    path = executable_path(value, os.path.expandvars if kind == 2 else lambda s: s)
    if not name_path_allowed(name, path):
        raise StartupControlError("Entrada no compatible o protegida.")
    return {"name": name, "value": value, "kind": kind, "path": path}

def backup_entry(data):
    return Entry(BACKUP_SOURCE, data["name"], data["path"], fingerprint([data["kind"], data["value"]]))

class StartupControl:
    def __init__(self, path=None, registry=None, seal=protect, unseal=unprotect,
                 lock=windows_lock, validate=validate_live):
        self.path = Path(path) if path is not None else None
        self.registry = registry or WindowsRegistry()
        self.seal, self.unseal, self.lock, self.validate = seal, unseal, lock, validate

    @contextmanager
    def database(self):
        path = self.path or db_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path, timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS recovery (id TEXT PRIMARY KEY, data BLOB NOT NULL)")
            db.commit()
            yield db

    def read_data(self, identity, raw):
        data = json.loads(self.unseal(raw).decode("utf-8"))
        if not isinstance(data, dict) or data.get("name", "").casefold() != identity:
            raise StartupControlError("La copia guardada no coincide con la entrada.")
        rebuilt = payload(data["name"], (data["value"], data["kind"]))
        if rebuilt != data:
            raise StartupControlError("La ruta de la copia de recuperación cambió.")
        return data

    def list(self):
        with self.lock(), self.database() as db:
            backups = []
            for identity, raw in db.execute("SELECT id, data FROM recovery"):
                data = self.read_data(identity, raw)
                try:
                    with self.registry.access() as handle:
                        actual = self.registry.get(handle, data["name"])
                    state = "missing" if actual is None else "present" if actual == (data["value"], data["kind"]) else "conflict"
                except Exception:
                    state = "unknown"
                backups.append(Recovery(backup_entry(data), state))
            return backups

    def disable(self, entry):
        if not eligible(entry):
            raise StartupControlError("Solo se pueden deshabilitar entradas compatibles de tu cuenta.")
        with self.lock(), self.database() as db, self.registry.access(write=True) as handle:
            current = self.registry.get(handle, entry.name)
            if current is None:
                raise StartupControlError("La entrada ya no existe. Actualiza la lista.")
            data = payload(entry.name, current)
            if fingerprint([data["kind"], data["value"]]) != entry.fingerprint or data["path"] != entry.path:
                raise StartupControlError("La entrada cambió. Actualiza la lista antes de continuar.")
            self.validate(entry.name, data["path"])
            existing = db.execute("SELECT data FROM recovery WHERE id=?", (entry.key,)).fetchone()
            if existing:
                if self.read_data(entry.key, existing[0]) != data:
                    raise StartupControlError("Ya hay una copia distinta. No se sobrescribirá.")
            else:
                blob = self.seal(json.dumps(data, ensure_ascii=True).encode("utf-8"))
                # La copia está confirmada en disco antes de retirar el valor.
                db.execute("INSERT INTO recovery VALUES (?,?)", (entry.key, blob))
                db.commit()
            if self.registry.get(handle, entry.name) != current:
                raise StartupControlError("La entrada cambió después de guardar la copia. No se modificó.")
            self.registry.delete(handle, entry.name)
            if self.registry.get(handle, entry.name) is not None:
                raise StartupControlError("No se confirmó la retirada. La copia permanece guardada.")

    def enable(self, entry):
        if not entry or entry.source != BACKUP_SOURCE:
            raise StartupControlError("Solo se pueden restaurar copias de Aegis.")
        with self.lock(), self.database() as db, self.registry.access(write=True) as handle:
            row = db.execute("SELECT data FROM recovery WHERE id=?", (entry.key,)).fetchone()
            if not row:
                raise StartupControlError("No existe la copia de recuperación.")
            data = self.read_data(entry.key, row[0])
            if backup_entry(data) != entry:
                raise StartupControlError("La copia seleccionada cambió. Actualiza la lista.")
            self.validate(data["name"], data["path"])
            original = (data["value"], data["kind"])
            actual = self.registry.get(handle, data["name"])
            if actual is not None and actual != original:
                raise StartupControlError("Existe una entrada distinta. No se sobrescribirá.")
            if actual is None:
                # No modificar entradas de otros programas ni sobrescribir un cambio detectado.
                if self.registry.get(handle, data["name"]) is not None:
                    raise StartupControlError("La entrada reapareció. Actualiza la lista.")
                self.registry.restore(handle, data["name"], *original)
            if self.registry.get(handle, data["name"]) != original:
                raise StartupControlError("No se confirmó la restauración. La copia permanece guardada.")
            db.execute("DELETE FROM recovery WHERE id=?", (entry.key,))
            db.commit()
