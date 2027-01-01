
import os
import time
import ctypes
import winreg
import sqlite3
import win32event

from ctypes import wintypes
from pathlib import Path
from datetime import datetime


class RegistryMonitor:

    def __init__(self):

        base = (
            r"Software\Microsoft\Windows\CurrentVersion"
        )

        self.targets = []

        for path in (

            base + r"\Run",

            base + r"\RunOnce",

            r"Software\Microsoft\Windows\CurrentVersion"
            r"\Policies\Explorer\Run"
        ):

            self.targets.append((

                "HKCU",

                winreg.HKEY_CURRENT_USER,

                path,

                0,

                None
            ))

            for view, label in [

                (winreg.KEY_WOW64_64KEY, "HKLM 64 bits"),

                (winreg.KEY_WOW64_32KEY, "HKLM 32 bits")
            ]:

                self.targets.append((

                    label,

                    winreg.HKEY_LOCAL_MACHINE,

                    path,

                    view,

                    None
                ))

        self.targets.extend([

            (

                "HKLM 64 bits",

                winreg.HKEY_LOCAL_MACHINE,

                r"Software\Microsoft\Windows NT"
                r"\CurrentVersion\Winlogon",

                winreg.KEY_WOW64_64KEY,

                {"shell", "userinit"}
            ),

            (

                "HKCU",

                winreg.HKEY_CURRENT_USER,

                r"Software\Microsoft\Windows NT"
                r"\CurrentVersion\Winlogon",

                0,

                {"shell", "userinit"}
            ),

            (

                "HKLM 64 bits",

                winreg.HKEY_LOCAL_MACHINE,

                r"Software\Microsoft\Windows NT"
                r"\CurrentVersion\Windows",

                winreg.KEY_WOW64_64KEY,

                {
                    "appinit_dlls",
                    "loadappinit_dlls",
                    "requiresignedappinit_dlls"
                }
            ),

            (

                "HKCU",

                winreg.HKEY_CURRENT_USER,

                r"Software\Atlas\MonitorTest",

                0,

                None
            )
        ])

        self.previous = {}

        self.watchers = {}

        self.last_scan = {}

        self.readable = {}

        self.errors = {}

        self.notify = (
            ctypes.windll.advapi32.RegNotifyChangeKeyValue
        )

        self.notify.argtypes = [

            wintypes.HANDLE,

            wintypes.BOOL,

            wintypes.DWORD,

            wintypes.HANDLE,

            wintypes.BOOL
        ]

        self.notify.restype = wintypes.LONG

        folder = Path(

            os.getenv(
                "LOCALAPPDATA",
                str(Path.home())
            )

        ) / "Atlas"

        folder.mkdir(

            parents=True,

            exist_ok=True
        )

        self.db = sqlite3.connect(

            folder / "registry_history.db"
        )

        self.db.row_factory = sqlite3.Row

        self.db.execute("""
            CREATE TABLE IF NOT EXISTS registry_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TEXT,
                action TEXT,
                path TEXT,
                name TEXT,
                old TEXT,
                new TEXT,
                source TEXT
            )
        """)

        self.db.commit()

    # NOTIFICACIONES DE WINDOWS

    def arm(self, key, event):

        result = self.notify(

            int(key),

            False,

            0x00000001 | 0x00000004,

            int(event),

            True
        )

        return result == 0

    def open_watcher(self, identity, root, path, view):

        key = None
        event = None

        try:

            key = winreg.OpenKey(

                root,

                path,

                0,

                winreg.KEY_NOTIFY
                | winreg.KEY_QUERY_VALUE
                | view
            )

            event = win32event.CreateEvent(

                None,

                False,

                False,

                None
            )

            if not self.arm(key, event):

                key.Close()

                event.Close()

                return

            self.watchers[identity] = (

                key,

                event
            )

        except OSError:

            if key is not None:

                key.Close()

            if event is not None:

                event.Close()

    def close_watcher(self, identity):

        watcher = self.watchers.pop(

            identity,

            None
        )

        if watcher:

            key, event = watcher

            key.Close()

            event.Close()

    # LECTURA DEL REGISTRO

    def read_key(self, root, path, view, allowed):

        values = {}

        try:

            with winreg.OpenKey(

                root,

                path,

                0,

                winreg.KEY_QUERY_VALUE | view

            ) as key:

                index = 0

                while True:

                    try:

                        name, value, kind = (

                            winreg.EnumValue(
                                key, index
                            )
                        )

                        normalized = name.casefold()

                        if (

                            allowed is None

                            or normalized in allowed
                        ):

                            values[normalized] = (

                                name,

                                value,

                                kind
                            )

                        index += 1

                    except OSError as error:

                        if error.winerror == 259:

                            break

                        return None

        except FileNotFoundError:

            return False, {}

        except OSError:

            return None

        return True, values

    def format_value(self, entry):

        if entry is None:

            return "—"

        value = repr(entry[1])

        if len(value) > 1000:

            value = value[:1000] + "..."

        return value

    # HISTORIAL DE EVENTOS

    def create_event(
        self, action, path, name, old, new, source
    ):

        event = {

            "time": datetime.now().strftime(
                "%d/%m/%Y %H:%M:%S"
            ),

            "action": action,

            "path": path,

            "name": name or "(Predeterminado)",

            "old": old,

            "new": new,

            "source": source
        }

        self.db.execute("""
            INSERT INTO registry_events (
                time, action, path,
                name, old, new, source
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (

            event["time"],

            action,

            path,

            event["name"],

            old,

            new,

            source
        ))

        return event

    def compare(
        self, identity, previous, current, source
    ):

        events = []

        old_exists, old_values = previous

        new_exists, new_values = current

        if old_exists != new_exists:

            events.append(
                self.create_event(

                    "Creado" if new_exists
                    else "Eliminado",

                    identity,

                    "(Clave)",

                    "Presente" if old_exists
                    else "Ausente",

                    "Presente" if new_exists
                    else "Ausente",

                    source
                )
            )

        for name in new_values.keys() - old_values.keys():

            entry = new_values[name]

            events.append(
                self.create_event(

                    "Creado",

                    identity,

                    entry[0],

                    "—",

                    self.format_value(entry),

                    source
                )
            )

        for name in old_values.keys() - new_values.keys():

            entry = old_values[name]

            events.append(
                self.create_event(

                    "Eliminado",

                    identity,

                    entry[0],

                    self.format_value(entry),

                    "—",

                    source
                )
            )

        for name in (
            old_values.keys() & new_values.keys()
        ):

            old = old_values[name]

            new = new_values[name]

            if old[1:] != new[1:]:

                events.append(
                    self.create_event(

                        "Modificado",

                        identity,

                        new[0],

                        self.format_value(old),

                        self.format_value(new),

                        source
                    )
                )

        return events

    # MONITORIZACION

    def scan(self):

        events = []

        now = time.monotonic()

        for label, root, path, view, allowed in self.targets:

            identity = label + "\\" + path

            last = self.last_scan.get(

                identity,

                -100.0
            )

            watcher = self.watchers.get(identity)

            signaled = False

            if watcher:

                key, event = watcher

                signaled = (

                    win32event.WaitForSingleObject(

                        event, 0

                    ) == win32event.WAIT_OBJECT_0
                )

                if signaled:

                    if not self.arm(key, event):

                        self.close_watcher(identity)

                        watcher = None

            interval = 5 if watcher else 2

            if not signaled and now - last < interval:

                continue

            if identity not in self.watchers:

                self.open_watcher(

                    identity,

                    root,

                    path,

                    view
                )

            self.last_scan[identity] = now

            current = self.read_key(

                root,

                path,

                view,

                allowed
            )

            if current is None:

                self.errors[identity] = True

                self.readable[identity] = False

                self.previous.pop(identity, None)

                continue

            self.errors.pop(identity, None)

            self.readable[identity] = True

            if not current[0]:

                self.close_watcher(identity)

            source = (

                "Notificación"

                if signaled

                else "Sondeo"
            )

            if identity in self.previous:

                events.extend(

                    self.compare(

                        identity,

                        self.previous[identity],

                        current,

                        source
                    )
                )

            self.previous[identity] = current

        self.db.commit()

        return (

            events,

            sum(self.readable.values()),

            list(self.errors.keys())
        )

    def get_history(self):

        rows = self.db.execute("""
            SELECT *
            FROM registry_events
            ORDER BY id DESC
            LIMIT 1000
        """).fetchall()

        return [dict(row) for row in rows]

    def clear_history(self):

        self.db.execute(
            "DELETE FROM registry_events"
        )

        self.db.commit()

    def close(self):

        for identity in list(self.watchers):

            self.close_watcher(identity)

        self.db.close()
