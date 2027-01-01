
import os
import time
import sqlite3
import subprocess
import psutil

from pathlib import Path

from core.terminal_events import TerminalEvents


class TerminalMonitor:

    def __init__(self):

        self.watcher = TerminalEvents()

        self.terminal_names = self.watcher.names

        self.commands = {}

        self.capture_commands = False

        self.pending_stops = {}

        self.wmi_count = 0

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
            folder / "history.db"
        )

        self.db.row_factory = sqlite3.Row

        self.db.execute("""
            CREATE TABLE IF NOT EXISTS terminals (
                pid INTEGER,
                started REAL,
                ended REAL,
                name TEXT,
                parent TEXT,
                path TEXT,
                status TEXT,
                warning TEXT,
                source TEXT DEFAULT 'Sondeo',
                PRIMARY KEY (pid, started)
            )
        """)

        columns = [

            row["name"]

            for row in self.db.execute(
                "PRAGMA table_info(terminals)"
            )
        ]

        if "source" not in columns:

            self.db.execute("""
                ALTER TABLE terminals
                ADD COLUMN source TEXT DEFAULT 'Sondeo'
            """)

        self.db.execute("""
            UPDATE terminals
            SET status = 'Sin seguimiento'
            WHERE status = 'Activo'
        """)

        self.db.commit()

    def set_capture_commands(self, enabled):

        self.capture_commands = enabled

        if not enabled:

            self.commands.clear()

    def analyze_path(self, path):

        path = path.lower().replace("/", "\\")

        for folder in (

            "\\temp\\",

            "\\downloads\\",

            "\\descargas\\"
        ):

            if folder in path:

                return "Revisar ubicación"

        return ""

    def insert_terminal(
        self, pid, started, name, parent, path, source
    ):

        self.db.execute("""
            INSERT OR IGNORE INTO terminals (
                pid, started, ended,
                name, parent, path,
                status, warning, source
            )
            VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?)
        """, (

            pid,

            started,

            name,

            parent,

            path,

            "Activo",

            self.analyze_path(path),

            source
        ))

    # EVENTOS DE WINDOWS

    def process_wmi_events(self):

        for event in self.watcher.drain():

            self.wmi_count += 1

            pid = event["pid"]

            name = event["name"]

            timestamp = event["time"]

            if event["action"] == "start":

                started = event["started"]

                existing = self.db.execute("""
                    SELECT started
                    FROM terminals
                    WHERE pid = ?
                    AND name = ? COLLATE NOCASE
                    AND ABS(started - ?) <= 2
                    ORDER BY ABS(started - ?)
                    LIMIT 1
                """, (

                    pid,

                    name,

                    started,

                    started

                )).fetchone()

                if existing:

                    started = existing["started"]

                    self.db.execute("""
                        UPDATE terminals
                        SET source = 'WMI'
                        WHERE pid = ? AND started = ?
                    """, (pid, started))

                else:

                    self.insert_terminal(

                        pid,

                        started,

                        name,

                        event["parent"],

                        event["path"],

                        "WMI"
                    )

                stop = self.pending_stops.pop(

                    (pid, name.lower()),

                    None
                )

                if stop is not None and stop >= started:

                    self.db.execute("""
                        UPDATE terminals
                        SET status = 'Finalizado',
                        ended = ?
                        WHERE pid = ? AND started = ?
                    """, (stop, pid, started))

            else:

                existing = self.db.execute("""
                    SELECT started, source
                    FROM terminals
                    WHERE pid = ?
                    AND name = ? COLLATE NOCASE
                    AND started <= ?
                    AND (
                        status = 'Activo'
                        OR (
                            ended IS NOT NULL
                            AND ABS(ended - ?) <= 4
                        )
                    )
                    ORDER BY started DESC
                    LIMIT 1
                """, (

                    pid,

                    name,

                    timestamp,

                    timestamp

                )).fetchone()

                if existing:

                    source = existing["source"]

                    if source != "WMI":

                        source = "Sondeo + cierre WMI"

                    self.db.execute("""
                        UPDATE terminals
                        SET status = 'Finalizado',
                        ended = ?, source = ?
                        WHERE pid = ? AND started = ?
                    """, (

                        timestamp,

                        source,

                        pid,

                        existing["started"]
                    ))

                else:

                    self.pending_stops[

                        (pid, name.lower())

                    ] = timestamp

        now = time.time()

        self.pending_stops = {

            key: value

            for key, value in self.pending_stops.items()

            if now - value < 10
        }

    # SONDEO DE RESPALDO

    def scan(self):

        self.process_wmi_events()

        active = set()
        unreadable = set()

        now = time.time()

        if hasattr(psutil.process_iter, "cache_clear"):

            psutil.process_iter.cache_clear()

        for process in psutil.process_iter([

            "pid",

            "name",

            "create_time",

            "exe"

        ], ad_value=None):

            try:

                info = process.info

                pid = info["pid"]

                name = info["name"]

                if not name:

                    unreadable.add(pid)

                    continue

                if name.lower() not in self.terminal_names:

                    continue

                started = info["create_time"]

                if started is None:

                    unreadable.add(pid)

                    continue

                path = info["exe"] or "No disponible"

                parent_name = "Desconocido"

                try:

                    parent = process.parent()

                    if parent:

                        parent_name = parent.name()

                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied
                ):

                    pass

                existing = self.db.execute("""
                    SELECT started
                    FROM terminals
                    WHERE pid = ?
                    AND name = ? COLLATE NOCASE
                    AND (
                        started = ?
                        OR (
                            status = 'Activo'
                            AND source = 'WMI'
                            AND ABS(started - ?) <= 2
                        )
                    )
                    ORDER BY ABS(started - ?)
                    LIMIT 1
                """, (

                    pid, name,

                    started,

                    started,

                    started

                )).fetchone()

                if existing:

                    started = existing["started"]

                identity = (pid, started)

                active.add(identity)

                self.insert_terminal(

                    pid,

                    started,

                    name,

                    parent_name,

                    path,

                    "Sondeo"
                )

                self.db.execute("""
                    UPDATE terminals
                    SET status = 'Activo',
                        ended = NULL
                    WHERE pid = ? AND started = ?
                """, identity)

                if path != "No disponible":

                    self.db.execute("""
                        UPDATE terminals
                        SET path = ?, warning = ?
                        WHERE pid = ? AND started = ?
                    """, (

                        path,

                        self.analyze_path(path),

                        pid,

                        started
                    ))

                if (

                    self.capture_commands

                    and identity not in self.commands
                ):

                    try:

                        self.commands[identity] = (

                            subprocess.list2cmdline(

                                process.cmdline()
                            )
                        )

                    except (
                        psutil.NoSuchProcess,
                        psutil.AccessDenied
                    ):

                        self.commands[identity] = (
                            "No disponible"
                        )

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied
            ):

                continue

        previous = self.db.execute("""
            SELECT pid, started
            FROM terminals
            WHERE status = 'Activo'
        """).fetchall()

        for row in previous:

            identity = (

                row["pid"],

                row["started"]
            )

            if (

                identity not in active

                and row["pid"] not in unreadable
            ):

                self.db.execute("""
                    UPDATE terminals
                    SET status = 'Finalizado',
                        ended = ?
                    WHERE pid = ? AND started = ?
                """, (

                    max(now, row["started"]),

                    row["pid"],

                    row["started"]
                ))

        self.process_wmi_events()

        while len(self.commands) > 2000:

            self.commands.pop(
                next(iter(self.commands))
            )

        self.db.commit()

    # HISTORIAL

    def get_events(self, status="Todas"):

        if status == "Todas":

            rows = self.db.execute("""
                SELECT * FROM terminals
                ORDER BY started DESC
                LIMIT 1000
            """).fetchall()

        else:

            rows = self.db.execute("""
                SELECT * FROM terminals
                WHERE status = ?
                ORDER BY started DESC
                LIMIT 1000
            """, (status,)).fetchall()

        events = []

        for row in rows:

            event = dict(row)

            identity = (

                event["pid"],

                event["started"]
            )

            event["command"] = self.commands.get(

                identity,

                "No registrado"
            )

            events.append(event)

        return events

    def get_counts(self):

        counts = {

            "Activo": 0,

            "Finalizado": 0,

            "Sin seguimiento": 0
        }

        rows = self.db.execute("""
            SELECT status, COUNT(*) AS total
            FROM terminals
            GROUP BY status
        """).fetchall()

        for row in rows:

            counts[row["status"]] = row["total"]

        return counts

    def clear_history(self):

        self.db.execute("""
            DELETE FROM terminals
            WHERE status != 'Activo'
        """)

        self.commands.clear()

        self.db.commit()

    def close(self):

        self.watcher.close()

        self.db.close()
