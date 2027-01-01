
import os
import time
import sqlite3

from pathlib import Path


class EventStore:

    def __init__(self):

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
            folder / "events.db"
        )

        self.db.row_factory = sqlite3.Row

        self.session_started = time.time()

        self.correlated = set()

        self.dirty = True

        self.db.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL,
                module TEXT,
                level TEXT,
                title TEXT,
                details TEXT,
                pid INTEGER,
                reviewed INTEGER DEFAULT 0
            )
        """)

        # Migración aditiva: conserva todos los avisos de versiones anteriores.
        columns = {row["name"] for row in self.db.execute("PRAGMA table_info(events)")}
        if "priority" not in columns:
            self.db.execute("ALTER TABLE events ADD COLUMN priority TEXT")
        if "process_started" not in columns:
            self.db.execute("ALTER TABLE events ADD COLUMN process_started REAL")
        if "notify" not in columns:
            self.db.execute("ALTER TABLE events ADD COLUMN notify INTEGER NOT NULL DEFAULT 1")
        self.db.execute("""
            CREATE INDEX IF NOT EXISTS atlas_pending_idx
            ON events(level, reviewed, id)
        """)
        self.db.commit()

    def add(
        self,
        module,
        level,
        title,
        details,
        pid=None,
        priority=None,
        process_started=None,
        notify=True
    ):

        now = time.time()
        # La prioridad crítica solo se asigna a través de una fuente explícita.
        if priority not in ("Alto", "Crítico"):
            priority = None
        if level != "Revisar":
            priority = None

        self.db.execute("""
            INSERT INTO events (
                timestamp,
                module,
                level,
                title,
                details,
                pid, priority, process_started, notify
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (

            now,
            module,
            level,
            title,
            details,
            pid, priority, process_started, int(bool(notify) or priority in ("Alto","Crítico") or module!="Procesos")
        ))

        if pid is not None and pid > 0 and isinstance(process_started,(int,float)) and process_started>0:

            self.correlate(
                now, module, level, pid, process_started
            )

        self.db.commit()

        self.dirty = True

    def correlate(
        self, now, module, level, pid, process_started
    ):

        modules = {
            "Procesos",
            "Terminal",
            "Conexiones"
        }

        if module not in modules:

            return

        previous = self.db.execute("""
            SELECT module, title, level
            FROM events
            WHERE pid = ? AND process_started = ?
            AND module != ?
            AND module IN (
                'Procesos',
                'Terminal',
                'Conexiones'
            )
            AND timestamp >= ?
            AND (
                level = 'Revisar'
                OR ? = 'Revisar'
            )
            ORDER BY (level = 'Revisar') DESC, timestamp DESC
            LIMIT 1
        """, (

            pid, process_started,

            module,

            max(now - 60, self.session_started),

            level
        )).fetchone()

        if previous is None:

            return

        identity = (

            pid, process_started,

            tuple(sorted([
                module,
                previous["module"]
            ])),
            level == previous["level"] == "Revisar"
        )

        if identity in self.correlated:

            return

        self.correlated.add(identity)

        details = (

            f"PID {pid} con la misma hora de creación: eventos de {module} y "

            f"{previous['module']} observados "

            "en un intervalo de 60 segundos. "

            "Es una coincidencia temporal, "

            "no una prueba de actividad maliciosa."
        )

        self.db.execute("""
            INSERT INTO events (
                timestamp,
                module,
                level,
                title,
                details,
                pid, priority, process_started
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (

            now,

            "Correlación",

            "Revisar",

            "Coincidencia entre módulos",

            details,

            pid,
            "Alto" if level == previous["level"] == "Revisar" else None, process_started
        ))

    def get_events(self, selected="Todos", module=None, severity=None, since=None, until=None):
        clauses=[]; args=[]
        if selected=="Por revisar": clauses.append("level='Revisar' AND reviewed=0")
        elif selected=="Informativos": clauses.append("level='Info'")
        elif selected=="Revisados": clauses.append("level='Revisar' AND reviewed=1")
        if module:
            clauses.append("module=?"); args.append(module)
        if severity=="Info": clauses.append("level='Info'")
        elif severity in ("Precaución","Alto","Crítico"):
            clauses.append("level='Revisar' AND COALESCE(priority,'Precaución')=?"); args.append(severity)
        if since is not None:
            clauses.append("timestamp>=?"); args.append(since)
        if until is not None:
            clauses.append("timestamp<?"); args.append(until)
        sql="SELECT * FROM events"+(" WHERE "+" AND ".join(clauses) if clauses else "")+" ORDER BY id DESC LIMIT 500"
        return self.db.execute(sql,args).fetchall()

    def event_modules(self):
        return [row[0] for row in self.db.execute("SELECT DISTINCT module FROM events ORDER BY module")]

    def get_counts(self):

        total = self.db.execute("""
            SELECT COUNT(*) FROM events
        """).fetchone()[0]

        pending = self.db.execute("""
            SELECT COUNT(*) FROM events
            WHERE level = 'Revisar'
            AND reviewed = 0
        """).fetchone()[0]

        reviewed = self.db.execute("""
            SELECT COUNT(*) FROM events
            WHERE level = 'Revisar'
            AND reviewed = 1
        """).fetchone()[0]

        return {

            "total": total,

            "pending": pending,

            "reviewed": reviewed
        }

    def mark_reviewed(self):

        self.db.execute("""
            UPDATE events
            SET reviewed = 1
            WHERE level = 'Revisar'
        """)

        self.db.commit()

        self.dirty = True

    # API del centro de alertas; la tabla Historial sigue usando sus valores originales.
    def latest_event_id(self):
        return self.db.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]

    def new_alerts(self, after, through):
        return self.db.execute("""
            SELECT id, module, title, details, pid, process_started,
                   COALESCE(priority, 'Precaución') AS severity
            FROM events
            WHERE level = 'Revisar' AND reviewed = 0 AND notify = 1 AND id > ? AND id <= ?
            ORDER BY id
        """, (after, through)).fetchall()

    def alert_groups(self):
        return self.db.execute("""
            SELECT module, title, details,
                   COALESCE(priority, 'Precaución') AS severity,
                   MAX(id) AS latest_id, MAX(timestamp) AS last_seen,
                   COUNT(*) AS occurrences
            FROM events
            WHERE level = 'Revisar' AND reviewed = 0
            GROUP BY module, title, details, COALESCE(priority, 'Precaución')
            ORDER BY CASE COALESCE(priority, 'Precaución')
                     WHEN 'Crítico' THEN 0 WHEN 'Alto' THEN 1 ELSE 2 END,
                     latest_id DESC
        """).fetchall()

    def mark_alert_group_reviewed(self, group):
        self.db.execute("""
            UPDATE events SET reviewed = 1
            WHERE level = 'Revisar' AND reviewed = 0
              AND module = ? AND title = ? AND details = ?
              AND COALESCE(priority, 'Precaución') = ? AND id <= ?
        """, (group["module"], group["title"], group["details"],
              group["severity"], group["latest_id"]))
        self.db.commit()
        self.dirty = True

    def close(self):

        self.db.close()
