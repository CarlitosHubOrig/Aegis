"""Acumulación de bytes observados por ETW; independiente de Windows/Qt."""
from collections import defaultdict
import os


def process_identity(pid, first_time, psutil):
    if pid == 0:
        return ("unattributed",), "Sin PID atribuido", ""
    try:
        process = psutil.Process(pid)
        created = process.create_time()
        # No atribuir eventos de un PID antiguo al proceso que lo reutilizó.
        if first_time is None or created > first_time:
            raise ValueError("Identidad temporal no comprobable")
        name = process.name()
        try:
            path = process.exe()
        except (psutil.Error, OSError):
            path = ""
        if path:
            return ("exe", os.path.normcase(path)), name, path
        return ("process", pid, created), name, ""
    except (psutil.Error, OSError, ValueError):
        return ("unknown", pid), f"PID {pid} (no identificado)", ""


class TrafficAccounting:
    def __init__(self, max_groups=1024):
        self.totals = {}
        self.max_groups = max_groups

    def update(self, batch, elapsed, resolver):
        interval = defaultdict(lambda: [0, 0, set()])
        elapsed = max(0.001, elapsed)
        for pid, (sent, received, first_time) in batch.items():
            if sent < 0 or received < 0 or not (sent or received):
                continue
            key, name, path = resolver(pid, first_time)
            if key not in self.totals and len(self.totals) >= self.max_groups - 1:
                key, name, path = ("other",), "Otros (límite de grupos)", ""
            record = self.totals.setdefault(key, {
                "name": name, "path": path, "sent": 0, "received": 0
            })
            record["sent"] += sent
            record["received"] += received
            window = interval[key]
            window[0] += sent
            window[1] += received
            if len(window[2]) < 64:
                window[2].add(pid)
        rows = []
        for key, record in self.totals.items():
            sent, received, pids = interval[key]
            rows.append({
                **record,
                "upload": sent * 8 / elapsed / 1_000_000,
                "download": received * 8 / elapsed / 1_000_000,
                "pids": sorted(pids),
            })
        rows.sort(key=lambda row: (-(row["download"]+row["upload"]),
                                   -(row["received"]+row["sent"]), row["name"].casefold()))
        return {
            "rows": rows[:100],
            "groups": len(rows),
            "sent": sum(row["sent"] for row in rows),
            "received": sum(row["received"] for row in rows),
        }
