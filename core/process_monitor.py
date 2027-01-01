
import psutil


def get_processes():
    processes = []

    for process in psutil.process_iter([
        "pid",
        "ppid",
        "name",
        "memory_info",
        "exe",
        "create_time"
    ], ad_value=None):

        try:
            info = process.info
            memory = info["memory_info"]

            processes.append({
                "pid": info["pid"],
                "ppid": info.get("ppid"),
                "started": info.get("create_time"),
                "name": info["name"] or "Desconocido",
                "ram": round(memory.rss / 1048576, 2)
                if memory else None,
                "path": info["exe"] or "No disponible"
            })

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return processes


def get_system_info():
    return {
        "cpu": psutil.cpu_percent(interval=None),
        "ram": psutil.virtual_memory().percent,
        "processes": len(psutil.pids())
    }

def process_parent_map(processes):
    """Solo enlaza padres de la misma muestra con hora de creación compatible."""
    by_pid={p["pid"]:p for p in processes}
    parents={}
    for pid,p in by_pid.items():
        parent=by_pid.get(p.get("ppid"))
        if parent and parent["pid"]!=pid and p.get("started") is not None and parent.get("started") is not None and parent["started"]<=p["started"]:
            parents[pid]=parent["pid"]
    # Eliminar ciclos defensivamente (por ejemplo snapshots inconsistentes).
    for pid in tuple(parents):
        seen={pid}; node=parents.get(pid)
        while node in parents and node not in seen:
            seen.add(node); node=parents[node]
        if node in seen: parents.pop(pid,None)
    return parents
