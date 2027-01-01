"""Prueba acotada del proveedor ETW de red. No es el monitor de producción."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

PROVIDER = "Microsoft-Windows-Kernel-Network"
GUID = "7dd42a49-5329-4832-8dfd-43d979153a88"
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
CAP = 20000
SECONDS = 20


def number(value):
    try:
        return int(value, 0)
    except (TypeError, ValueError):
        try:
            return int(value)
        except (TypeError, ValueError):
            return None


def event_metadata(xml):
    root = ET.fromstring(xml)
    system = root.find("e:System", NS)
    if system is None:
        return None
    provider = system.find("e:Provider", NS)
    if provider is None:
        return None
    if (provider.get("Name", "").casefold() != PROVIDER.casefold()
            and provider.get("Guid", "").strip("{}").casefold() != GUID):
        return None
    data = {}
    for i, node in enumerate(root.findall("e:EventData/e:Data", NS)):
        data[node.get("Name") or f"campo_{i}"] = node.text or ""
    if not data:
        user_data = root.find("e:UserData", NS)
        if user_data is not None:
            for node in user_data.iter():
                if not len(node) and node is not user_data:
                    data[node.tag.rsplit("}", 1)[-1]] = node.text or ""
    folded = {k.casefold(): v for k, v in data.items()}
    def metadata(tag):
        return system.findtext("e:"+tag, default="?", namespaces=NS)
    def pick(*names):
        for name in names:
            if name in folded:
                return number(folded[name])
        return None
    # No se utilizan los PID del encabezado para atribuir aplicaciones.
    key = (metadata("EventID"), metadata("Version"), metadata("Opcode"), tuple(data))
    return key, pick("pid", "processid", "process_id"), pick("size", "packetsize", "transfersize")


def logman(args):
    return subprocess.run(["logman.exe", *args], capture_output=True,
                          text=True, errors="replace", timeout=20)


def inspect_trace(path):
    import win32evtlog as api
    groups = {}
    count = 0
    result = api.EvtQuery(str(path), api.EvtQueryFilePath | api.EvtQueryForwardDirection, "*")
    try:
        while count < CAP:
            handles = api.EvtNext(result, min(256, CAP-count), 500, 0)
            if not handles:
                break
            try:
                for handle in handles:
                    count += 1
                    parsed = event_metadata(api.EvtRender(handle, api.EvtRenderEventXml))
                    if parsed is None:
                        continue
                    key, pid, size = parsed
                    group = groups.setdefault(key, [0, [], []])
                    group[0] += 1
                    if pid is not None and pid not in group[1] and len(group[1]) < 4:
                        group[1].append(pid)
                    if size is not None and size not in group[2] and len(group[2]) < 4:
                        group[2].append(size)
            finally:
                for handle in handles:
                    close = getattr(handle, "Close", None)
                    if close:
                        close()
    finally:
        close = getattr(result, "Close", None)
        if close:
            close()
    print(f"Registros leídos: {count}" + (" (límite de muestra)" if count >= CAP else ""))
    print(f"Tipos de eventos del proveedor: {len(groups)}")
    for (event_id, version, opcode, fields), (n, pids, sizes) in sorted(
        groups.items(), key=lambda item: -item[1][0]
    )[:40]:
        print(f"ID={event_id} v={version} opcode={opcode} cantidad={n}")
        print("  Campos:", ", ".join(fields) or "(sin campos reconocibles)")
        print("  PID (datos del evento):", pids, "| Tamaños de ejemplo:", sizes)
    if not groups:
        print("No se identificaron eventos del proveedor. No interpretar como tráfico cero.")


def main():
    if os.name != "nt":
        print("Esta prueba se ejecuta en Windows.")
        return 1
    import ctypes
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("Abre VS Code o PowerShell como administrador para la prueba ETW.")
        return 1
    print("Aegis — diagnóstico temporal de tráfico")
    print("La prueba recoge metadatos ETW durante 20 s, no captura el contenido de paquetes.")
    print("El archivo temporal puede contener direcciones IP y puertos; solo se imprimen tipos, campos, PID y tamaños.")
    print("Ten el navegador listo para reproducir un vídeo o realizar una descarga normal.")
    try:
        input("Pulsa Enter para comenzar, o Ctrl+C para cancelar: ")
    except KeyboardInterrupt:
        return 0
    session = "AtlasNetworkProbe_" + uuid.uuid4().hex[:10]
    folder = Path(tempfile.mkdtemp(prefix="AtlasNetworkProbe_"))
    trace = folder / "network.etl"
    started = False
    safe_cleanup = True
    try:
        # Una sesión privada, circular y limitada. No tocamos sesiones de otros programas.
        safe_cleanup = False
        result = logman(["create", "trace", session, "-p", PROVIDER,
                         "0xffffffffffffffff", "5", "-o", str(trace),
                         "-f", "bincirc", "-max", "16", "-ets"])
        if result.returncode:
            safe_cleanup = True
            print("No se pudo iniciar la sesión:", result.stdout, result.stderr)
            return 1
        started = True
        print(f"Sesión {session} activa. Genera tráfico durante {SECONDS} segundos.", flush=True)
        print(f"Si interrumpes el programa a la fuerza: logman stop {session} -ets", flush=True)
        try:
            time.sleep(SECONDS)
        except KeyboardInterrupt:
            print("\nPrueba interrumpida; deteniendo sesión.")
        finally:
            result = logman(["stop", session, "-ets"])
            if result.returncode:
                raise RuntimeError("No se pudo detener la sesión: " + result.stdout + result.stderr)
            started = False
            safe_cleanup = True
        files = list(folder.glob("*.etl"))
        if not files:
            print("La sesión no produjo un archivo ETL visible.")
            return 1
        inspect_trace(max(files, key=lambda p: p.stat().st_mtime))
        return 0
    except Exception as error:
        print("Error de diagnóstico:", error)
        return 1
    finally:
        if started or not safe_cleanup:
            # No eliminamos archivos mientras no podamos verificar que se detuvo.
            print(f"Comprueba que terminó con: logman stop {session} -ets")
            print("Carpeta temporal conservada localmente:", folder)
        else:
            shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
