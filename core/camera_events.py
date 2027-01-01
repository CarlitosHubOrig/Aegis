"""Monitor pasivo de operaciones FSStream en el registro de Windows.
No inicia la cámara, ni atribuye el PID de FrameServer a una aplicación cliente.
"""
from datetime import datetime
import xml.etree.ElementTree as ET

CHANNEL = "Microsoft-Windows-MF-FrameServer/Camera_FrameServer"
PROVIDER = "Microsoft-Windows-MF-FrameServer"
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def parse_event(xml):
    root = ET.fromstring(xml)
    system = root.find("e:System", NS)
    def value(tag):
        return system.findtext("e:" + tag, namespaces=NS)
    execution = system.find("e:Execution", NS)
    provider = system.find("e:Provider", NS)
    created = system.find("e:TimeCreated", NS)
    return {
        "id": int(value("EventID")),
        "record": int(value("EventRecordID")),
        "time": datetime.fromisoformat(created.get("SystemTime").replace("Z", "+00:00")).timestamp(),
        "pid": int(execution.get("ProcessID", "0")) if execution is not None else 0,
        "provider": provider.get("Name", "") if provider is not None else "",
        "data": [node.text or "" for node in root.findall("e:EventData/e:Data", NS)]
    }


def format_time(timestamp):
    return datetime.fromtimestamp(timestamp).strftime("%d/%m/%Y %H:%M:%S")


class StreamTracker:
    def __init__(self):
        self.pending = {}
        self.active = {}
        self.events = []
        self.observed = False

    def invalidate(self):
        self.observed = False
        # Un corte de seguimiento no equivale a un cierre de cámara.
        self.pending.clear()
        for event in self.active.values():
            event["status"] = "Indeterminado"

    def consume(self, event):
        if event["provider"].lower() != PROVIDER.lower() or event["id"] not in (11, 12):
            return
        data = event["data"]
        try:
            scope, stream, operation = (
                int(x, 16) if x.lower().startswith("0x") else int(x)
                for x in data[:3]
            )
        except (ValueError, TypeError):
            return
        # Basado en los eventos observados en el equipo: 2 = FSStream,
        # 2 = iniciar flujo, 3 = detener flujo. No usar FSSource/Watchdog como cámara activa.
        if scope != 2 or operation not in (2, 3) or not stream:
            return
        now = event["time"]
        self.pending = {k: v for k, v in self.pending.items()
                        if 0 <= now - v["time"] <= 60}
        identity = (event["pid"], stream)
        pair = (*identity, operation)
        if event["id"] == 11:
            self.pending[pair] = event
            # Esperamos el evento complementario de fin del watchdog.
            return
        begin = self.pending.pop(pair, None)
        if begin is None:
            return
        self.observed = True
        if operation == 2:
            old = self.active.get(identity)
            if old is not None and old["status"] == "Posible uso":
                # Duplicado de inicio del mismo flujo.
                return
            row = {
                "name": "Aplicación no identificada",
                "sensor": "Cámara",
                "status": "Posible uso",
                "start": format_time(begin["time"]),
                "stop": "—",
                "path": f"FrameServer | Flujo {stream} | No identifica aplicación",
                "raw_start": begin["time"]
            }
            self.events.append(row)
            self.active[identity] = row
        else:
            row = self.active.pop(identity, None)
            if row is not None:
                row["status"] = "Finalizado"
                row["stop"] = format_time(now)
        if len(self.events) > 500:
            active_ids = {id(row) for row in self.active.values()}
            archived = [row for row in self.events if id(row) not in active_ids]
            remove = {id(row) for row in archived[:max(0, len(self.events) - 500)]}
            self.events = [row for row in self.events if id(row) not in remove]


class CameraEvents:
    def __init__(self):
        self.tracker = StreamTracker()
        self.cursor = None
        self.status = "FrameServer: esperando la primera consulta."
        self.error = None

    @staticmethod
    def _query(api, reverse, xpath, count):
        flags = api.EvtQueryChannelPath | (
            api.EvtQueryReverseDirection if reverse else api.EvtQueryForwardDirection
        )
        query = api.EvtQuery(CHANNEL, flags, xpath)
        try:
            handles = api.EvtNext(query, count, 100, 0)
            try:
                return [parse_event(api.EvtRender(handle, api.EvtRenderEventXml))
                        for handle in handles]
            finally:
                for handle in handles:
                    close = getattr(handle, "Close", None)
                    if close:
                        close()
        finally:
            close = getattr(query, "Close", None)
            if close:
                close()

    def scan(self):
        try:
            # pywin32 ya se usa en Aegis. Importación diferida para que un fallo
            # de esta fuente no deje sin funcionar el micrófono.
            import win32evtlog as api
            # Iniciar desde el final del canal, sin recrear estados antiguos.
            latest = self._query(api, True, "*", 1)
            last_id = latest[0]["record"] if latest else 0
            if self.cursor is None:
                self.cursor = last_id
            elif last_id < self.cursor:
                self.tracker.invalidate()
                self.cursor = last_id
            elif last_id > self.cursor:
                # Leer todos los eventos nuevos (no solo 11/12) para detectar huecos.
                page = self._query(api, False, f"*[System[EventRecordID > {self.cursor}]]", 256)
                for event in page:
                    if event["record"] != self.cursor + 1:
                        self.tracker.invalidate()
                    self.tracker.consume(event)
                    self.cursor = event["record"]
                if self.cursor < last_id:
                    self.status = "FrameServer: procesando eventos pendientes."
                    self.error = None
                    return list(self.tracker.events), []
            self.error = None
            self.status = (
                "FrameServer: siguiendo flujos observados desde que Aegis se abrió."
                if self.tracker.observed else
                "FrameServer: esperando nuevos eventos; el uso previo al inicio es desconocido."
            )
        except Exception as error:
            self.tracker.invalidate()
            self.error = f"FrameServer: {error}"
            self.status = "FrameServer: consulta no disponible; estado indeterminado."
        return list(self.tracker.events), [self.error] if self.error else []


if __name__ == "__main__":
    import time
    reader = CameraEvents()
    print("Abre y cierra la cámara. Ctrl+C para salir.")
    previous = None
    try:
        while True:
            rows, errors = reader.scan()
            snapshot = reader.status, str(rows), str(errors)
            if snapshot != previous:
                print(reader.status, *rows, *errors, sep="\n", flush=True)
                previous = snapshot
            time.sleep(2)
    except KeyboardInterrupt:
        pass
