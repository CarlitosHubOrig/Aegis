"""Sesión ETW de red privada de Aegis: solo recibe PID y tamaños, en memoria.

Se ejecuta como proceso independiente de la interfaz. Un fallo de la captura
no debe afectar a psutil ni al resto de monitores.
"""
import ctypes as C
import json
import os
import struct
import sys
import threading
import time
import uuid

from core.network_accounting import TrafficAccounting, process_identity

U8, U16, U32, U64 = C.c_uint8, C.c_uint16, C.c_uint32, C.c_uint64
I32, I64, PTR = C.c_int32, C.c_int64, C.c_void_p
PROVIDER = uuid.UUID("7dd42a49-5329-4832-8dfd-43d979153a88").bytes_le
SEND = {10, 26, 42, 58}
RECEIVE = {11, 27, 43, 59}
EVENT_IDS = SEND | RECEIVE


class GUID(C.Structure):
    _fields_ = [("a", U32), ("b", U16), ("c", U16), ("d", U8 * 8)]


class WNODE(C.Structure):
    _fields_ = [("BufferSize", U32), ("ProviderId", U32),
                ("HistoricalContext", U64), ("TimeStamp", I64),
                ("Guid", GUID), ("ClientContext", U32), ("Flags", U32)]


class PROPERTIES(C.Structure):
    _fields_ = [("Wnode", WNODE)] + [
        (name, U32) for name in (
            "BufferSize", "MinimumBuffers", "MaximumBuffers", "MaximumFileSize",
            "LogFileMode", "FlushTimer", "EnableFlags", "AgeLimit",
            "NumberOfBuffers", "FreeBuffers", "EventsLost", "BuffersWritten",
            "LogBuffersLost", "RealTimeBuffersLost"
        )
    ] + [("LoggerThreadId", PTR), ("LogFileNameOffset", U32), ("LoggerNameOffset", U32)]


class EVENT_DESCRIPTOR(C.Structure):
    _fields_ = [("Id", U16), ("Version", U8), ("Channel", U8), ("Level", U8),
                ("Opcode", U8), ("Task", U16), ("Keyword", U64)]


class EVENT_HEADER(C.Structure):
    _fields_ = [("Size", U16), ("HeaderType", U16), ("Flags", U16),
                ("EventProperty", U16), ("ThreadId", U32), ("ProcessId", U32),
                ("TimeStamp", I64), ("ProviderId", GUID),
                ("EventDescriptor", EVENT_DESCRIPTOR), ("ProcessorTime", U64),
                ("ActivityId", GUID)]


class EVENT_RECORD(C.Structure):
    _fields_ = [("EventHeader", EVENT_HEADER), ("BufferContext", U32),
                ("ExtendedDataCount", U16), ("UserDataLength", U16),
                ("ExtendedData", PTR), ("UserData", PTR), ("UserContext", PTR)]


class OLD_HEADER(C.Structure):
    _fields_ = [("Size", U16), ("FieldTypeFlags", U16), ("Version", U32),
                ("ThreadId", U32), ("ProcessId", U32), ("TimeStamp", I64),
                ("Guid", GUID), ("ProcessorTime", U64)]


class OLD_EVENT(C.Structure):
    _fields_ = [("Header", OLD_HEADER), ("InstanceId", U32),
                ("ParentInstanceId", U32), ("ParentGuid", GUID), ("MofData", PTR),
                ("MofLength", U32), ("ClientContext", U32)]


class SYSTEMTIME(C.Structure):
    _fields_ = [("words", U16 * 8)]


class TIME_ZONE(C.Structure):
    _fields_ = [("Bias", I32), ("StandardName", U16 * 32),
                ("StandardDate", SYSTEMTIME), ("StandardBias", I32),
                ("DaylightName", U16 * 32), ("DaylightDate", SYSTEMTIME),
                ("DaylightBias", I32)]


class LOGFILE_HEADER(C.Structure):
    _fields_ = [("BufferSize", U32), ("Version", U32), ("ProviderVersion", U32),
                ("NumberOfProcessors", U32), ("EndTime", I64),
                ("TimerResolution", U32), ("MaximumFileSize", U32),
                ("LogFileMode", U32), ("BuffersWritten", U32),
                ("StartBuffers", U32), ("PointerSize", U32), ("EventsLost", U32),
                ("CpuSpeedInMHz", U32), ("LoggerName", PTR), ("LogFileName", PTR),
                ("TimeZone", TIME_ZONE), ("BootTime", I64), ("PerfFreq", I64),
                ("StartTime", I64), ("ReservedFlags", U32), ("BuffersLost", U32)]


class LOGFILE(C.Structure):
    _fields_ = [("LogFileName", C.c_wchar_p), ("LoggerName", C.c_wchar_p),
                ("CurrentTime", I64), ("BuffersRead", U32), ("ProcessTraceMode", U32),
                ("CurrentEvent", OLD_EVENT), ("LogfileHeader", LOGFILE_HEADER),
                ("BufferCallback", PTR), ("BufferSize", U32), ("Filled", U32),
                ("EventsLost", U32), ("EventRecordCallback", PTR),
                ("IsKernelTrace", U32), ("Context", PTR)]


class PROPERTY_DESCRIPTOR(C.Structure):
    _fields_ = [("PropertyName", U64), ("ArrayIndex", U32), ("Reserved", U32)]


def check_layout():
    if C.sizeof(PTR) != 8:
        raise RuntimeError("El monitor ETW requiere Python de 64 bits en esta versión.")
    expected = {WNODE: 48, PROPERTIES: 120, EVENT_DESCRIPTOR: 16, EVENT_HEADER: 80,
                EVENT_RECORD: 112, OLD_HEADER: 48, OLD_EVENT: 88,
                TIME_ZONE: 172, LOGFILE_HEADER: 280, LOGFILE: 448, PROPERTY_DESCRIPTOR: 16}
    for kind, size in expected.items():
        if C.sizeof(kind) != size:
            raise RuntimeError(f"Estructura ETW no compatible: {kind.__name__}")


def bind(dll, name, result, args):
    function = getattr(dll, name)
    function.restype, function.argtypes = result, args
    return function


def decode_counts(raw):
    if len(raw) != 8:
        return None
    return struct.unpack("<II", raw)


def report(kind, **values):
    print(json.dumps({"kind": kind, **values}, ensure_ascii=True), flush=True)


class NativeSession:
    def __init__(self, name):
        check_layout()
        api = C.WinDLL("advapi32", use_last_error=True)
        tdh = C.WinDLL("tdh", use_last_error=True)
        prop_ptr, record_ptr = C.POINTER(PROPERTIES), C.POINTER(EVENT_RECORD)
        self.start_api = bind(api, "StartTraceW", U32,
                              [C.POINTER(U64), C.c_wchar_p, prop_ptr])
        self.enable_api = bind(api, "EnableTraceEx2", U32,
                               [U64, C.POINTER(GUID), U32, U8, U64, U64, U32, PTR])
        self.open_api = bind(api, "OpenTraceW", U64, [C.POINTER(LOGFILE)])
        self.process_api = bind(api, "ProcessTrace", U32,
                                [C.POINTER(U64), U32, PTR, PTR])
        self.close_api = bind(api, "CloseTrace", U32, [U64])
        self.control_api = bind(api, "ControlTraceW", U32,
                                [U64, C.c_wchar_p, prop_ptr, U32])
        self.get_size = bind(tdh, "TdhGetPropertySize", U32,
                             [record_ptr, U32, PTR, U32,
                              C.POINTER(PROPERTY_DESCRIPTOR), C.POINTER(U32)])
        self.get_property = bind(tdh, "TdhGetProperty", U32,
                                 [record_ptr, U32, PTR, U32,
                                  C.POINTER(PROPERTY_DESCRIPTOR), U32, PTR])
        self.name = name
        self.handle = U64(0)
        self.consumer = None
        self.started = False
        self.stopping = threading.Event()
        self.finished = threading.Event()
        self.exit_code = None
        self.thread = None
        self.lock = threading.Lock()
        self.batch = {}
        self.schema = {}
        self.unsupported = 0
        self.dropped = 0
        self.events = 0
        self.callback = C.WINFUNCTYPE(None, record_ptr)(self.on_event)
        self.logfile = LOGFILE()
        self.logfile.LoggerName = name
        # PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        self.logfile.ProcessTraceMode = 0x00000100 | 0x10000000
        self.logfile.EventRecordCallback = C.cast(self.callback, PTR).value

    def properties(self, query=False):
        buffer = C.create_string_buffer(C.sizeof(PROPERTIES) + 4096)
        props = C.cast(buffer, C.POINTER(PROPERTIES))
        p = props.contents
        p.Wnode.BufferSize = C.sizeof(buffer)
        p.Wnode.Flags = 0x00020000  # WNODE_FLAG_TRACED_GUID
        p.Wnode.ClientContext = 1
        p.BufferSize = 64
        p.MinimumBuffers = 4
        p.MaximumBuffers = 32
        p.LogFileMode = 0x00000100  # real-time only; no ETL file
        p.FlushTimer = 1
        p.LoggerNameOffset = C.sizeof(PROPERTIES)
        p.LogFileNameOffset = C.sizeof(PROPERTIES) + 2048 if query else 0
        return buffer, props

    @staticmethod
    def require(code, action):
        if code:
            raise OSError(f"{action}: código de Windows {code}")

    def start(self):
        buffer, props = self.properties()
        self.require(self.start_api(C.byref(self.handle), self.name, props),
                     "Iniciar sesión ETW")
        self.started = True
        provider = GUID.from_buffer_copy(PROVIDER)
        self.require(self.enable_api(self.handle, C.byref(provider), 1, 5,
                                     0xffffffffffffffff, 0, 2000, None),
                     "Habilitar proveedor de red")
        self.consumer = self.open_api(C.byref(self.logfile))
        if self.consumer == 0xffffffffffffffff:
            self.consumer = None
            raise OSError(f"Abrir consumidor ETW: código de Windows {C.get_last_error()}")
        self.thread = threading.Thread(target=self.consume, args=(self.consumer,), daemon=True)
        self.thread.start()

    def consume(self, consumer):
        try:
            handle = U64(consumer)
            self.exit_code = self.process_api(C.byref(handle), 1, None, None)
        finally:
            self.finished.set()

    def verify_field(self, pointer, name):
        # Verificar en el manifiesto real que el campo existe y tiene 4 bytes.
        # Después se usa la lectura rápida de los 8 primeros bytes.
        label = C.create_unicode_buffer(name)
        desc = PROPERTY_DESCRIPTOR(C.addressof(label), 0xffffffff, 0)
        size = U32()
        if self.get_size(pointer, 0, None, 1, C.byref(desc), C.byref(size)) or size.value != 4:
            return None
        value = U32()
        if self.get_property(pointer, 0, None, 1, C.byref(desc), 4, C.byref(value)):
            return None
        return value.value

    def on_event(self, pointer):
        try:
            if not pointer:
                return
            event = pointer.contents
            header = event.EventHeader
            if bytes(header.ProviderId) != PROVIDER:
                return
            desc = header.EventDescriptor
            event_id, version = desc.Id, desc.Version
            if event_id not in EVENT_IDS:
                return
            if version != 0 or not event.UserData or event.UserDataLength < 8:
                with self.lock:
                    self.unsupported += 1
                return
            pid, size = decode_counts(C.string_at(event.UserData, 8))
            if size == 0:
                return
            key = (event_id, version)
            if key not in self.schema:
                self.schema[key] = (
                    self.verify_field(pointer, "PID") == pid and
                    self.verify_field(pointer, "size") == size
                )
            if not self.schema[key]:
                with self.lock:
                    self.unsupported += 1
                return
            # ProcessTrace converts timestamps to Windows FILETIME unless raw mode is set.
            timestamp = (header.TimeStamp - 116444736000000000) / 10_000_000
            if not 1_000_000_000 < timestamp < time.time() + 60:
                timestamp = None
            with self.lock:
                item = self.batch.get(pid)
                if item is None:
                    if len(self.batch) >= 4096:
                        self.dropped += 1
                        return
                    item = [0, 0, timestamp]
                    self.batch[pid] = item
                item[0 if event_id in SEND else 1] += size
                if timestamp is None or item[2] is None:
                    item[2] = None
                else:
                    item[2] = min(item[2], timestamp)
                self.events += 1
        except Exception:
            # Nunca propagar una excepción a través del límite de la API C.
            with self.lock:
                self.dropped += 1

    def take(self):
        with self.lock:
            batch, self.batch = self.batch, {}
            return batch, self.events, self.unsupported, self.dropped

    def statistics(self):
        buffer, props = self.properties(query=True)
        code = self.control_api(self.handle, None, props, 0)
        if code:
            return None, None
        return props.contents.EventsLost, props.contents.RealTimeBuffersLost

    def stop(self):
        self.stopping.set()
        stopped = True
        if self.started:
            buffer, props = self.properties(query=True)
            code = self.control_api(self.handle, None, props, 1)
            stopped = code in (0, 4201)  # ERROR_WMI_INSTANCE_NOT_FOUND = already gone
            self.started = not stopped
        if self.consumer is not None:
            self.close_api(self.consumer)
            self.consumer = None
        if self.thread is not None:
            self.thread.join(2)
        return stopped


def wait_stop(signal):
    # EOF al morir/cerrar Aegis también solicita detener la sesión.
    try:
        os.read(sys.stdin.fileno(), 1)
    finally:
        signal.set()


def main():
    if os.name != "nt" or len(sys.argv) != 2 or not sys.argv[1].startswith("AtlasNet_"):
        report("error", message="Inicio de diagnóstico ETW no válido.")
        return 1
    import psutil
    if not C.windll.shell32.IsUserAnAdmin():
        report("error", message="La medición por aplicación requiere ejecutar Aegis como administrador.")
        return 1
    session = None
    stop = threading.Event()
    threading.Thread(target=wait_stop, args=(stop,), daemon=True).start()
    try:
        session = NativeSession(sys.argv[1])
        session.start()
        report("ready")
        accounting = TrafficAccounting()
        last = time.monotonic()
        while not stop.wait(2):
            if session.finished.is_set():
                raise RuntimeError(f"La lectura ETW terminó inesperadamente: {session.exit_code}")
            now = time.monotonic()
            batch, count, unsupported, dropped = session.take()
            sample = accounting.update(batch, now-last,
                                       lambda pid, first: process_identity(pid, first, psutil))
            last = now
            events_lost, buffers_lost = session.statistics()
            report("sample", **sample, events=count, unsupported=unsupported,
                   dropped=dropped, events_lost=events_lost, buffers_lost=buffers_lost)
    except (Exception, KeyboardInterrupt) as error:
        report("error", message=str(error))
        return 1
    finally:
        clean = session.stop() if session is not None else True
        report("stopped", clean=clean)
    return 0


if __name__ == "__main__":
    sys.exit(main())
