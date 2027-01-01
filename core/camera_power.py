"""Monitor de la energía declarada por Windows para dispositivos de cámara.

La transición D1/D2/D3 -> D0 es un indicio de actividad, NO prueba de captura.
Solo se leen propiedades PnP: no se abre el dispositivo de vídeo.
"""
import ctypes as C
import time
from datetime import datetime
from uuid import UUID

DWORD = C.c_uint32
BOOL = C.c_int
HANDLE = C.c_void_p
PDWORD = C.POINTER(DWORD)
DIGCF_PRESENT = 0x00000002
DIGCF_DEVICEINTERFACE = 0x00000010
SPDRP_DEVICEDESC = 0x00000000
SPDRP_FRIENDLYNAME = 0x0000000C
SPDRP_DEVICE_POWER_DATA = 0x0000001E
REG_BINARY = 3
ERROR_NO_MORE_ITEMS = 259
ERROR_INSUFFICIENT_BUFFER = 122
CAMERA_CLASS = "ca3e7ab9-b4c3-4ae6-8251-579ef933890f"
VIDEO_CAMERA_INTERFACE = "e5323777-f976-4f5b-9b55-b94699c46e44"

# Enumeración DEVICE_POWER_STATE: 1=D0, 2=D1, 3=D2, 4=D3.
POWER_NAMES = {1: "D0", 2: "D1", 3: "D2", 4: "D3"}
REST = (2, 3, 4)


class GUID(C.Structure):
    _fields_ = [("Data1", DWORD), ("Data2", C.c_uint16),
                ("Data3", C.c_uint16), ("Data4", C.c_ubyte * 8)]

    @classmethod
    def parse(cls, value):
        return cls.from_buffer_copy(UUID(value).bytes_le)


class SP_DEVINFO_DATA(C.Structure):
    _fields_ = [("cbSize", DWORD), ("ClassGuid", GUID), ("DevInst", DWORD),
                ("Reserved", C.c_size_t)]


def decode_power(raw):
    # CM_POWER_DATA empieza con ULONG PD_Size, DEVICE_POWER_STATE
    # PD_MostRecentPowerState; ambos son de 32 bits.
    if not raw or len(raw) < 8:
        return None
    size = int.from_bytes(raw[:4], "little")
    if not 8 <= size <= len(raw):
        return None
    value = int.from_bytes(raw[4:8], "little")
    return value if value in POWER_NAMES else None


class NativeCameraDevices:
    def __init__(self):
        api = C.WinDLL("setupapi", use_last_error=True)
        info_ptr = C.POINTER(SP_DEVINFO_DATA)
        self.get_set = api.SetupDiGetClassDevsW
        self.get_set.argtypes = [C.POINTER(GUID), C.c_wchar_p, HANDLE, DWORD]
        self.get_set.restype = HANDLE

        self.enum = api.SetupDiEnumDeviceInfo
        self.enum.argtypes = [HANDLE, DWORD, info_ptr]
        self.enum.restype = BOOL

        self.get_id = api.SetupDiGetDeviceInstanceIdW
        self.get_id.argtypes = [HANDLE, info_ptr, C.POINTER(C.c_wchar), DWORD, PDWORD]
        self.get_id.restype = BOOL

        self.get_prop = api.SetupDiGetDeviceRegistryPropertyW
        self.get_prop.argtypes = [HANDLE, info_ptr, DWORD, PDWORD,
                                  C.POINTER(C.c_ubyte), DWORD, PDWORD]
        self.get_prop.restype = BOOL

        self.destroy = api.SetupDiDestroyDeviceInfoList
        self.destroy.argtypes = [HANDLE]
        self.destroy.restype = BOOL

    def _property(self, handle, device, prop):
        kind, required = DWORD(), DWORD()
        capacity = 512
        for _ in range(2):
            buffer = (C.c_ubyte * capacity)()
            if self.get_prop(handle, C.byref(device), prop, C.byref(kind),
                             buffer, capacity, C.byref(required)):
                if required.value > capacity:
                    return None, kind.value
                return bytes(buffer[:required.value]), kind.value
            error = C.get_last_error()
            if error == ERROR_INSUFFICIENT_BUFFER and capacity < required.value <= 65536:
                capacity = required.value
                continue
            break
        return None, None

    def _instance(self, handle, device):
        required = DWORD()
        capacity = 512
        for _ in range(2):
            buffer = C.create_unicode_buffer(capacity)
            if self.get_id(handle, C.byref(device), buffer, capacity, C.byref(required)):
                return buffer.value
            error = C.get_last_error()
            if error == ERROR_INSUFFICIENT_BUFFER and capacity < required.value <= 32768:
                capacity = required.value
                continue
            raise C.WinError(error)
        raise OSError("Identificador PnP demasiado largo.")

    def _name(self, handle, device):
        for prop in (SPDRP_FRIENDLYNAME, SPDRP_DEVICEDESC):
            raw, kind = self._property(handle, device, prop)
            if raw and kind == 1:   # REG_SZ
                name = raw.decode("utf-16-le", errors="replace").rstrip("\x00")
                if name:
                    return name
        return "Dispositivo de cámara"

    def scan(self):
        devices = {}
        errors = []
        # Camera (clase de instalación) y la interfaz específica de cámara
        # de vídeo. No enumeramos todos los dispositivos Image (incluye escáneres).
        for category, flags in (
            (CAMERA_CLASS, DIGCF_PRESENT),
            (VIDEO_CAMERA_INTERFACE, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
        ):
            guid = GUID.parse(category)
            handle = self.get_set(C.byref(guid), None, None, flags)
            if handle in (None, C.c_void_p(-1).value):
                errors.append(f"Enumeración de cámaras: {C.WinError(C.get_last_error())}")
                continue
            try:
                index = 0
                while True:
                    device = SP_DEVINFO_DATA()
                    device.cbSize = C.sizeof(device)
                    if not self.enum(handle, index, C.byref(device)):
                        error = C.get_last_error()
                        if error != ERROR_NO_MORE_ITEMS:
                            errors.append(f"Enumeración de cámaras: {C.WinError(error)}")
                        break
                    index += 1
                    try:
                        instance = self._instance(handle, device)
                        key = instance.casefold()
                        previous = devices.get(key)
                        if previous and previous["state"] is not None:
                            continue
                        raw, kind = self._property(handle, device, SPDRP_DEVICE_POWER_DATA)
                        state = decode_power(raw) if kind == REG_BINARY else None
                        devices[key] = {"id": instance,
                                        "name": self._name(handle, device),
                                        "state": state}
                    except Exception as error:
                        errors.append(f"Dispositivo de cámara: {error}")
            finally:
                self.destroy(handle)
        return devices, errors


def format_time(value):
    return datetime.fromtimestamp(value).strftime("%d/%m/%Y %H:%M:%S")


class PowerTracker:
    """Una sesión solo se inicia si Atlas observa reposo y después D0."""
    def __init__(self, clock=time.time):
        self.clock = clock
        self.last = {}
        self.active = {}
        self.events = []
        self.new_events = []
        self.devices = {}

    def update(self, devices):
        self.new_events = []
        now = self.clock()
        self.devices = dict(devices)
        for key in list(self.last):
            current = devices.get(key)
            if current is None or current["state"] not in POWER_NAMES:
                row = self.active.pop(key, None)
                if row is not None:
                    row["status"] = "Indeterminado"
                self.last.pop(key, None)

        for key, device in devices.items():
            state = device["state"]
            if state not in POWER_NAMES:
                continue
            previous = self.last.get(key)
            if previous in REST and state == 1:
                event = {
                    "name": device["name"] + " (energía)",
                    "sensor": "Cámara", "source": "power",
                    "status": "Posible uso",
                    "start": format_time(now), "stop": "—",
                    "raw_start": now,
                    "path": "Transición de reposo a D0; no confirma vídeo | " + device["id"],
                }
                self.active[key] = event
                self.events.append(event)
                self.new_events.append(event)
            elif state in REST and key in self.active:
                event = self.active.pop(key)
                event["status"] = "Finalizado"
                event["stop"] = format_time(now)
                event["raw_stop"] = now
                event["end_power"] = POWER_NAMES[state]
            self.last[key] = state

        if len(self.events) > 500:
            active_ids = {id(event) for event in self.active.values()}
            removable = [event for event in self.events if id(event) not in active_ids]
            remove_ids = {id(event) for event in removable[:len(self.events) - 500]}
            self.events = [event for event in self.events if id(event) not in remove_ids]
        return list(self.events)

    def summary(self):
        if not self.devices:
            return "Sin cámaras compatibles detectadas por la consulta de energía."
        lines = []
        for key, device in self.devices.items():
            state = device["state"]
            if state in REST:
                state_text = f"{POWER_NAMES[state]} · reposo informado por Windows"
            elif state == 1 and key in self.active:
                state_text = "D0 · cambio a energía activa detectado (posible uso)"
            elif state == 1:
                state_text = "D0 · alimentada; no se observó el inicio del cambio"
            else:
                state_text = "No disponible · estado indeterminado"
            lines.append(f"{device['name']}: {state_text}")
        return "\n".join(lines[:8]) + (f"\n+ {len(lines)-8} dispositivos" if len(lines) > 8 else "")


class CameraPower:
    def __init__(self):
        self.tracker = PowerTracker()
        self.reader = None
        self.summary = "Esperando consulta de energía."
        self.new_events = []

    def scan(self):
        try:
            if self.reader is None:
                self.reader = NativeCameraDevices()
            devices, errors = self.reader.scan()
        except Exception as error:
            devices = {}
            errors = [f"Energía de cámaras: {error}"]
        rows = self.tracker.update(devices)
        self.new_events = list(self.tracker.new_events)
        self.summary = self.tracker.summary()
        if errors and not devices:
            self.summary = "No se pudo consultar la energía de las cámaras."
        return rows, errors


if __name__ == "__main__":
    monitor = CameraPower()
    previous = None
    print("Activa y desactiva la cámara. Ctrl+C para salir.")
    try:
        while True:
            rows, errors = monitor.scan()
            snapshot = monitor.summary, str(rows), str(errors)
            if snapshot != previous:
                print(monitor.summary, *rows, *errors, sep="\n", flush=True)
                previous = snapshot
            time.sleep(2)
    except KeyboardInterrupt:
        pass
