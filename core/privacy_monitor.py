
import winreg
import ntpath
import time
import psutil
import comtypes

from datetime import datetime

from core.camera_events import CameraEvents
from core.camera_power import CameraPower

from pycaw.utils import AudioUtilities

from pycaw.api.audiopolicy import (
    IAudioSessionManager2,
    IAudioSessionControl2
)


class PrivacyMonitor:

    def __init__(self):

        self.camera_path = (
            r"Software\Microsoft\Windows\CurrentVersion"
            r"\CapabilityAccessManager\ConsentStore\webcam"
        )

        self.microphone_history = {}
        self.camera_events = CameraEvents()
        self.camera_power = CameraPower()
        self.camera_source_note = "Cámara: pendiente de consulta."
        self.camera_uncertain = True
        self.microphone_errors = []
        self.camera_errors = []
        self.camera_sources_failed = False
        self.microphone_endpoints_read = 0
        self.microphone_endpoint_count = None

    def format_time(self, timestamp):

        if timestamp is None:
            return "—"

        try:

            return datetime.fromtimestamp(
                timestamp
            ).strftime("%d/%m/%Y %H:%M:%S")

        except (ValueError, OSError, OverflowError):

            return "Desconocido"

    def filetime_to_timestamp(self, value):

        if not isinstance(value, int) or value <= 0:

            return None

        return (
            value - 116444736000000000
        ) / 10000000

    # MONITOR DEL MICROFONO

    def scan_microphone(self):

        active = {}
        errors = []
        self.microphone_endpoints_read = 0
        self.microphone_endpoint_count = None

        try:

            enumerator = (
                AudioUtilities.GetDeviceEnumerator()
            )

            # 1 = Dispositivos de captura
            # 1 = Dispositivos habilitados

            devices = enumerator.EnumAudioEndpoints(
                1, 1
            )

            device_count = devices.GetCount()
            self.microphone_endpoint_count = device_count

            if device_count == 0:

                errors.append(
                    "No se encontraron dispositivos de captura"
                )

            for index in range(device_count):

                try:

                    device = devices.Item(index)

                    interface = device.Activate(

                        IAudioSessionManager2._iid_,

                        comtypes.CLSCTX_ALL,

                        None
                    )

                    manager = interface.QueryInterface(
                        IAudioSessionManager2
                    )

                    sessions = (
                        manager.GetSessionEnumerator()
                    )

                    session_count = sessions.GetCount()
                    self.microphone_endpoints_read += 1
                    for i in range(session_count):

                        try:

                            control = sessions.GetSession(i)

                            state = control.GetState()

                            state = getattr(
                                state, "value", state
                            )

                            if state != 1:

                                continue

                            control2 = control.QueryInterface(
                                IAudioSessionControl2
                            )

                            pid = int(
                                control2.GetProcessId()
                            )

                            name = f"Proceso PID {pid}"
                            path = "No disponible"
                            created = None

                            if pid == 0:

                                name = "Sesión del sistema"

                            else:

                                try:

                                    process = psutil.Process(pid)

                                    name = process.name()

                                    created = process.create_time()

                                    path = process.exe()

                                except (
                                    psutil.NoSuchProcess,
                                    psutil.AccessDenied
                                ):

                                    pass

                            identity = (pid, created)

                            active[identity] = {

                                "name": name,

                                "sensor": "Micrófono",

                                "path": (
                                    path + " | Core Audio"
                                )
                            }

                        except Exception as error:

                            errors.append(str(error))

                except Exception as error:

                    errors.append(str(error))

        except Exception as error:

            errors.append(str(error))

        now = time.time()

        for identity, application in active.items():

            previous = self.microphone_history.get(
                identity
            )

            if (

                previous is None

                or previous["status"] == "Finalizado"
            ):

                self.microphone_history[identity] = {

                    **application,

                    "status": "Posible uso",

                    "start": self.format_time(now),

                    "stop": "—",

                    "raw_start": now
                }

            else:

                previous["status"] = "Posible uso"

                previous["stop"] = "—"

        for identity, event in (
            self.microphone_history.items()
        ):

            if identity not in active:

                if event["status"] != "Finalizado":

                    if errors:

                        event["status"] = "Indeterminado"

                    else:

                        event["status"] = "Finalizado"

                        event["stop"] = (
                            self.format_time(now)
                        )

        if len(self.microphone_history) > 500:

            finished = [

                key for key, event

                in self.microphone_history.items()

                if event["status"] == "Finalizado"
            ]

            finished.sort(
                key=lambda key:
                self.microphone_history[key]["raw_start"]
            )

            for key in finished:

                if len(self.microphone_history) <= 500:
                    break

                del self.microphone_history[key]

        return list(
            self.microphone_history.values()
        ), errors

    # MONITOR DE LA CAMARA

    def read_registry_value(self, key, name):

        try:

            value, kind = winreg.QueryValueEx(
                key, name
            )

            return value

        except FileNotFoundError:

            return None

    def get_subkeys(self, key):

        names = []
        index = 0

        while True:

            try:

                names.append(
                    winreg.EnumKey(key, index)
                )

                index += 1

            except OSError as error:

                if error.winerror == 259:
                    break

                raise

        return names

    def read_camera_app(
        self, key, app_id, desktop
    ):

        start = self.read_registry_value(
            key, "LastUsedTimeStart"
        )

        stop = self.read_registry_value(
            key, "LastUsedTimeStop"
        )

        started = self.filetime_to_timestamp(start)

        if started is None:
            return None

        if desktop:

            path = app_id.replace("#", "\\")

            name = ntpath.basename(path)

        else:

            path = app_id

            name = app_id.split("_")[0]

        if stop == 0:

            status = "Posible uso"

        elif isinstance(stop, int) and stop >= start:

            status = "Finalizado"

        else:

            status = "Indeterminado"

        return {

            "name": name,

            "sensor": "Cámara",

            "status": status,

            "start": self.format_time(started),

            "stop": self.format_time(
                self.filetime_to_timestamp(stop)
            ),

            "path": path + " | Registro",

            "raw_start": started
        }

    def scan_camera(self):

        events = []
        errors = []

        try:

            with winreg.OpenKey(

                winreg.HKEY_CURRENT_USER,

                self.camera_path,

                0,

                winreg.KEY_READ

            ) as root:

                for name in self.get_subkeys(root):

                    try:

                        with winreg.OpenKey(
                            root, name
                        ) as app:

                            if name == "NonPackaged":

                                for desktop_name in (
                                    self.get_subkeys(app)
                                ):

                                    try:

                                        with winreg.OpenKey(
                                            app,
                                            desktop_name
                                        ) as desktop_key:

                                            event = self.read_camera_app(
                                                desktop_key,
                                                desktop_name,
                                                True
                                            )

                                            if event:

                                                events.append(event)

                                    except OSError as error:

                                        errors.append(str(error))

                            else:

                                event = self.read_camera_app(
                                    app,
                                    name,
                                    False
                                )

                                if event:

                                    events.append(event)

                    except OSError as error:

                        errors.append(str(error))

        except OSError as error:

            errors.append(
                f"Cámara: {error}"
            )

        return events, errors

    # COMBINAR RESULTADOS

    def scan(self):

        microphone, microphone_errors = (
            self.scan_microphone()
        )

        camera, camera_errors = self.scan_camera()
        frame_events, frame_errors = self.camera_events.scan()
        power_events, power_errors = self.camera_power.scan()
        registry_note = (
            "Registro: hay marcas de uso."
            if camera else "Registro: sin marcas de uso."
        )
        self.camera_source_note = registry_note + " | " + self.camera_events.status
        power_known = any(
            device["state"] is not None
            for device in self.camera_power.tracker.devices.values()
        )
        self.camera_uncertain = not (
            camera or self.camera_events.tracker.observed or power_known
        )
        # Las tres fuentes pueden describir la misma actividad; no son un
        # recuento de aplicaciones distintas.
        camera = camera + frame_events + power_events
        self.camera_sources_failed = bool(camera_errors and frame_errors and power_errors and self.camera_uncertain)
        camera_errors = camera_errors + frame_errors + power_errors
        self.microphone_errors = microphone_errors
        self.camera_errors = camera_errors

        events = microphone + camera

        errors = (
            microphone_errors + camera_errors
        )

        events.sort(

            key=lambda item: (

                item["status"] != "Posible uso",

                -item["raw_start"]
            )
        )

        return events, errors
