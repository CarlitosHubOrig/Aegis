
import time
import threading
import queue

import psutil
import pythoncom
import pywintypes
import win32com.client


class TerminalEvents:

    def __init__(self):

        self.names = {

            "cmd.exe",

            "powershell.exe",

            "pwsh.exe",

            "wt.exe",

            "windowsterminal.exe"
        }

        self.events = queue.Queue(
            maxsize=4096
        )

        self.stop_signal = threading.Event()

        self.status = "Iniciando WMI"

        self.error = ""

        self.dropped = 0

        self.thread = threading.Thread(

            target=self.listen,

            daemon=True
        )

        self.thread.start()

    def is_timeout(self, error):

        codes = [error.hresult]

        if error.excepinfo:

            codes.append(
                error.excepinfo[5]
            )

        return any(

            isinstance(code, int)

            and (code & 0xffffffff) == 0x80043001

            for code in codes
        )

    def read_event(self, watcher, action):

        try:

            event = watcher.NextEvent(100)

        except pywintypes.com_error as error:

            if self.is_timeout(error):

                return

            raise

        name = str(event.ProcessName)

        if name.lower() not in self.names:

            return

        pid = int(event.ProcessID)

        timestamp = (

            int(event.TIME_CREATED)

            - 116444736000000000

        ) / 10000000

        parent_pid = int(
            event.ParentProcessID
        )

        parent = f"PID {parent_pid}"

        path = "No disponible"

        started = timestamp

        if action == "start":

            try:

                process = psutil.Process(pid)

                created = process.create_time()

                if (

                    process.name().lower() == name.lower()

                    and abs(created - timestamp) <= 3
                ):

                    started = created

                    path = process.exe()

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied
            ):

                pass

            try:

                process = psutil.Process(parent_pid)

                if process.create_time() <= timestamp:

                    parent = process.name()

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied
            ):

                pass

        data = {

            "action": action,

            "pid": pid,

            "name": name,

            "time": timestamp,

            "started": started,

            "parent": parent,

            "path": path
        }

        try:

            self.events.put_nowait(data)

        except queue.Full:

            self.dropped += 1

    def listen(self):

        pythoncom.CoInitialize()

        service = None
        start_watcher = None
        stop_watcher = None

        try:

            service = win32com.client.GetObject(

                r"winmgmts:{impersonationLevel=impersonate}!"

                r"\\.\root\cimv2"
            )

            conditions = " OR ".join(

                f"ProcessName = '{name}'"

                for name in self.names
            )

            start_watcher = (
                service.ExecNotificationQuery(

                    "SELECT * FROM Win32_ProcessStartTrace "

                    "WHERE " + conditions
                )
            )

            stop_watcher = (
                service.ExecNotificationQuery(

                    "SELECT * FROM Win32_ProcessStopTrace "

                    "WHERE " + conditions
                )
            )

            self.status = "WMI suscrito"

            while not self.stop_signal.is_set():

                self.read_event(
                    start_watcher,
                    "start"
                )

                self.read_event(
                    stop_watcher,
                    "stop"
                )

        except Exception as error:

            self.error = str(error)

            self.status = "Sondeo de respaldo"

        finally:

            start_watcher = None

            stop_watcher = None

            service = None

            pythoncom.CoUninitialize()

    def drain(self):

        result = []

        while True:

            try:

                result.append(
                    self.events.get_nowait()
                )

            except queue.Empty:

                break

        result.sort(
            key=lambda event: event["time"]
        )

        return result

    def close(self):

        self.stop_signal.set()

        self.thread.join(timeout=1)
