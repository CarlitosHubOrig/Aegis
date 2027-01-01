
import psutil
import time

from collections import deque


class TrafficMonitor:

    ALL = "Todas las interfaces"

    def __init__(self):

        self.previous = {}
        self.last_time = None

        self.totals = {}
        self.history = {}
        self.latest = {}

    def sample(self):

        try:

            counters = psutil.net_io_counters(
                pernic=True,
                nowrap=True
            )

        except (OSError, psutil.AccessDenied) as error:

            return str(error)

        if not counters:

            return "No hay interfaces de red disponibles."

        now = time.monotonic()

        elapsed = (

            now - self.last_time

            if self.last_time is not None

            else None
        )

        results = {}

        total_download = 0
        total_upload = 0

        has_sample = False

        for name, current in counters.items():

            if name not in self.totals:

                self.totals[name] = {

                    "received": 0,

                    "sent": 0
                }

            download = None
            upload = None

            previous = self.previous.get(name)

            if previous is not None and elapsed and elapsed > 0:

                received = (

                    current.bytes_recv - previous.bytes_recv
                )

                sent = (

                    current.bytes_sent - previous.bytes_sent
                )

                if received >= 0 and sent >= 0:

                    download = (
                        received * 8 / elapsed / 1000000
                    )

                    upload = (
                        sent * 8 / elapsed / 1000000
                    )

                    total_download += download
                    total_upload += upload

                    self.totals[name]["received"] += received

                    self.totals[name]["sent"] += sent

                    has_sample = True

            results[name] = {

                "download": download,

                "upload": upload,

                **self.totals[name]
            }

        results[self.ALL] = {

            "download": total_download if has_sample else None,

            "upload": total_upload if has_sample else None,

            "received": sum(
                item["received"]
                for item in self.totals.values()
            ),

            "sent": sum(
                item["sent"]
                for item in self.totals.values()
            )
        }

        for name, data in results.items():

            if name not in self.history:

                self.history[name] = deque(
                    maxlen=120
                )

            if data["download"] is not None:

                self.history[name].append((

                    now,

                    data["download"],

                    data["upload"]
                ))

        self.latest = results

        self.previous = counters

        self.last_time = now

        return None

    def get_history(self, name):

        now = time.monotonic()

        return [

            point

            for point in self.history.get(name, [])

            if now - point[0] <= 60
        ]

    def format_speed(self, value):

        if value is None:

            return "—"

        return f"{value:.2f} Mbps"

    def format_bytes(self, value):

        units = ["B", "KB", "MB", "GB", "TB"]

        value = float(value)

        for unit in units:

            if value < 1000 or unit == "TB":

                return f"{value:.2f} {unit}"

            value /= 1000
