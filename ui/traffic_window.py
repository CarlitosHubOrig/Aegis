
import time
import math
import json
import subprocess
import sys
import uuid
import os
from pathlib import Path

from PySide6.QtCore import (
    QTimer,
    QProcess,
    QPointF,
    QRectF,
    Qt
)

from PySide6.QtGui import (
    QPainter,
    QPainterPath,
    QColor,
    QPen
)

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QComboBox,
    QTabWidget,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView
)

from ui.network_window import NetworkWindow
from core.traffic_monitor import TrafficMonitor
from core.health import OK, LIMITED, NO_DATA, ERROR, PENDING, OFF


class TrafficGraph(QWidget):

    def __init__(self):

        super().__init__()

        self.points = []

        self.setMinimumHeight(220)

    def set_points(self, points):

        self.points = points

        self.update()

    def paintEvent(self, event):

        painter = QPainter(self)

        painter.setRenderHint(
            QPainter.RenderHint.Antialiasing
        )

        painter.fillRect(
            self.rect(),
            QColor("#212121")
        )

        left = 70
        right = self.width() - 20
        top = 20
        bottom = self.height() - 30

        width = right - left
        height = bottom - top

        if width <= 0 or height <= 0:

            return

        maximum = max(

            [
                max(download, upload)

                for _, download, upload

                in self.points
            ] + [0.1]
        )

        maximum = math.ceil(
            maximum * 10
        ) / 10

        for index in range(5):

            y = top + height * index / 4

            value = maximum * (
                1 - index / 4
            )

            painter.setPen(
                QPen(QColor("#494949"), 1)
            )

            painter.drawLine(

                QPointF(left, y),

                QPointF(right, y)
            )

            painter.setPen(
                QColor("#ffffff")
            )

            painter.drawText(

                QRectF(0, y - 10, left - 8, 20),

                Qt.AlignmentFlag.AlignRight
                | Qt.AlignmentFlag.AlignVCenter,

                f"{value:.2f}"
            )

        painter.setPen(
            QColor("#ffffff")
        )

        painter.drawText(
            QPointF(left, bottom + 20),
            "-60 s"
        )

        painter.drawText(
            QPointF(left + width / 2, bottom + 20),
            "-30 s"
        )

        painter.drawText(
            QPointF(right - 35, bottom + 20),
            "Ahora"
        )

        now = time.monotonic()

        for column, color in [

            (1, "#ffffff"),

            (2, "#ffffff")
        ]:

            path = QPainterPath()

            started = False

            for point in self.points:

                timestamp = point[0]

                value = point[column]

                age = now - timestamp

                if age > 60:

                    continue

                x = right - (
                    age / 60
                ) * width

                y = bottom - (
                    value / maximum
                ) * height

                if not started:

                    path.moveTo(x, y)

                    started = True

                else:

                    path.lineTo(x, y)

            painter.setPen(
                QPen(QColor(color), 2, Qt.PenStyle.SolidLine if column == 1 else Qt.PenStyle.DashLine)
            )

            painter.drawPath(path)

        painter.end()


class TrafficWindow(NetworkWindow):

    def __init__(self):

        super().__init__()

        self.traffic_monitor = TrafficMonitor()
        self.app_session = None
        self.app_last_report = None
        self.app_stop_requested = False
        self.app_stdout = b""
        self.app_stderr = ""
        self.app_error = ""
        self.app_clean = False
        self.app_worker = QProcess(self)
        self.app_worker.setWorkingDirectory(str(Path(__file__).resolve().parents[1]))
        self.app_worker.readyReadStandardOutput.connect(self.read_app_traffic)
        self.app_worker.readyReadStandardError.connect(self.read_app_stderr)
        self.app_worker.errorOccurred.connect(self.app_traffic_error)
        self.app_worker.finished.connect(self.app_traffic_finished)

        self.traffic_timer = QTimer(self)

        self.traffic_timer.timeout.connect(
            self.refresh_traffic
        )

        self.traffic_timer.start(1000)

        self.refresh_traffic()

    def create_placeholder(self, name):

        if name == "Tráfico":

            return self.create_traffic_page()

        return super().create_placeholder(name)

    def create_traffic_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 8, 8, 8)
        tabs = QTabWidget(page)
        tabs.addTab(self.create_interface_traffic_page(), "Por interfaz")
        tabs.addTab(self.create_app_traffic_page(), "Por aplicación")
        layout.addWidget(tabs)
        return page

    def create_app_traffic_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.addWidget(self.create_title("Tráfico por aplicación"))
        description = QLabel(
            "Medición de datos de red observados por Windows, sin leer "
            "el contenido de las comunicaciones. Las cifras se acumulan "
            "desde que inicias la medición."
        )
        description.setWordWrap(True)
        description.setStyleSheet("color: #ffffff;")
        layout.addWidget(description)

        self.app_button = QPushButton("Iniciar medición por aplicación")
        self.app_button.clicked.connect(self.toggle_app_traffic)
        layout.addWidget(self.app_button)
        self.app_status = QLabel("Medición detenida. Requiere Aegis como administrador.")
        self.app_status.setTextFormat(Qt.TextFormat.PlainText)
        self.app_status.setWordWrap(True)
        layout.addWidget(self.app_status)

        grid = QGridLayout()
        self.app_received = self.create_metric(grid, "Recibido (observado)", 0, 0)
        self.app_sent = self.create_metric(grid, "Enviado (observado)", 0, 1)
        self.app_received.setText("—")
        self.app_sent.setText("—")
        layout.addLayout(grid)

        self.app_table = QTableWidget()
        self.app_table.setColumnCount(6)
        self.app_table.setHorizontalHeaderLabels([
            "Aplicación / proceso", "PID (intervalo)", "Descarga (Mbps)",
            "Subida (Mbps)", "Recibido (acum.)", "Enviado (acum.)"
        ])
        self.app_table.setAlternatingRowColors(True)
        self.app_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        header = self.app_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.app_table, 1)

        note = QLabel(
            "Visibles hasta 100 grupos ordenados por tráfico reciente. "
            "Los procesos del mismo ejecutable se agrupan si Windows permite "
            "identificar su ruta. Las velocidades son promedios por muestra. "
            "Las cifras pueden diferir de la interfaz y no indican malware por sí solas."
        )
        note.setStyleSheet("color: #ffffff;")
        note.setWordWrap(True)
        layout.addWidget(note)
        return page

    def create_interface_traffic_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            12, 12, 12, 12
        )

        layout.addWidget(
            self.create_title("Analizador de tráfico")
        )

        description = QLabel(
            "Velocidad y consumo de datos por interfaz"
        )

        description.setStyleSheet(
            "color: #ffffff;"
        )

        layout.addWidget(description)

        self.interface_selector = QComboBox()

        self.interface_selector.addItem(
            TrafficMonitor.ALL
        )

        self.interface_selector.setStyleSheet(
            "background-color: #323232;"
            "padding: 10px;"
            "border-radius: 2px;"
        )

        layout.addWidget(
            self.interface_selector
        )

        grid = QGridLayout()

        self.download_label = self.create_metric(
            grid, "Descarga", 0, 0
        )

        self.upload_label = self.create_metric(
            grid, "Subida", 0, 1
        )

        self.received_label = self.create_metric(
            grid, "Datos recibidos", 1, 0
        )

        self.sent_label = self.create_metric(
            grid, "Datos enviados", 1, 1
        )

        self.download_label.setStyleSheet(
            "font-size: 14px;"
            "font-weight: bold;"
            "color: #ffffff;"
        )

        layout.addLayout(grid)

        legend = QHBoxLayout()

        graph_title = QLabel(
            "Tráfico - últimos 60 segundos (Mbps)"
        )

        graph_title.setStyleSheet(
            "font-weight: bold;"
        )

        legend.addWidget(graph_title)
        legend.addStretch()

        download = QLabel("━ Descarga")

        download.setStyleSheet(
            "color: #ffffff;"
        )

        upload = QLabel("┄ Subida")

        upload.setStyleSheet(
            "color: #ffffff;"
        )

        legend.addWidget(download)

        legend.addWidget(upload)

        layout.addLayout(legend)

        self.traffic_graph = TrafficGraph()

        layout.addWidget(
            self.traffic_graph, 1
        )

        self.traffic_status = QLabel(
            "Recopilando datos..."
        )

        self.traffic_status.setWordWrap(True)
        self.traffic_status.setStyleSheet(
            "color: #ffffff;"
        )

        layout.addWidget(self.traffic_status)

        self.interface_selector.currentTextChanged.connect(
            self.render_traffic
        )

        return page

    def refresh_traffic(self):
        if (self.app_last_report is not None
                and self.app_worker.state() != QProcess.ProcessState.NotRunning
                and not self.app_stop_requested
                and time.monotonic() - self.app_last_report > 10):
            self.clear_app_rates()
            self.app_status.setText("Sin muestras recientes: medición incompleta. "
                                    "Puedes detenerla y volver a comenzar.")
            self.app_status.setStyleSheet("color: #ffffff;")

        error = self.traffic_monitor.sample()

        if error is not None:

            self.health.record("traffic", NO_DATA, "No se pudieron consultar los contadores de red. " + str(error)[:220])
            self.traffic_status.setText(
                "Datos sin actualizar: " + error
            )

            self.traffic_status.setStyleSheet(
                "color: #ffffff;"
            )

            return

        self.health.record("traffic", OK, "Contadores de interfaz consultados; no se captura contenido.")
        current = (
            self.interface_selector.currentText()
        )

        interfaces = [

            TrafficMonitor.ALL

        ] + sorted([

            name

            for name in self.traffic_monitor.latest

            if name != TrafficMonitor.ALL
        ])

        existing = [

            self.interface_selector.itemText(i)

            for i in range(
                self.interface_selector.count()
            )
        ]

        if existing != interfaces:

            self.interface_selector.blockSignals(True)

            self.interface_selector.clear()

            self.interface_selector.addItems(
                interfaces
            )

            if current in interfaces:

                self.interface_selector.setCurrentText(
                    current
                )

            self.interface_selector.blockSignals(False)

        self.traffic_status.setText(
            "Monitor activo | Datos acumulados "
            "desde la apertura de Aegis"
        )

        self.traffic_status.setStyleSheet(
            "color: #ffffff;"
        )

        self.render_traffic()

    def render_traffic(self, *_):

        if not self.page_active(6):
            return

        selected = (
            self.interface_selector.currentText()
        )

        data = self.traffic_monitor.latest.get(
            selected
        )

        if data is None:

            return

        self.download_label.setText(
            self.traffic_monitor.format_speed(
                data["download"]
            )
        )

        self.upload_label.setText(
            self.traffic_monitor.format_speed(
                data["upload"]
            )
        )

        self.received_label.setText(
            self.traffic_monitor.format_bytes(
                data["received"]
            )
        )

        self.sent_label.setText(
            self.traffic_monitor.format_bytes(
                data["sent"]
            )
        )

        self.traffic_graph.set_points(
            self.traffic_monitor.get_history(
                selected
            )
        )

    def toggle_app_traffic(self):
        if self.app_worker.state() != QProcess.ProcessState.NotRunning:
            self.request_app_stop()
            return
        if self.app_session is not None:
            return
        self.app_session = "AtlasNet_" + str(os.getpid()) + "_" + uuid.uuid4().hex[:10]
        self.app_stdout = b""
        self.app_stderr = ""
        self.app_error = ""
        self.app_clean = False
        self.app_stop_requested = False
        self.app_last_report = time.monotonic()
        self.app_table.setRowCount(0)
        self.app_received.setText("—")
        self.app_sent.setText("—")
        self.health.record("etw", PENDING, "Iniciando la medición manual.")
        self.app_status.setText("Iniciando medición de eventos de Windows...")
        self.app_status.setStyleSheet("color: #ffffff;")
        self.app_button.setText("Detener medición")
        self.app_worker.start(sys.executable, [
            "-m", "core.network_etw_worker", self.app_session
        ])

    def request_app_stop(self):
        if self.app_stop_requested:
            return
        self.app_stop_requested = True
        self.app_button.setEnabled(False)
        self.app_status.setText("Deteniendo la medición de Aegis...")
        self.app_worker.write(b"STOP\n")
        self.app_worker.closeWriteChannel()
        session = self.app_session
        QTimer.singleShot(6000, lambda: self.force_app_stop(session))

    def force_app_stop(self, session):
        if session == self.app_session and self.app_worker.state() != QProcess.ProcessState.NotRunning:
            self.app_worker.kill()

    def read_app_stderr(self):
        chunk = bytes(self.app_worker.readAllStandardError()).decode("utf-8", "replace")
        self.app_stderr = (self.app_stderr + chunk)[-3000:]

    def read_app_traffic(self):
        self.app_stdout += bytes(self.app_worker.readAllStandardOutput())
        while b"\n" in self.app_stdout:
            line, self.app_stdout = self.app_stdout.split(b"\n", 1)
            try:
                payload = json.loads(line)
                kind = payload.get("kind")
                self.app_last_report = time.monotonic()
                if kind == "ready" and not self.app_stop_requested:
                    self.health.record("etw", PENDING, "Sesión iniciada; esperando la primera muestra.")
                    self.app_status.setText("Sesión ETW iniciada. Esperando transferencias...")
                elif kind == "sample":
                    self.render_app_traffic(payload)
                elif kind == "error":
                    self.app_error = str(payload.get("message", "Error de lectura."))
                    self.health.record("etw", ERROR, "El proceso de medición informó un error. Consulta Tráfico.")
                    self.app_status.setText(self.app_error)
                    self.app_status.setStyleSheet("color: #ffffff;")
                elif kind == "stopped":
                    self.app_clean = bool(payload.get("clean"))
            except (ValueError, TypeError, KeyError, AttributeError):
                self.app_error = "No se pudo interpretar una muestra del monitor."
                self.health.record("etw", ERROR, self.app_error)
                self.app_status.setText(self.app_error)
                self.app_status.setStyleSheet("color: #ffffff;")
        if len(self.app_stdout) > 1_000_000:
            self.app_stdout = b""
            self.app_error = "Salida del monitor demasiado grande."
            self.request_app_stop()

    def clear_app_rates(self):
        for index in range(self.app_table.rowCount()):
            for column in (1, 2, 3):
                item = self.app_table.item(index, column)
                if item is not None:
                    item.setText("—")
                    item.setToolTip("Sin medición reciente")

    def render_app_traffic(self, data):
        rows = data["rows"]
        self.app_received.setText(self.traffic_monitor.format_bytes(data["received"]) if data["events"] else "—")
        self.app_sent.setText(self.traffic_monitor.format_bytes(data["sent"]) if data["events"] else "—")
        self.app_table.setUpdatesEnabled(False)
        try:
            self.app_table.setRowCount(len(rows))
            for index, row in enumerate(rows):
                pids = ", ".join(map(str, row["pids"])) or "—"
                values = [row["name"], pids,
                          f"{row['download']:.2f}", f"{row['upload']:.2f}",
                          self.traffic_monitor.format_bytes(row["received"]),
                          self.traffic_monitor.format_bytes(row["sent"])]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(str(value))
                    item.setToolTip(row["path"] if column == 0 and row["path"] else str(value))
                    if column >= 2:
                        item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                    self.app_table.setItem(index, column, item)
        finally:
            self.app_table.setUpdatesEnabled(True)

        if self.app_stop_requested:
            return
        events = data["events"]
        unknown = data["unsupported"]
        dropped = data["dropped"]
        losses = data["events_lost"]
        buffers = data["buffers_lost"]
        trouble = bool(unknown or dropped or losses or buffers or losses is None)
        if events == 0:
            text = "Esperando eventos de transferencia válidos; aún no hay medición confirmada."
        else:
            text = f"ETW activo · {events:,} eventos válidos · {data['groups']} grupos · muestras de unos 2 s"
        if trouble:
            text += (f" | Cobertura parcial: no interpretados {unknown}, descartados {dropped}, "
                     f"pérdidas ETW {losses if losses is not None else 'no disponibles'}, "
                     f"búferes perdidos {buffers if buffers is not None else 'no disponibles'}.")
        self.health.record("etw", ERROR if self.app_error else PENDING if not events else LIMITED if trouble else OK,
                           ("La medición informó un error; consulta Tráfico. " if self.app_error else "") + text)
        self.app_status.setText(text)
        self.app_status.setStyleSheet("color: #ffffff;" if trouble or not events else "color: #ffffff;")

    def app_traffic_error(self, error):
        if error == QProcess.ProcessError.FailedToStart:
            self.app_error = self.app_worker.errorString()
            self.app_session = None
            self.app_button.setEnabled(True)
            self.app_button.setText("Iniciar medición por aplicación")
            self.health.record("etw", ERROR, "No se pudo iniciar el proceso de medición.")
            self.app_status.setText("No se pudo iniciar la medición: " + self.app_error)

    def cleanup_app_session(self, session):
        if not session:
            return
        try:
            # Se detiene exclusivamente la sesión con nombre aleatorio que creó Aegis.
            result = subprocess.run(["logman.exe", "stop", session, "-ets"],
                                    capture_output=True, timeout=4,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if result.returncode != 0:
                self.app_error += (f" | No se pudo confirmar el cierre de {session}. "
                                   f"Comprueba con: logman query {session} -ets")
        except (OSError, subprocess.TimeoutExpired) as error:
            self.app_error += f" | No se pudo comprobar el cierre de {session}: {error}"

    def app_traffic_finished(self, exit_code, exit_status):
        self.read_app_traffic()
        self.read_app_stderr()
        session, self.app_session = self.app_session, None
        if not self.app_clean:
            self.cleanup_app_session(session)
        self.clear_app_rates()
        if self.app_error:
            text = "Medición detenida: " + self.app_error
        elif exit_status != QProcess.ExitStatus.NormalExit or exit_code != 0:
            text = "Medición interrumpida. Los datos mostrados son la última muestra, no tráfico en vivo."
        else:
            text = "Medición detenida. Se conservan en pantalla los totales observados de la sesión."
        if self.app_error or exit_status != QProcess.ExitStatus.NormalExit or exit_code != 0 or not self.app_stop_requested:
            self.health.record("etw", ERROR, "La medición terminó con un error o se interrumpió. Consulta Tráfico.")
        else:
            self.health.record("etw", OFF, "Medición detenida por el usuario.")
        self.app_status.setText(text)
        self.app_status.setToolTip(self.app_stderr)
        self.app_status.setStyleSheet("color: #ffffff;" if self.app_error else "color: #ffffff;")
        self.app_button.setEnabled(True)
        self.app_button.setText("Iniciar medición por aplicación")
        self.app_last_report = None

    def closeEvent(self, event):
        self.traffic_timer.stop()
        if self.app_worker.state() != QProcess.ProcessState.NotRunning:
            self.request_app_stop()
            if not self.app_worker.waitForFinished(4000):
                session = self.app_session
                self.app_worker.kill()
                if not self.app_worker.waitForFinished(1000):
                    self.cleanup_app_session(session)
        super().closeEvent(event)
