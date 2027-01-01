
from datetime import datetime

from PySide6.QtGui import QColor

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QFrame,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView
)

from ui.history_window import HistoryWindow


class DashboardWindow(HistoryWindow):

    def create_home(self):

        scroll = QScrollArea()

        scroll.setWidgetResizable(True)

        page = QWidget()

        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            30, 25, 30, 25
        )

        layout.setSpacing(15)

        layout.addWidget(
            self.create_title("Centro de seguridad")
        )

        subtitle = QLabel(
            "Resumen de actividad del sistema"
        )

        subtitle.setStyleSheet(
            "color: #94a3b8;"
        )

        layout.addWidget(subtitle)

        # METRICAS PRINCIPALES

        grid = QGridLayout()

        grid.setSpacing(12)

        self.cpu_label = self.create_metric(
            grid, "Uso de CPU", 0, 0
        )

        self.ram_label = self.create_metric(
            grid, "Uso de RAM", 0, 1
        )

        self.process_label = self.create_metric(
            grid, "Procesos activos", 0, 2
        )

        self.terminal_count_label = self.create_metric(
            grid, "Terminales activas", 1, 0
        )

        self.home_network = self.create_metric(
            grid, "Conexiones externas", 1, 1
        )

        self.home_alerts = self.create_metric(
            grid, "Avisos pendientes", 1, 2
        )

        self.home_alerts.setStyleSheet(

            "font-size: 26px;"

            "font-weight: bold;"

            "color: #f59e0b;"
        )

        layout.addLayout(grid)

        # PANEL DE PRIVACIDAD

        privacy_panel = QFrame()

        privacy_panel.setObjectName("panel")

        privacy_layout = QVBoxLayout(
            privacy_panel
        )

        privacy_layout.setContentsMargins(
            15, 15, 15, 15
        )

        privacy_title = QLabel("Privacidad")

        privacy_title.setStyleSheet(
            "font-size: 17px;"
            "font-weight: bold;"
        )

        privacy_layout.addWidget(
            privacy_title
        )

        self.home_camera = QLabel(
            "Cámara: consultando..."
        )

        self.home_microphone = QLabel(
            "Micrófono: consultando..."
        )

        privacy_layout.addWidget(
            self.home_camera
        )

        privacy_layout.addWidget(
            self.home_microphone
        )

        self.home_privacy_status = QLabel("")

        self.home_privacy_status.setWordWrap(
            True
        )

        self.home_privacy_status.setStyleSheet(
            "color: #94a3b8;"
        )

        privacy_layout.addWidget(
            self.home_privacy_status
        )

        privacy_button = QPushButton(
            "Abrir monitor de privacidad"
        )

        privacy_button.clicked.connect(
            lambda: self.navigate_to(4)
        )

        privacy_layout.addWidget(
            privacy_button
        )

        layout.addWidget(privacy_panel)

        # PANEL DE RED

        network_panel = QFrame()

        network_panel.setObjectName("panel")

        network_layout = QVBoxLayout(
            network_panel
        )

        network_layout.setContentsMargins(
            15, 15, 15, 15
        )

        network_title = QLabel(
            "Actividad de red"
        )

        network_title.setStyleSheet(
            "font-size: 17px;"
            "font-weight: bold;"
        )

        network_layout.addWidget(network_title)

        speeds = QHBoxLayout()

        self.home_download = QLabel(
            "Descarga: —"
        )

        self.home_download.setStyleSheet(
            "color: #22c55e;"
            "font-weight: bold;"
        )

        self.home_upload = QLabel(
            "Subida: —"
        )

        self.home_upload.setStyleSheet(
            "color: #56d9f4;"
            "font-weight: bold;"
        )

        speeds.addWidget(
            self.home_download
        )

        speeds.addWidget(
            self.home_upload
        )

        network_layout.addLayout(speeds)

        network_button = QPushButton(
            "Abrir analizador de tráfico"
        )

        network_button.clicked.connect(
            lambda: self.navigate_to(6)
        )

        network_layout.addWidget(
            network_button
        )

        layout.addWidget(network_panel)

        # ACTIVIDAD RECIENTE

        activity_title = QLabel(
            "Actividad reciente"
        )

        activity_title.setStyleSheet(
            "font-size: 19px;"
            "font-weight: bold;"
        )

        layout.addWidget(activity_title)

        self.home_recent = QTableWidget()

        self.home_recent.setColumnCount(4)

        self.home_recent.setHorizontalHeaderLabels([

            "Hora",

            "Módulo",

            "Nivel",

            "Evento"
        ])

        self.home_recent.setAlternatingRowColors(
            True
        )

        self.home_recent.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        self.home_recent.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )

        self.home_recent.horizontalHeader().setStretchLastSection(
            True
        )

        self.home_recent.setColumnWidth(0, 85)

        self.home_recent.setColumnWidth(1, 110)

        self.home_recent.setColumnWidth(2, 100)

        self.home_recent.setMinimumHeight(
            245
        )

        layout.addWidget(self.home_recent)

        history_button = QPushButton(
            "Ver historial completo"
        )

        history_button.clicked.connect(
            lambda: self.navigate_to(8)
        )

        layout.addWidget(history_button)

        layout.addStretch()

        scroll.setWidget(page)

        return scroll

    # NAVEGACION RAPIDA

    def navigate_to(self, index):

        button = self.button_group.button(
            index
        )

        if button is not None:

            button.click()

    # ACTUALIZAR EL PANEL DE INICIO

    def refresh_history(self):

        changed = self.event_store.dirty

        super().refresh_history()

        self.refresh_dashboard(changed)

    def refresh_dashboard(self, changed):

        # CONEXIONES

        if self.network_status.text().startswith(
            "No se pudo"
        ):

            self.home_network.setText("N/D")

        else:

            self.home_network.setText(
                self.network_external.text()
            )

        # PRIVACIDAD

        self.home_camera.setText(

            "Cámara: "

            + self.camera_label.text()

            + " posibles accesos"
        )

        self.home_microphone.setText(

            "Micrófono: "

            + self.microphone_label.text()

            + " posibles accesos"
        )

        self.home_privacy_status.setText(
            self.privacy_status.text()
        )

        # TRAFICO DE RED

        if self.traffic_status.text().startswith(
            "Datos sin actualizar"
        ):

            self.home_download.setText(
                "Descarga: N/D"
            )

            self.home_upload.setText(
                "Subida: N/D"
            )

        else:

            data = self.traffic_monitor.latest.get(
                self.traffic_monitor.ALL
            )

            if data is not None:

                download = self.traffic_monitor.format_speed(
                    data["download"]
                )

                upload = self.traffic_monitor.format_speed(
                    data["upload"]
                )

                self.home_download.setText(
                    "Descarga: " + download
                )

                self.home_upload.setText(
                    "Subida: " + upload
                )

        # ALERTAS Y ACTIVIDAD RECIENTE

        if not changed:

            return

        counts = self.event_store.get_counts()

        self.home_alerts.setText(
            str(counts["pending"])
        )

        color = (

            "#f59e0b"

            if counts["pending"] > 0

            else "#22c55e"
        )

        self.home_alerts.setStyleSheet(

            f"color: {color};"

            "font-size: 26px;"

            "font-weight: bold;"
        )

        events = self.event_store.get_events()[:6]

        self.home_recent.setRowCount(
            len(events)
        )

        for row, event in enumerate(events):

            timestamp = datetime.fromtimestamp(

                event["timestamp"]

            ).strftime("%H:%M:%S")

            level = event["level"]

            if level == "Revisar" and event["reviewed"]:

                level = "Revisado"

            values = [

                timestamp,

                event["module"],

                level,

                event["title"]
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(
                    str(value)
                )

                item.setToolTip(
                    str(value)
                )

                if column == 2:

                    if level == "Revisar":

                        item.setForeground(
                            QColor("#f59e0b")
                        )

                    elif level == "Revisado":

                        item.setForeground(
                            QColor("#22c55e")
                        )

                    else:

                        item.setForeground(
                            QColor("#56d9f4")
                        )

                self.home_recent.setItem(
                    row, column, item
                )
