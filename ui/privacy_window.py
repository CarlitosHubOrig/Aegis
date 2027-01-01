
from time import monotonic

from PySide6.QtCore import QTimer, Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtGui import QColor

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QComboBox,
    QCheckBox,
    QSystemTrayIcon
)

from ui.registry_window import RegistryWindow
from core.privacy_monitor import PrivacyMonitor
from core.health import OK, LIMITED, NO_DATA


class PrivacyWindow(RegistryWindow):

    def __init__(self):

        super().__init__()

        self.privacy_monitor = PrivacyMonitor()
        self.privacy_events = []
        self.power_last_toast = float("-inf")

        self.privacy_timer = QTimer(self)

        self.privacy_timer.timeout.connect(
            self.refresh_privacy
        )

        self.privacy_timer.start(2000)

        for label in self.findChildren(QLabel):

            text = label.text()

            if "Monitor de privacidad: pendiente" in text:

                label.setText(
                    text.replace(
                        "Monitor de privacidad: pendiente",
                        "Monitor de privacidad: activo"
                    )
                )

        self.refresh_privacy()

    def create_placeholder(self, name):

        if name == "Privacidad":

            return self.create_privacy_page()

        return super().create_placeholder(name)

    def create_privacy_page(self):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            12, 12, 12, 12
        )

        layout.addWidget(
            self.create_title("Monitor de privacidad")
        )

        description = QLabel(
            "Señales de uso de cámara y micrófono; no garantizan cobertura completa."
        )

        description.setStyleSheet(
            "color: #ffffff;"
        )

        layout.addWidget(description)

        grid = QGridLayout()

        self.camera_label = self.create_metric(
            grid, "Cámara: señales activas", 0, 0
        )

        self.microphone_label = self.create_metric(
            grid, "Micrófono: posible uso", 0, 1
        )

        self.privacy_count = self.create_metric(
            grid, "Registros disponibles", 0, 2
        )

        layout.addLayout(grid)

        power_title = QLabel("Estado de energía de las cámaras")
        power_title.setStyleSheet("font-weight: bold; color: #ffffff;")
        layout.addWidget(power_title)

        self.power_status = QLabel("Consultando dispositivos...")
        self.power_status.setTextFormat(Qt.TextFormat.PlainText)
        self.power_status.setWordWrap(True)
        layout.addWidget(self.power_status)

        power_explanation = QLabel(
            "Un cambio de reposo a D0 indica actividad posible, no confirma "
            "grabación de vídeo ni identifica la aplicación."
        )
        power_explanation.setStyleSheet("color: #ffffff;")
        power_explanation.setWordWrap(True)
        layout.addWidget(power_explanation)

        self.power_notify = QCheckBox("Avisarme si una cámara sale del reposo")
        self.power_notify.setChecked(True)
        self.power_notify.setToolTip(
            "Avisos informativos mientras Aegis está abierto; el ajuste se "
            "reinicia al volver a abrir la aplicación."
        )
        layout.addWidget(self.power_notify)

        tools = QHBoxLayout()

        self.sensor_filter = QComboBox()

        self.sensor_filter.addItems([
            "Todos",
            "Cámara",
            "Micrófono"
        ])

        self.sensor_filter.setStyleSheet(
            "background-color: #323232;"
            "padding: 10px;"
            "border-radius: 2px;"
        )

        tools.addWidget(self.sensor_filter)

        self.privacy_filter = QComboBox()

        self.privacy_filter.addItems([
            "Todos",
            "Posible uso",
            "Finalizado",
            "Indeterminado"
        ])

        self.privacy_filter.setStyleSheet(
            "background-color: #323232;"
            "padding: 10px;"
            "border-radius: 2px;"
        )

        tools.addWidget(self.privacy_filter)

        tools.addStretch()

        layout.addLayout(tools)

        self.privacy_table = QTableWidget()

        self.privacy_table.setColumnCount(6)

        self.privacy_table.setHorizontalHeaderLabels([
            "Aplicación / dispositivo",
            "Dispositivo",
            "Estado",
            "Inicio",
            "Finalización",
            "Ruta / Identificador"
        ])

        self.privacy_table.setAlternatingRowColors(
            True
        )

        self.privacy_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        widths = [
            170, 110, 130,
            150, 150, 300
        ]

        for column, width in enumerate(widths):

            self.privacy_table.setColumnWidth(
                column, width
            )

        layout.addWidget(self.privacy_table)

        self.privacy_status = QLabel(
            "Consultando actividad..."
        )

        self.privacy_status.setWordWrap(True)
        self.privacy_status.setTextFormat(Qt.TextFormat.PlainText)

        layout.addWidget(self.privacy_status)

        button = QPushButton(
            "Actualizar actividad"
        )

        button.clicked.connect(
            self.refresh_privacy
        )

        layout.addWidget(button)

        settings_button = QPushButton("Permisos de cámara en Windows")
        settings_button.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl("ms-settings:privacy-webcam"))
        )
        layout.addWidget(settings_button)
        history=QPushButton("Historial de cámara y micrófono")
        history.clicked.connect(lambda: self.open_privacy_history())
        layout.addWidget(history)

        self.sensor_filter.currentTextChanged.connect(
            self.render_privacy
        )

        self.privacy_filter.currentTextChanged.connect(
            self.render_privacy
        )

        return page

    def open_privacy_history(self):
        self.navigate_to(8)
        self.history_filter.setCurrentText("Todos")
        self.history_module.setCurrentText("Privacidad")
        self.history_severity.setCurrentText("Todos los niveles")
        self.history_period.setCurrentText("Todas las fechas")
        self.render_history()

    def refresh_privacy(self):

        events, errors = self.privacy_monitor.scan()

        self.privacy_events = events
        monitor = self.privacy_monitor
        mic_errors = monitor.microphone_errors
        if monitor.microphone_endpoint_count == 0:
            mic_state, mic_detail = LIMITED, "Windows no informa de dispositivos de entrada habilitados."
        elif monitor.microphone_endpoints_read == 0:
            mic_state, mic_detail = NO_DATA, "No se pudo consultar ningún dispositivo de entrada."
        else:
            mic_state = LIMITED if mic_errors else OK
            mic_detail = f"{monitor.microphone_endpoints_read} dispositivos consultados; {len(mic_errors)} incidencias."
        self.health.record("microphone", mic_state, mic_detail + (" Detalle: " + str(mic_errors[0])[:220] if mic_errors else ""))
        self.health.record("camera", NO_DATA if monitor.camera_sources_failed else LIMITED,
                           monitor.camera_source_note + " | " + monitor.camera_power.summary
                           + f" | {len(monitor.camera_errors)} incidencias. "
                           + ("Estado no confirmado." if monitor.camera_uncertain else "Señales parciales disponibles."))
        if errors:

            self.privacy_status.setText(
                "Datos incompletos: "
                f"{len(errors)} ubicaciones no consultables."
            )

            self.privacy_status.setStyleSheet(
                "color: #ffffff;"
            )

        else:

            self.privacy_status.setText(
                "Consulta activa | "
                "Cobertura parcial: sin señales no significa cámara apagada."
            )

            self.privacy_status.setStyleSheet(
                "color: #ffffff;"
            )

        self.privacy_status.setText(
            self.privacy_status.text() + "\n" + self.privacy_monitor.camera_source_note
        )
        if self.privacy_monitor.camera_uncertain:
            self.privacy_status.setStyleSheet("color: #ffffff;")
        self.privacy_status.setToolTip(
            "\n".join(errors)
        )

        power = self.privacy_monitor.camera_power
        self.power_status.setText(power.summary)
        self.render_privacy()
        self.notify_camera_power(power.new_events)

    def notify_camera_power(self, events):
        if not events or not self.power_notify.isChecked():
            return
        if not getattr(self, "alert_notifications", False):
            return
        now = monotonic()
        if now - self.power_last_toast < 30:
            return
        tray = getattr(self, "alert_tray", None)
        if tray is None:
            return
        self.power_last_toast = now
        tray.showMessage(
            "Aegis · posible actividad de cámara",
            "Una cámara salió del reposo. Esto no confirma que esté grabando vídeo. "
            "Consulta Privacidad en Aegis.",
            QSystemTrayIcon.MessageIcon.Information,
            5000
        )

    def render_privacy(self):

        camera = 0
        microphone = 0

        for event in self.privacy_events:

            if event["status"] == "Posible uso":

                if event["sensor"] == "Cámara":

                    camera += 1

                else:

                    microphone += 1

        monitor = getattr(self, "privacy_monitor", None)
        uncertain = getattr(monitor, "camera_uncertain", True)
        self.camera_label.setText("—" if camera == 0 and uncertain else str(camera))
        self.camera_label.setToolTip(
            "Cantidad de señales activas, no necesariamente aplicaciones distintas. "
            "Un cero no garantiza que no se esté usando la cámara."
        )

        self.microphone_label.setText(
            str(microphone)
        )

        self.privacy_count.setText(
            str(len(self.privacy_events))
        )

        if not self.page_active(4):
            return

        sensor = self.sensor_filter.currentText()

        status = self.privacy_filter.currentText()

        filtered = [

            event for event in self.privacy_events

            if (

                sensor == "Todos"

                or event["sensor"] == sensor
            )

            and (

                status == "Todos"

                or event["status"] == status
            )
        ]

        colors = {
            "Posible uso": "#ffffff",
            "Finalizado": "#ffffff",
            "Indeterminado": "#ffffff"
        }

        self.privacy_table.setUpdatesEnabled(
            False
        )

        self.privacy_table.setRowCount(
            len(filtered)
        )

        for row, event in enumerate(filtered):

            values = [
                event["name"],
                event["sensor"],
                event["status"],
                event["start"],
                event["stop"],
                event["path"]
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(str(value))

                item.setToolTip(str(value))

                if column == 2:

                    item.setForeground(
                        QColor(
                            colors[event["status"]]
                        )
                    )

                self.privacy_table.setItem(
                    row, column, item
                )

        self.privacy_table.setUpdatesEnabled(
            True
        )

    def closeEvent(self, event):

        self.privacy_timer.stop()

        super().closeEvent(event)
