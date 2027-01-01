
import time

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

from PySide6.QtCore import QTimer, QUrl, Qt

from PySide6.QtGui import QDesktopServices

from PySide6.QtWidgets import (
    QFrame, QGroupBox, QGridLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QMessageBox
)

from ui.terminal_event_window import TerminalEventWindow

from core.protection_check import ProtectionCheck
from core.health import coverage


class ProtectionWindow(TerminalEventWindow):

    def __init__(self):

        super().__init__()

        self.protection_checker = ProtectionCheck()

        self.protection_pool = ThreadPoolExecutor(
            max_workers=1
        )

        self.protection_future = None

        self.protection_previous = {}

        self.next_protection_check = 0

        self.protection_timer = QTimer(self)

        self.protection_timer.timeout.connect(
            self.refresh_protection
        )

        self.protection_timer.start(500)

        self.start_protection_check()

    # INTERFAZ DEL ASISTENTE

    def create_home(self):

        scroll = super().create_home()

        page = scroll.widget()

        layout = page.layout()

        panel = QGroupBox("Protección de Windows")
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(8, 8, 8, 8)
        panel_layout.setSpacing(4)

        self.protection_summary = QLabel(
            "Comprobando protección..."
        )

        self.protection_summary.setWordWrap(True)

        self.protection_summary.setStyleSheet(
            "color: #ffffff;"
            "font-size: 14px;"
            "font-weight: bold;"
        )

        panel_layout.addWidget(
            self.protection_summary
        )

        self.protection_rows = {}

        checks = [

            ("antivirus", "Protección antivirus"),

            ("updates", "Actualización del antivirus"),

            ("firewall", "Firewall de Windows"),

            ("threats", "Amenazas detectadas por Defender")
        ]

        grid = QGridLayout()
        grid.setVerticalSpacing(4)
        grid.setColumnStretch(1, 1)
        for i, (identity, name) in enumerate(checks):

            heading = QLabel(name)

            heading.setStyleSheet(
                "font-weight: bold;"
            )

            message = QLabel(
                "Esperando comprobación..."
            )

            message.setTextFormat(
                Qt.TextFormat.PlainText
            )

            message.setWordWrap(True)

            message.setStyleSheet(
                "color: #ffffff;"
            )

            message.setObjectName("readout")
            grid.addWidget(heading, i, 0)
            grid.addWidget(message, i, 1)

            self.protection_rows[identity] = message

        panel_layout.addLayout(grid)
        buttons = QHBoxLayout()

        self.protection_button = QPushButton(
            "Comprobar protección"
        )

        self.protection_button.clicked.connect(
            self.start_protection_check
        )

        buttons.addWidget(
            self.protection_button
        )

        security_button = QPushButton(
            "Abrir Seguridad de Windows"
        )

        security_button.clicked.connect(
            self.open_windows_security
        )

        buttons.addWidget(security_button)

        panel_layout.addLayout(buttons)

        self.protection_time = QLabel(
            "Todavía no se ha completado una comprobación."
        )

        self.protection_time.setWordWrap(True)

        self.protection_time.setStyleSheet(
            "color: #ffffff;"
        )

        panel_layout.addWidget(
            self.protection_time
        )

        layout.insertWidget(2, panel)

        return scroll

    # COMPROBACIONES EN SEGUNDO PLANO

    def start_protection_check(self):

        if self.protection_future is not None:

            return

        self.protection_summary.setText(
            "Comprobando protección..."
        )

        self.protection_summary.setStyleSheet(
            "color: #ffffff;"
            "font-size: 14px;"
            "font-weight: bold;"
        )

        self.protection_button.setEnabled(False)

        self.protection_future = (

            self.protection_pool.submit(

                self.protection_checker.scan
            )
        )

    def refresh_protection(self):

        if self.protection_future is None:

            if time.monotonic() >= self.next_protection_check:

                self.start_protection_check()

            return

        if not self.protection_future.done():

            return

        try:

            results = (
                self.protection_future.result()
            )

        except Exception:

            results = []

        self.protection_future = None

        self.next_protection_check = (

            time.monotonic() + 300
        )

        self.protection_button.setEnabled(True)

        # Estado de la consulta, no del antivirus: un resultado "Revisar"
        # también es una lectura válida que se explica en Protección.
        confirmed = len({r["id"] for r in results
                         if r["id"] in self.protection_rows and r["state"] in ("Correcto", "Revisar")})
        self.health.record("protection", coverage(confirmed, len(self.protection_rows)),
                           f"{confirmed}/{len(self.protection_rows)} comprobaciones con resultado interpretable. Revisa Protección para conocer el estado real.")
        self.show_protection_results(results)

    # EXPLICAR LOS RESULTADOS

    def show_protection_results(self, results):

        warnings = 0

        unknown = 0

        colors = {

            "Correcto": "#ffffff",

            "Revisar": "#ffffff",

            "Desconocido": "#ffffff"
        }

        if not results:

            for label in self.protection_rows.values():

                label.setText(
                    "Comprobación no disponible."
                )

                label.setStyleSheet(
                    "color: #ffffff;"
                )

            self.protection_summary.setText(
                "No se pudo comprobar la protección."
            )

            self.protection_time.setText(
                "Último intento: "
                + datetime.now().strftime("%H:%M:%S")
            )

            return

        for result in results:

            state = result["state"]

            identity = result["id"]

            label = self.protection_rows[identity]

            label.setText(

                state + " — " + result["message"]
            )

            label.setStyleSheet(

                f"color: {colors[state]};"
            )

            if state == "Revisar":

                warnings += 1

                previous = self.protection_previous.get(

                    identity
                )

                if previous != (

                    state,

                    result["message"]
                ):

                    self.event_store.add(

                        "Protección",

                        "Revisar",

                        result["title"],

                        result["message"]
                    )

            elif state == "Desconocido":

                unknown += 1

            self.protection_previous[identity] = (

                state,

                result["message"]
            )

        if warnings:

            summary = (

                f"{warnings} comprobaciones requieren atención"
            )

            color = "#ffffff"

        elif unknown:

            summary = (

                "No se pudo confirmar toda la protección"
            )

            color = "#ffffff"

        else:

            summary = (

                "Las protecciones comprobadas están activas"
            )

            color = "#ffffff"

        self.protection_summary.setText(summary)

        self.protection_summary.setStyleSheet(

            f"color: {color};"

            "font-size: 14px;"

            "font-weight: bold;"
        )

        self.protection_time.setText(

            "Última comprobación: "

            + datetime.now().strftime("%H:%M:%S")

            + " | Actualización automática cada 5 minutos"
        )

    # ABRIR LA CONFIGURACION DE SEGURIDAD

    def open_windows_security(self):

        opened = QDesktopServices.openUrl(

            QUrl("ms-settings:windowsdefender")
        )

        if not opened:

            QMessageBox.information(

                self,

                "Seguridad de Windows",

                "Abre el menú Inicio y busca "
                "'Seguridad de Windows'."
            )

    def closeEvent(self, event):

        self.protection_timer.stop()

        self.protection_pool.shutdown(

            wait=False,

            cancel_futures=True
        )

        super().closeEvent(event)
