
import json

from PySide6.QtCore import QProcess

from PySide6.QtWidgets import (
    QFrame,
    QVBoxLayout,
    QLabel,
    QPushButton,
    QProgressBar,
    QMessageBox
)

from ui.protection_window import ProtectionWindow
from core.quick_scan import QuickScan


class ScanWindow(ProtectionWindow):

    def __init__(self):

        super().__init__()

        self.quick_scan = QuickScan()

        self.leaving = False

        self.scan_process = QProcess(self)

        self.scan_process.started.connect(
            self.scan_started
        )

        self.scan_process.finished.connect(
            self.scan_finished
        )

        self.scan_process.errorOccurred.connect(
            self.scan_error
        )

    # PANEL DE ANALISIS

    def create_home(self):

        scroll = super().create_home()

        layout = scroll.widget().layout()

        panel = QFrame()

        panel.setObjectName("panel")

        panel_layout = QVBoxLayout(panel)

        panel_layout.setContentsMargins(
            20, 20, 20, 20
        )

        title = QLabel(
            "Análisis rápido de seguridad"
        )

        title.setStyleSheet(

            "font-size: 20px;"

            "font-weight: bold;"
        )

        panel_layout.addWidget(title)

        description = QLabel(

            "Utiliza Microsoft Defender para buscar "

            "amenazas en las ubicaciones "

            "que comprueba su análisis rápido."
        )

        description.setWordWrap(True)

        description.setStyleSheet(
            "color: #94a3b8;"
        )

        panel_layout.addWidget(description)

        self.scan_button = QPushButton(
            "Iniciar análisis rápido"
        )

        self.scan_button.setStyleSheet(

            "background-color: #167a99;"

            "color: white;"

            "border-radius: 8px;"

            "padding: 14px;"

            "font-weight: bold;"
        )

        self.scan_button.clicked.connect(
            self.start_quick_scan
        )

        panel_layout.addWidget(
            self.scan_button
        )

        self.scan_progress = QProgressBar()

        self.scan_progress.setRange(0, 0)

        self.scan_progress.setTextVisible(False)

        self.scan_progress.setFixedHeight(8)

        self.scan_progress.setStyleSheet("""

            QProgressBar {
                background: #102737;
                border: none;
                border-radius: 4px;
            }

            QProgressBar::chunk {
                background: #56d9f4;
                border-radius: 4px;
            }

        """)

        self.scan_progress.hide()

        panel_layout.addWidget(
            self.scan_progress
        )

        self.scan_status = QLabel(
            "Listo para analizar el equipo."
        )

        self.scan_status.setWordWrap(True)

        self.scan_status.setStyleSheet(
            "color: #94a3b8;"
        )

        panel_layout.addWidget(
            self.scan_status
        )

        layout.insertWidget(3, panel)

        return scroll

    # INICIAR ANALISIS

    def start_quick_scan(self):

        if self.scan_process.state() != (
            QProcess.ProcessState.NotRunning
        ):

            return

        answer = QMessageBox.question(

            self,

            "Análisis rápido",

            "Aegis solicitará un análisis rápido "
            "a Microsoft Defender.\n\n"

            "Puede consumir recursos temporalmente "
            "y Defender podría poner amenazas en "
            "cuarentena según su configuración.\n\n"

            "¿Deseas continuar?"
        )

        if answer != QMessageBox.StandardButton.Yes:

            return

        self.scan_button.setEnabled(False)

        self.scan_progress.show()

        self.scan_status.setText(
            "Solicitando análisis a Windows..."
        )

        self.scan_status.setStyleSheet(
            "color: #56d9f4;"
        )

        self.scan_process.start(

            self.quick_scan.get_program(),

            self.quick_scan.get_arguments()
        )

    def scan_started(self):

        self.scan_status.setText(

            "Solicitud en curso. Esperando la "
            "confirmación de Microsoft Defender."
        )

        self.event_store.add(

            "Protección",

            "Info",

            "Análisis rápido solicitado",

            "Aegis solicitó un análisis "
            "a Microsoft Defender."
        )

    # RESULTADO DEL ANALISIS

    def scan_finished(
        self, exit_code, exit_status
    ):

        if self.leaving:

            return

        self.scan_progress.hide()

        self.scan_button.setEnabled(True)

        output = bytes(

            self.scan_process.readAllStandardOutput()

        ).decode(

            "utf-8",

            errors="replace"

        ).strip()

        error = bytes(

            self.scan_process.readAllStandardError()

        ).decode(

            "utf-8",

            errors="replace"
        )

        try:

            if exit_code != 0:

                raise RuntimeError(error)

            result = json.loads(output)

        except Exception:

            result = {

                "State": "Unknown",

                "Message": (
                    "No fue posible confirmar el resultado. "
                    "Revisa Seguridad de Windows."
                ),

                "Threats": None
            }

        state = result.get("State")

        message = result.get(

            "Message",

            "Resultado no disponible."
        )

        threats = result.get("Threats")

        if threats:

            if isinstance(threats, str):

                threats = [threats]

            message += (

                "\nDefender informa de amenazas activas: "

                + ", ".join(threats)

                + ". Abre Seguridad de Windows "
                "para revisar las acciones recomendadas."
            )

            color = "#f59e0b"

            level = "Revisar"

        elif state == "Completed":

            if threats == []:

                message += (

                    "\nDefender no informa "
                    "de amenazas activas."
                )

            else:

                message += (

                    "\nNo se pudo consultar "
                    "el estado de las amenazas."
                )

            color = "#22c55e" if threats == [] else "#94a3b8"

            level = "Info"

        else:

            color = "#f59e0b"

            level = "Info"

        self.scan_status.setText(message)

        self.scan_status.setStyleSheet(
            f"color: {color};"
        )

        self.scan_status.setToolTip(
            result.get("Detail", "")
        )

        self.event_store.add(

            "Protección",

            level,

            "Resultado del análisis rápido",

            message,
            priority="Crítico" if threats else None
        )

        self.start_protection_check()

        self.refresh()

    # ERRORES

    def scan_error(self, error):

        self.scan_progress.hide()

        self.scan_button.setEnabled(True)

        self.scan_status.setText(

            "No se pudo ejecutar el análisis. "
            "Prueba desde Seguridad de Windows."
        )

        self.scan_status.setStyleSheet(
            "color: #f59e0b;"
        )

        self.scan_status.setToolTip(
            self.scan_process.errorString()
        )

    # CERRAR ATLAS

    def closeEvent(self, event):

        if self.scan_process.state() != (
            QProcess.ProcessState.NotRunning
        ):

            answer = QMessageBox.question(

                self,

                "Análisis pendiente",

                "Aegis sigue esperando la confirmación "
                "del análisis.\n\n"

                "Si sales, Aegis dejará de supervisarlo. "
                "Comprueba su estado después en "
                "Seguridad de Windows.\n\n"

                "¿Deseas salir?"
            )

            if answer != QMessageBox.StandardButton.Yes:

                event.ignore()

                return

            self.leaving = True

            self.scan_process.kill()

            self.scan_process.waitForFinished(1000)

        super().closeEvent(event)
