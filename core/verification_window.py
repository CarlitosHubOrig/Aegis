
import time

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

from PySide6.QtCore import QTimer
from PySide6.QtGui import QColor

from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QComboBox,
    QPlainTextEdit,
    QTableWidgetItem,
    QAbstractItemView
)

from ui.history_window import HistoryWindow
from core.file_verifier import FileVerifier
from core.threat_detector import analyze_process


class VerificationWindow(HistoryWindow):

    CACHE_SECONDS = 900

    def __init__(self):

        super().__init__()

        self.verifier = FileVerifier()

        self.verification_pool = ThreadPoolExecutor(
            max_workers=1
        )

        self.verification_timer = QTimer(self)

        self.verification_timer.timeout.connect(
            self.refresh_verification
        )

        self.verification_timer.start(500)

    # INTERFAZ

    def create_process_page(self):

        self.file_cache = {}

        self.verification_job = None

        self.manual_path = None

        page = super().create_process_page()

        layout = page.layout()

        self.table.setColumnCount(8)

        self.table.setHorizontalHeaderLabels([

            "PID",

            "Proceso",

            "RAM (MB)",

            "Estado",

            "Ruta",

            "Motivo",

            "Firma digital",

            "Firmante"
        ])

        self.table.setColumnWidth(6, 145)

        self.table.setColumnWidth(7, 220)

        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )

        controls = QHBoxLayout()

        self.verification_mode = QComboBox()

        self.verification_mode.addItems([

            "Procesos por revisar",

            "Todos los ejecutables",

            "Solo manual"
        ])

        controls.addWidget(
            self.verification_mode
        )

        verify_button = QPushButton(
            "Verificar seleccionado"
        )

        verify_button.clicked.connect(
            self.verify_selected
        )

        controls.addWidget(verify_button)

        copy_button = QPushButton(
            "Copiar SHA-256"
        )

        copy_button.clicked.connect(
            self.copy_hash
        )

        controls.addWidget(copy_button)

        layout.addLayout(controls)

        self.verification_status = QLabel(
            "Verificador preparado"
        )

        self.verification_status.setStyleSheet(
            "color: #94a3b8;"
        )

        layout.addWidget(
            self.verification_status
        )

        self.verification_details = QPlainTextEdit()

        self.verification_details.setReadOnly(True)

        self.verification_details.setMaximumHeight(
            110
        )

        self.verification_details.setPlaceholderText(
            "Selecciona un proceso para consultar su firma y SHA-256."
        )

        self.verification_details.setStyleSheet(

            "background-color: #0c1c29;"

            "border: 1px solid #284654;"

            "border-radius: 6px;"

            "padding: 8px;"
        )

        layout.addWidget(
            self.verification_details
        )

        self.table.itemSelectionChanged.connect(
            self.update_verification_details
        )

        return page

    # RESULTADOS GUARDADOS EN CACHE

    def get_verification(self, path):

        cached = self.file_cache.get(
            path.casefold()
        )

        if cached is None:

            return None

        return cached[1]

    def signature_name(self, result):

        if result is None:

            return "Sin analizar"

        if result.get("error"):

            return "No concluyente"

        names = {

            "Valid": "Firma válida",

            "NotSigned": "Sin firma",

            "HashMismatch": "Firma alterada",

            "NotTrusted": "No confiable",

            "UnknownError": "Indeterminada",

            "NotSupportedFileFormat": "No compatible"
        }

        return names.get(

            result["signature"],

            result["signature"]
        )

    # ANALIZAR PROCESOS

    def render_processes(self):

        search = self.search.text().lower()

        selected_filter = (
            self.process_filter.currentText()
        )

        selected_row = self.table.currentRow()

        selected_pid = None
        selected_path = None

        if selected_row >= 0:

            pid_item = self.table.item(
                selected_row, 0
            )

            path_item = self.table.item(
                selected_row, 4
            )

            if pid_item is not None:

                selected_pid = pid_item.text()

            if path_item is not None:

                selected_path = path_item.text()

        counts = {

            "Revisar": 0,

            "Sin avisos": 0,

            "Sin datos": 0
        }

        filtered = []

        for process in self.processes:

            analysis = analyze_process(process)

            verification = self.get_verification(
                process["path"]
            )

            signature = self.signature_name(
                verification
            )

            if (

                verification is not None

                and not verification.get("error")

                and verification["signature"] in (

                    "HashMismatch",

                    "NotTrusted"
                )
            ):

                analysis["status"] = "Revisar"

                analysis["reason"] += (

                    " | Verificación de firma: "

                    + signature
                )

            counts[analysis["status"]] += 1

            matches_search = search in " ".join([

                process["name"],

                str(process["pid"]),

                process["path"],

                signature

            ]).lower()

            matches_filter = (

                selected_filter == "Todos"

                or analysis["status"] == selected_filter
            )

            if matches_search and matches_filter:

                filtered.append({

                    **process,

                    **analysis,

                    "verification": verification,

                    "signature_name": signature
                })

        priority = {

            "Revisar": 0,

            "Sin datos": 1,

            "Sin avisos": 2
        }

        filtered.sort(

            key=lambda process:

            priority[process["status"]]
        )

        self.review_label.setText(
            str(counts["Revisar"])
        )

        self.normal_label.setText(
            str(counts["Sin avisos"])
        )

        self.unavailable_label.setText(
            str(counts["Sin datos"])
        )

        self.table.blockSignals(True)

        self.table.setUpdatesEnabled(False)

        self.table.setRowCount(
            len(filtered)
        )

        restore_row = None

        for row, process in enumerate(filtered):

            verification = process["verification"]

            ram = process["ram"]

            publisher = (

                verification["publisher"]

                if verification is not None

                else "—"
            )

            values = [

                str(process["pid"]),

                process["name"],

                f"{ram:.2f}" if ram is not None
                else "N/D",

                process["status"],

                process["path"],

                process["reason"],

                process["signature_name"],

                publisher
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(value)

                item.setToolTip(value)

                if column == 3:

                    colors = {

                        "Revisar": "#f59e0b",

                        "Sin avisos": "#22c55e",

                        "Sin datos": "#94a3b8"
                    }

                    item.setForeground(

                        QColor(
                            colors[process["status"]]
                        )
                    )

                if column == 6:

                    signature = process["signature_name"]

                    colors = {

                        "Firma válida": "#22c55e",

                        "Sin firma": "#f59e0b",

                        "Firma alterada": "#f87171",

                        "No confiable": "#f59e0b"
                    }

                    item.setForeground(

                        QColor(
                            colors.get(
                                signature,
                                "#94a3b8"
                            )
                        )
                    )

                self.table.setItem(
                    row, column, item
                )

            if (

                str(process["pid"]) == selected_pid

                and process["path"] == selected_path
            ):

                restore_row = row

        if restore_row is not None:

            self.table.selectRow(restore_row)

        else:

            self.table.clearSelection()

            self.table.setCurrentCell(-1, -1)

        self.table.setUpdatesEnabled(True)

        self.table.blockSignals(False)

        self.security_status.setText(

            f"Procesos analizados: {len(self.processes)}"

            f" | Por revisar: {counts['Revisar']}"

            f" | Archivos verificados: {len(self.file_cache)}"
        )

        self.update_verification_details()

    # SELECCION MANUAL

    def get_selected_path(self):

        row = self.table.currentRow()

        if row < 0:

            return None

        item = self.table.item(row, 4)

        if item is None:

            return None

        path = item.text()

        if not path or path == "No disponible":

            return None

        return path

    def verify_selected(self):

        path = self.get_selected_path()

        if path is None:

            self.verification_status.setText(
                "Selecciona un proceso con ruta disponible."
            )

            return

        self.manual_path = path

        self.verification_status.setText(
            "Verificación solicitada."
        )

    # VERIFICACION AUTOMATICA

    def get_next_path(self):

        if self.manual_path is not None:

            path = self.manual_path

            self.manual_path = None

            return path

        mode = self.verification_mode.currentText()

        if mode == "Solo manual":

            return None

        now = time.monotonic()

        for process in self.processes:

            path = process["path"]

            if not path or path == "No disponible":

                continue

            if mode == "Procesos por revisar":

                result = analyze_process(process)

                if result["status"] != "Revisar":

                    continue

            cached = self.file_cache.get(
                path.casefold()
            )

            if cached is not None:

                age = now - cached[0]

                if age < self.CACHE_SECONDS:

                    continue

            return path

        return None

    def refresh_verification(self):

        if self.verification_job is not None:

            path, future = self.verification_job

            if not future.done():

                return

            try:

                result = future.result()

            except Exception as error:

                result = {

                    "file": path,

                    "path": path,

                    "signature": "No comprobada",

                    "publisher": "No disponible",

                    "sha256": None,

                    "error": str(error)
                }

            result["checked_at"] = (

                datetime.now().strftime(
                    "%d/%m/%Y %H:%M:%S"
                )
            )

            previous = self.get_verification(path)

            self.file_cache[path.casefold()] = (

                time.monotonic(),

                result
            )

            if (

                not result.get("error")

                and result["signature"] in (

                    "HashMismatch",

                    "NotTrusted"
                )

                and (

                    previous is None

                    or previous["signature"]
                    != result["signature"]
                )
            ):

                self.event_store.add(

                    "Procesos",

                    "Revisar",

                    "Verificación de firma",

                    result["file"]

                    + ": "

                    + self.signature_name(result)
                )

            self.verification_job = None

            self.render_processes()

        path = self.get_next_path()

        if path is None:

            self.verification_status.setText(
                "Verificador en espera"
            )

            return

        future = self.verification_pool.submit(

            self.verifier.analyze,

            path
        )

        self.verification_job = (

            path,

            future
        )

        self.verification_status.setText(
            "Verificando: " + path
        )

    # MOSTRAR INFORMACION DETALLADA

    def update_verification_details(self):

        path = self.get_selected_path()

        if path is None:

            self.verification_details.clear()

            return

        result = self.get_verification(path)

        if result is None:

            self.verification_details.setPlainText(

                "Este archivo todavía no ha sido verificado."
            )

            return

        text = (

            f"Firma: {self.signature_name(result)}\n"

            f"Firmante: {result['publisher']}\n"

            f"SHA-256: {result['sha256'] or 'No disponible'}\n"

            f"Última verificación: {result['checked_at']}"
        )

        if result.get("error"):

            text += (

                "\nError: " + result["error"]
            )

        self.verification_details.setPlainText(text)

    def copy_hash(self):

        path = self.get_selected_path()

        if path is None:

            return

        result = self.get_verification(path)

        if result and result.get("sha256"):

            QApplication.clipboard().setText(
                result["sha256"]
            )

            self.verification_status.setText(
                "SHA-256 copiado al portapapeles."
            )

    def closeEvent(self, event):

        self.verification_timer.stop()

        self.verification_pool.shutdown(

            wait=False,

            cancel_futures=True
        )

        super().closeEvent(event)
