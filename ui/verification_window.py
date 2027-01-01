
import time

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QColor

from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QComboBox,
    QPlainTextEdit,
    QTableWidgetItem,
    QAbstractItemView, QCheckBox, QHeaderView, QVBoxLayout, QWidget, QSplitter, QSizePolicy, QDialog, QTreeWidget, QTreeWidgetItem
)

from ui.history_window import HistoryWindow
from core.file_verifier import FileVerifier
from core.threat_detector import analyze_process
from core.process_monitor import process_parent_map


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

        header = self.table.horizontalHeader()
        header.setStretchLastSection(False)
        # El nombre y el estado son lo primero; los IDs lógicos son estables.
        for visual, logical in enumerate((1, 3, 0, 2, 6, 4, 5, 7)):
            header.moveSection(header.visualIndex(logical), visual)
        for col, width in enumerate((75, 220, 96, 115, 260, 320, 145, 220)):
            self.table.setColumnWidth(col, width)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for col in (4, 5, 7):
            self.table.setColumnHidden(col, True)
        self.table.setMinimumHeight(250)

        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )

        # Reorganiza los controles existentes sin alterar sus señales.
        table_index = layout.indexOf(self.table)
        layout.removeWidget(self.table)
        detail_panel = QWidget()
        detail_layout = QVBoxLayout(detail_panel)
        detail_layout.setContentsMargins(0, 4, 0, 0)
        detail_layout.setSpacing(5)
        detail_title = QLabel("Proceso seleccionado")
        detail_title.setObjectName("sectionTitle")
        detail_layout.addWidget(detail_title)
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self.table)
        splitter.addWidget(detail_panel)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 1)
        layout.insertWidget(table_index, splitter, 1)
        controls = QHBoxLayout()

        self.verification_mode = QComboBox()

        self.verification_mode.addItems([

            "Procesos por revisar",

            "Todos los ejecutables",

            "Solo manual"
        ])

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
        reputation_button = QPushButton("VirusTotal / archivo")
        reputation_button.setToolTip("Abrir Archivos para consultar VirusTotal o analizar con Defender.")
        reputation_button.clicked.connect(self.check_process_reputation)
        controls.addWidget(reputation_button)

        # Verificación automática y columnas técnicas tienen una etiqueta explícita.
        advanced = QCheckBox("Columnas técnicas")
        advanced.toggled.connect(self.toggle_process_columns)
        advanced.setToolTip("Muestra ruta, motivo y firmante en la tabla. También aparecen al seleccionar una fila.")
        extras=QHBoxLayout()
        extras.addWidget(advanced)
        tree_button=QPushButton("Árbol de procesos")
        tree_button.clicked.connect(self.open_process_tree)
        extras.addWidget(tree_button)
        trust_button=QPushButton("Configurar confianza")
        trust_button.clicked.connect(lambda:self.open_process_trust())
        extras.addWidget(trust_button); extras.addStretch()
        layout.insertLayout(table_index,extras)
        self.verification_mode.setToolTip("Controla qué ejecutables se verifican automáticamente.")
        self.verification_mode.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        # Construir cada fila directamente. QLabel pertenece al panel desde
        # su creación; no extraer widgets de un QLayoutItem temporal.
        auto_row = QHBoxLayout()
        mode_label = QLabel("Verificación automática:", detail_panel)
        auto_row.addWidget(mode_label)
        auto_row.addWidget(self.verification_mode)
        auto_row.addStretch()
        detail_layout.addLayout(controls)
        detail_layout.addLayout(auto_row)

        self.verification_status = QLabel(
            "Verificador preparado"
        )

        self.verification_status.setWordWrap(True)
        self.verification_status.setStyleSheet(
            "color: #ffffff;"
        )

        detail_layout.addWidget(self.verification_status)

        self.verification_details = QPlainTextEdit()

        self.verification_details.setReadOnly(True)

        self.verification_details.setMinimumHeight(85)

        self.verification_details.setPlaceholderText(
            "Selecciona un proceso para consultar su firma y SHA-256."
        )

        self.verification_details.setStyleSheet(

            "background-color: #212121;"

            "border: 1px solid #494949;"

            "border-radius: 2px;"

            "padding: 8px;"
        )

        detail_layout.addWidget(self.verification_details, 1)
        splitter.setSizes([450, 160])

        self.table.itemSelectionChanged.connect(
            self.update_verification_details
        )

        return page

    def open_process_tree(self):
        dialog=QDialog(self); dialog.setWindowTitle("Aegis — Árbol de procesos"); dialog.resize(760,520)
        layout=QVBoxLayout(dialog)
        note=QLabel("Vista de una muestra; un padre ausente o no verificable se muestra como raíz. No confirma el origen histórico.")
        note.setWordWrap(True); layout.addWidget(note)
        tree=QTreeWidget(); tree.setHeaderLabels(["Proceso","PID","PID padre","RAM (MiB)"]); tree.setColumnWidth(0,340)
        layout.addWidget(tree,1)
        def populate():
            rows=list(self.processes); parents=process_parent_map(rows); tree.clear()
            items={}
            for p in rows:
                item=QTreeWidgetItem([p["name"],str(p["pid"]),str(p.get("ppid") or "—"),str(p.get("ram") if p.get("ram") is not None else "—")])
                item.setToolTip(0,p.get("path","")); items[p["pid"]]=item
            for pid,item in items.items():
                if pid in parents: items[parents[pid]].addChild(item)
                else: tree.addTopLevelItem(item)
            tree.expandToDepth(1)
        refresh=QPushButton("Actualizar vista"); refresh.clicked.connect(populate); layout.addWidget(refresh)
        close=QPushButton("Cerrar"); close.clicked.connect(dialog.accept); layout.addWidget(close)
        populate(); dialog.exec()

    def open_process_trust(self):
        path=self.get_selected_path()
        self.navigate_to(28)
        if path: self.trust_page.add_path(path)

    def toggle_process_columns(self, enabled):
        for col in (4, 5, 7):
            self.table.setColumnHidden(col, not enabled)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive if enabled else QHeaderView.ResizeMode.Stretch)
        if enabled:
            self.table.setColumnWidth(1, 220)
        self.table.horizontalScrollBar().setValue(0)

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

    def render_processes(self, *_):

        if not self.page_active(1):
            return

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

        scroll_v = self.table.verticalScrollBar().value()
        scroll_h = self.table.horizontalScrollBar().value()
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

                existing = self.table.item(row, column)
                if existing is not None and existing.text() == value:
                    continue
                item = QTableWidgetItem(value)
                item.setToolTip(value)

                if column == 3:

                    colors = {

                        "Revisar": "#ffffff",

                        "Sin avisos": "#ffffff",

                        "Sin datos": "#ffffff"
                    }

                    item.setForeground(

                        QColor(
                            colors[process["status"]]
                        )
                    )

                if column == 6:

                    signature = process["signature_name"]

                    colors = {

                        "Firma válida": "#ffffff",

                        "Sin firma": "#ffffff",

                        "Firma alterada": "#ffffff",

                        "No confiable": "#ffffff"
                    }

                    item.setForeground(

                        QColor(
                            colors.get(
                                signature,
                                "#ffffff"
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

            if self.table.currentRow() != restore_row:
                self.table.selectRow(restore_row)

        else:

            self.table.clearSelection()

            self.table.setCurrentCell(-1, -1)

        self.table.verticalScrollBar().setValue(scroll_v)
        self.table.horizontalScrollBar().setValue(scroll_h)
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

    def check_process_reputation(self):
        path = self.get_selected_path()
        self.open_reputation("hash", path=path if path and path != "No disponible" else None)

    def verify_selected(self):

        path = self.get_selected_path()

        if path is None:

            self.verification_status.setText(
                "Selecciona un proceso con ruta disponible."
            )

            return

        self.manual_path = path
        self.verification_status.setText("Verificación solicitada.")
        self.refresh_verification()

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

            if self.verification_timer.interval() != 2000:
                self.verification_timer.setInterval(2000)

            self.verification_status.setText(
                "Verificador en espera"
            )

            return

        self.verification_timer.setInterval(500)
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
        row = self.table.currentRow()
        if row < 0:
            text = "Selecciona un proceso para ver su ruta, motivo y firma."
        else:
            def cell(col):
                item = self.table.item(row, col)
                return item.text() if item is not None else "—"
            text = (f"{cell(1)}  ·  PID {cell(0)}  ·  {cell(3)}\n"
                    f"Motivo: {cell(5)}\nRuta: {cell(4)}")
            path = self.get_selected_path()
            result = self.get_verification(path) if path else None
            if result is None:
                text += "\nFirma: No verificada. Usa Verificar seleccionado para comprobarla."
            else:
                text += (f"\nFirma: {self.signature_name(result)}"
                         f"\nFirmante: {result['publisher']}"
                         f"\nSHA-256: {result['sha256'] or 'No disponible'}"
                         f"\nÚltima verificación: {result['checked_at']}")
                if result.get("error"):
                    text += "\nError: " + result["error"]
        if self.verification_details.toPlainText() != text:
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
