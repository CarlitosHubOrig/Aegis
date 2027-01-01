
from datetime import datetime
from time import monotonic

from PySide6.QtCore import QTimer, Qt, QEvent
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QHBoxLayout,
    QVBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QTabBar, QScrollArea, QDialog, QPlainTextEdit, QAbstractItemView,
    QGroupBox,
    QStackedWidget,
    QFrame,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QLineEdit,
    QComboBox,
    QCheckBox, QMenu,
    QMessageBox
)

from core.process_monitor import (
    get_processes,
    get_system_info
)

from core.terminal_monitor import TerminalMonitor
from ui.styles import STYLE
from core.presentation import NAV_TABS, PAGE_TAB, should_render
from core.inventory import SOURCES
from ui.brand import aegis_icon
from core.version import VERSION_LABEL
from core.health import HealthTracker, OK, LIMITED, NO_DATA


class MainWindow(QMainWindow):

    def __init__(self):

        super().__init__()

        self.setWindowTitle("Aegis — " + VERSION_LABEL)
        self.resize(1200, 560)
        self.setMinimumSize(650, 440)
        self.setWindowIcon(aegis_icon())
        self.setStyleSheet(STYLE)

        self.health = HealthTracker()
        self.processes = []
        self.process_snapshot_at = None
        self.terminal_monitor = TerminalMonitor()
        self.menu = ["Inicio", "Procesos", "Terminal", "Registro", "Privacidad",
                     "Conexiones", "Tráfico", "Enlaces", "Historial", "Ajustes",
                     "Asistente", "Protección", "Archivos", "Arranque", "Auditoría", "USB", "Acceso remoto", "Diagnóstico"]
        self.menu += [title for page,title,_,_ in SOURCES.values()] + ["Confianza"]
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(6, 6, 6, 5)
        layout.setSpacing(0)
        self.tabs = self.create_tabs(container)
        layout.addWidget(self.tabs)

        self.pages = QStackedWidget()
        self.pages.setObjectName("workspace")
        self.add_workspace_page(self.create_home())
        self.add_workspace_page(self.create_process_page())
        self.add_workspace_page(self.create_terminal_page())
        for name in self.menu[3:]:
            self.add_workspace_page(self.create_placeholder(name))
        self.pages.currentChanged.connect(self.sync_navigation)
        self.tabs.currentChanged.connect(self.select_tab)
        layout.addWidget(self.pages, 1)
        status = QFrame()
        status.setObjectName("statusStrip")
        footer = QHBoxLayout(status)
        footer.setContentsMargins(6, 2, 6, 2)
        self.status_monitor = QLabel("Supervisión activa")
        self.status_monitor.setStyleSheet("color: #ffffff;")
        footer.addWidget(self.status_monitor)
        footer.addStretch()
        version = QLabel(VERSION_LABEL)
        version.setStyleSheet("color: #ffffff;")
        footer.addWidget(version)
        tools = QPushButton("Herramientas")
        tools.setMenu(self.create_tools_menu(tools))
        footer.addWidget(tools)
        close = QPushButton("Cerrar")
        close.setToolTip("Oculta Aegis en la bandeja si está disponible.")
        close.clicked.connect(self.close)
        footer.addWidget(close)
        layout.addWidget(status)
        self.setCentralWidget(container)
        self.sync_navigation(0)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(3000)

        self.terminal_timer = QTimer(self)

        self.terminal_timer.timeout.connect(
            self.refresh_terminals
        )

        self.terminal_timer.start(1000)

        self.refresh()
        self.refresh_terminals()

    def create_tabs(self, container):
        tabs = QTabBar(container)
        tabs.setObjectName("mainTabs")
        tabs.setDrawBase(True)
        tabs.setExpanding(False)
        tabs.setMovable(False)
        tabs.setUsesScrollButtons(True)
        tabs.setElideMode(Qt.TextElideMode.ElideNone)
        tabs.setAccessibleName("Secciones de Aegis")
        self.tab_by_page = PAGE_TAB.copy()
        for page, title in NAV_TABS:
            position = tabs.addTab(title)
            tabs.setTabData(position, page)
        return tabs

    def create_tools_menu(self, parent):
        menu = QMenu(parent)
        menu.addAction("Diagnóstico", lambda: self.navigate_to(17))
        menu.addAction("Ajustes", lambda: self.navigate_to(9))
        return menu

    def add_workspace_page(self, page):
        # Las páginas con mucho contenido pueden desplazarse sin aplastar tablas.
        for table in page.findChildren(QTableWidget):
            if table.maximumHeight() > 200:
                table.setMinimumHeight(max(155, table.minimumHeight()))
            table.verticalHeader().hide()
            table.verticalHeader().setDefaultSectionSize(25)
            table.setWordWrap(False)
            if table is not getattr(self, "table", None):
                table.horizontalHeader().setStretchLastSection(True)
            table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
            table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
            table.setToolTip("Doble clic en una fila para ver todos sus datos.")
            table.cellDoubleClicked.connect(
                lambda row, col, t=table: self.show_table_row(t, row)
            )
        for attr, order, hidden, widths, stretch in (
            ("terminal_table", (3, 6, 4, 0, 5, 7, 2, 1, 8, 9),
             (2, 1, 8, 9), {3: 150, 6: 100, 4: 130, 0: 150, 5: 90, 7: 120}, 3),
            ("registry_table", (1, 3, 2, 0, 6, 4, 5),
             (4, 5, 6), {1: 110, 3: 180, 2: 250, 0: 150}, 2),
            ("privacy_table", (0, 1, 2, 3, 4, 5),
             (5,), {0: 190, 1: 115, 2: 120, 3: 150, 4: 150}, 0),
            ("history_table", (3, 2, 1, 0, 4, 5),
             (4, 5), {3: 250, 2: 140, 1: 110, 0: 150}, 3),
        ):
            table = getattr(self, attr, None)
            if table is not None and page.isAncestorOf(table) and table.columnCount() == len(order):
                self.compact_table(page, table, order, hidden, widths, stretch)
        if isinstance(page, QScrollArea):
            wrapper = page
        else:
            wrapper = QScrollArea()
            wrapper.setWidgetResizable(True)
            wrapper.setWidget(page)
        wrapper.setFrameShape(QFrame.Shape.NoFrame)
        self.pages.addWidget(wrapper)

    def compact_table(self, page, table, order, hidden, widths, stretch):
        layout = page.layout()
        index = layout.indexOf(table)
        if index < 0:
            return
        header = table.horizontalHeader()
        header.setStretchLastSection(False)
        for position, column in enumerate(order):
            header.moveSection(header.visualIndex(column), position)
        for column, width in widths.items():
            table.setColumnWidth(column, width)
        controls = QHBoxLayout()
        show = QCheckBox("Columnas técnicas")
        controls.addWidget(show)
        hint = QLabel("Doble clic en una fila para ver el detalle completo")
        hint.setObjectName("muted")
        hint.setWordWrap(True)
        controls.addWidget(hint, 1)
        layout.insertLayout(index, controls)
        layout.setStretch(index + 1, 1)
        def apply(expanded):
            for column in hidden:
                table.setColumnHidden(column, not expanded)
            header.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Interactive if expanded else QHeaderView.ResizeMode.Stretch)
            if expanded:
                table.setColumnWidth(stretch, widths[stretch])
            table.horizontalScrollBar().setValue(0)
        show.toggled.connect(apply)
        apply(False)

    def show_table_row(self, table, row):
        # Copia de los datos en el instante del clic; no se ejecuta ninguna acción.
        parts = []
        for column in range(table.columnCount()):
            heading = table.horizontalHeaderItem(column)
            item = table.item(row, column)
            if item is not None:
                parts.append(f"{heading.text() if heading else column + 1}: {item.text()}")
        dialog = QDialog(self)
        dialog.setWindowTitle("Aegis — Detalles de la fila")
        dialog.resize(650, 420)
        layout = QVBoxLayout(dialog)
        detail = QPlainTextEdit()
        detail.setReadOnly(True)
        detail.setPlainText("\n\n".join(parts))
        layout.addWidget(detail)
        close = QPushButton("Cerrar")
        close.clicked.connect(dialog.accept)
        layout.addWidget(close)
        dialog.exec()

    def navigate_to(self, index):
        if 0 <= index < self.pages.count():
            if self.pages.currentIndex() == index:
                self.sync_navigation(index)
            else:
                self.pages.setCurrentIndex(index)

    def select_tab(self, position):
        if 0 <= position < self.tabs.count():
            self.navigate_to(self.tabs.tabData(position))

    def sync_navigation(self, index):
        position = PAGE_TAB.get(index)
        if position is not None:
            previous = self.tabs.blockSignals(True)
            try:
                self.tabs.setCurrentIndex(position)
            finally:
                self.tabs.blockSignals(previous)
        if getattr(self, "_presentation_ready", False):
            self.refresh_current_page()

    def page_active(self, index):
        return should_render(self.pages.currentIndex(), index,
                             self.isMinimized() or getattr(self, "_background_hidden", False))

    def refresh_current_page(self):
        if self.isMinimized() or getattr(self, "_background_hidden", False):
            return
        method = {1: "render_processes", 2: "render_terminals", 3: "render_registry",
                  4: "render_privacy", 5: "render_network", 6: "render_traffic",
                  8: "render_history"}.get(self.pages.currentIndex())
        if method:
            getattr(self, method)()

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange and getattr(self, "_presentation_ready", False):
            if not self.isMinimized():
                QTimer.singleShot(0, self.refresh_current_page)

    # FUNCIONES DE INTERFAZ

    def create_title(self, text):

        label = QLabel(text)

        label.setStyleSheet(
            "font-size: 14px;"
            "font-weight: 600;"
        )

        return label

    def create_metric(self, grid, name, row, column):
        group = QGroupBox(name)
        layout = QVBoxLayout(group)
        layout.setContentsMargins(7, 4, 7, 4)
        value = QLabel("—")
        value.setStyleSheet("font-size: 13px; font-weight: 600;")
        value.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(value)
        grid.addWidget(group, row, column)
        return value

    # PAGINA DE INICIO

    def create_home(self):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            12, 12, 12, 12
        )

        layout.addWidget(
            self.create_title("Vista general")
        )

        subtitle = QLabel(
            "Monitorización del sistema"
        )

        subtitle.setStyleSheet("color: #ffffff;")

        layout.addWidget(subtitle)
        layout.addSpacing(20)

        grid = QGridLayout()

        self.cpu_label = self.create_metric(
            grid, "Uso de CPU", 0, 0
        )

        self.ram_label = self.create_metric(
            grid, "Uso de RAM", 0, 1
        )

        self.process_label = self.create_metric(
            grid, "Procesos activos", 1, 0
        )

        self.terminal_count_label = self.create_metric(
            grid, "Terminales activas", 1, 1
        )

        layout.addLayout(grid)
        layout.addSpacing(20)

        status = QLabel(
            "Monitor de procesos: activo\n\n"
            "Monitor de terminal: activo\n\n"
            "Historial de terminales: disponible\n\n"
            "Monitor de registro: pendiente\n\n"
            "Monitor de privacidad: pendiente\n\n"
            "Monitor de red: pendiente"
        )

        status.setStyleSheet(
            "background-color: #202020;"
            "padding: 20px;"
            "border-radius: 1px;"
        )

        layout.addWidget(status)
        layout.addStretch()

        return page

    # MONITOR DE PROCESOS

    def create_process_page(self):

        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)

        self.search = QLineEdit()

        self.search.setPlaceholderText(
            "Buscar proceso, PID o ruta..."
        )

        self.search.textChanged.connect(
            self.render_processes
        )

        self.table = QTableWidget()
        self.table.setColumnCount(4)

        self.table.setHorizontalHeaderLabels([
            "PID",
            "Proceso",
            "RAM (MB)",
            "Ruta del ejecutable"
        ])

        self.table.setAlternatingRowColors(True)

        self.table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        header = self.table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )

        header.setStretchLastSection(True)

        self.table.setColumnWidth(0, 75)
        self.table.setColumnWidth(1, 180)
        self.table.setColumnWidth(2, 100)

        button = QPushButton("Actualizar")

        button.clicked.connect(self.refresh)

        layout.addWidget(
            self.create_title("Monitor de procesos")
        )

        layout.addWidget(self.search)
        layout.addWidget(self.table)
        layout.addWidget(button)

        return page

    # MONITOR DE TERMINALES

    def create_terminal_page(self):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            12, 12, 12, 12
        )

        layout.addWidget(
            self.create_title("Monitor de terminales")
        )

        description = QLabel(
            "Historial de ejecuciones de CMD y PowerShell"
        )

        description.setStyleSheet("color: #ffffff;")

        layout.addWidget(description)

        grid = QGridLayout()

        self.active_label = self.create_metric(
            grid, "Activas", 0, 0
        )

        self.finished_label = self.create_metric(
            grid, "Finalizadas", 0, 1
        )

        self.unknown_label = self.create_metric(
            grid, "Sin seguimiento", 0, 2
        )

        layout.addLayout(grid)

        tools = QHBoxLayout()

        self.terminal_filter = QComboBox()

        self.terminal_filter.addItems([
            "Todas",
            "Activo",
            "Finalizado",
            "Sin seguimiento"
        ])

        self.terminal_filter.setStyleSheet(
            "background-color: #323232;"
            "padding: 10px;"
            "border-radius: 2px;"
        )

        self.terminal_filter.currentTextChanged.connect(
            self.render_terminals
        )

        tools.addWidget(self.terminal_filter)

        capture = QCheckBox(
            "Mostrar argumentos de ejecución"
        )

        capture.toggled.connect(
            self.terminal_monitor.set_capture_commands
        )

        tools.addWidget(capture)
        tools.addStretch()

        layout.addLayout(tools)

        self.terminal_table = QTableWidget()
        self.terminal_table.setColumnCount(9)

        self.terminal_table.setHorizontalHeaderLabels([
            "Inicio",
            "Cierre detectado",
            "PID",
            "Proceso",
            "Origen",
            "Duración",
            "Estado",
            "Aviso",
            "Ruta / argumentos"
        ])

        self.terminal_table.setAlternatingRowColors(
            True
        )

        self.terminal_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        widths = [
            145, 145, 70, 145, 140,
            90, 125, 140, 300
        ]

        for column, width in enumerate(widths):

            self.terminal_table.setColumnWidth(
                column, width
            )

        layout.addWidget(self.terminal_table)

        self.terminal_status = QLabel(
            "Monitor activo"
        )

        self.terminal_status.setWordWrap(True)
        self.terminal_status.setStyleSheet(
            "color: #ffffff;"
        )

        layout.addWidget(self.terminal_status)

        clear_button = QPushButton(
            "Borrar registros no activos"
        )

        clear_button.clicked.connect(
            self.clear_terminal_history
        )

        layout.addWidget(clear_button)

        return page

    # MODULOS PENDIENTES

    def create_placeholder(self, name):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            12, 12, 12, 12
        )

        layout.addWidget(
            self.create_title(name)
        )

        description = QLabel(
            "Este módulo está en desarrollo."
        )

        description.setStyleSheet("color: #ffffff;")

        layout.addWidget(description)
        layout.addStretch()

        return page

    # ACTUALIZACION DEL SISTEMA

    def refresh(self):

        info = get_system_info()

        self.cpu_label.setText(
            f"{info['cpu']}%"
        )

        self.ram_label.setText(
            f"{info['ram']}%"
        )

        self.process_label.setText(
            str(info["processes"])
        )

        self.processes = get_processes()
        self.process_snapshot_at = monotonic()
        count = len(self.processes)
        unknown = sum(p["path"] == "No disponible" for p in self.processes)
        state = NO_DATA if not count else LIMITED if unknown == count else OK
        self.health.record("process", state,
                           f"{count} procesos listados; {unknown} rutas no consultables. Algunos procesos del sistema tienen acceso restringido.")
        self.render_processes()

    def render_processes(self):

        search = self.search.text().lower()

        filtered = [

            p for p in self.processes

            if search in p["name"].lower()

            or search in str(p["pid"])

            or search in p["path"].lower()
        ]

        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(len(filtered))

        for row, process in enumerate(filtered):

            ram = process["ram"]

            values = [
                str(process["pid"]),
                process["name"],
                f"{ram:.2f}" if ram is not None
                else "N/D",
                process["path"]
            ]

            for column, value in enumerate(values):

                self.table.setItem(
                    row,
                    column,
                    QTableWidgetItem(value)
                )

        self.table.setUpdatesEnabled(True)

    # ACTUALIZACION DE TERMINALES

    def refresh_terminals(self):

        self.terminal_monitor.scan()
        watcher = self.terminal_monitor.watcher
        wmi = watcher.status == "WMI suscrito" and watcher.thread.is_alive() and not watcher.dropped
        self.health.record("terminal", OK if wmi else LIMITED,
                           f"{watcher.status}. Sondeo disponible. Eventos WMI descartados: {watcher.dropped}."
                           + (" Las terminales breves pueden pasar inadvertidas." if not wmi else "")
                           + (" WMI: " + str(watcher.error)[:240] if watcher.error else ""))
        self.render_terminals()

    def format_date(self, timestamp):

        if timestamp is None:
            return "—"

        return datetime.fromtimestamp(
            timestamp
        ).strftime("%d/%m/%Y %H:%M:%S")

    def format_duration(self, event):

        if event["status"] == "Sin seguimiento":
            return "Desconocida"

        if event["status"] == "Activo":

            end = datetime.now().timestamp()

        else:

            end = event["ended"]

        if end is None:
            return "Desconocida"

        seconds = max(
            0, int(end - event["started"])
        )

        hours, remainder = divmod(seconds, 3600)
        minutes, seconds = divmod(remainder, 60)

        return (
            f"{hours:02d}:"
            f"{minutes:02d}:"
            f"{seconds:02d}"
        )

    def render_terminals(self):

        counts = self.terminal_monitor.get_counts()

        self.active_label.setText(
            str(counts["Activo"])
        )

        self.finished_label.setText(
            str(counts["Finalizado"])
        )

        self.unknown_label.setText(
            str(counts["Sin seguimiento"])
        )

        self.terminal_count_label.setText(
            str(counts["Activo"])
        )

        if not self.page_active(2):
            return

        status = self.terminal_filter.currentText()

        events = self.terminal_monitor.get_events(
            status
        )

        self._visible_terminal_events = events
        self.terminal_table.setUpdatesEnabled(False)

        self.terminal_table.setRowCount(
            len(events)
        )

        for row, event in enumerate(events):

            details = event["path"]

            if event["command"] != "No registrado":

                details += " | " + event["command"]

            values = [
                self.format_date(event["started"]),
                self.format_date(event["ended"]),
                str(event["pid"]),
                event["name"],
                event["parent"],
                self.format_duration(event),
                event["status"],
                event["warning"] or "Sin aviso",
                details
            ]

            for column, value in enumerate(values):

                existing = self.terminal_table.item(row, column)
                if existing is not None and existing.text() == value:
                    continue
                item = QTableWidgetItem(value)
                item.setToolTip(value)

                if column == 6:

                    if event["status"] == "Activo":

                        item.setForeground(
                            QColor("#ffffff")
                        )

                    elif event["status"] == "Finalizado":

                        item.setForeground(
                            QColor("#ffffff")
                        )

                    else:

                        item.setForeground(
                            QColor("#ffffff")
                        )

                if column == 7 and event["warning"]:

                    item.setForeground(
                        QColor("#ffffff")
                    )

                self.terminal_table.setItem(
                    row, column, item
                )

        self.terminal_table.setUpdatesEnabled(True)

        self.terminal_status.setText(
            "Monitor activo | "
            f"Registros visibles: {len(events)}"
        )

    # LIMPIAR HISTORIAL

    def clear_terminal_history(self):

        answer = QMessageBox.question(
            self,
            "Borrar historial",
            "¿Eliminar los registros no activos?"
        )

        if answer == QMessageBox.StandardButton.Yes:

            self.terminal_monitor.clear_history()
            self.render_terminals()

    # CERRAR ATLAS

    def closeEvent(self, event):

        self.timer.stop()
        self.terminal_timer.stop()

        self.terminal_monitor.close()

        super().closeEvent(event)
