
from datetime import datetime

from PySide6.QtCore import QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QHBoxLayout,
    QVBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QButtonGroup,
    QStackedWidget,
    QFrame,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QLineEdit,
    QComboBox,
    QCheckBox,
    QMessageBox
)

from core.process_monitor import (
    get_processes,
    get_system_info
)

from core.terminal_monitor import TerminalMonitor
from ui.styles import STYLE
from ui.brand import aegis_icon


class MainWindow(QMainWindow):

    def __init__(self):

        super().__init__()

        self.setWindowTitle("Aegis")
        self.resize(1200, 750)
        self.setMinimumSize(850, 630)
        self.setStyleSheet(STYLE)

        self.processes = []
        self.terminal_monitor = TerminalMonitor()

        container = QWidget()
        layout = QHBoxLayout(container)

        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(190)

        sidebar_layout = QVBoxLayout(self.sidebar)

        sidebar_layout.setContentsMargins(
            12, 15, 12, 12
        )
        sidebar_layout.setSpacing(3)

        logo = QLabel("AEGIS")

        logo.setStyleSheet(
            "font-size: 29px;"
            "font-weight: bold;"
            "color: #56d9f4;"
            "padding: 7px 0px;"
        )

        brand_row = QHBoxLayout()
        emblem = QLabel()
        emblem.setPixmap(aegis_icon().pixmap(30, 30))
        emblem.setFixedWidth(33)
        brand_row.addWidget(emblem)
        brand_row.addWidget(logo, 1)
        sidebar_layout.addLayout(brand_row)
        subtitle = QLabel("CENTRO DE SEGURIDAD")
        subtitle.setStyleSheet("color: #7895ab; font-size: 10px; padding-left: 8px;")
        sidebar_layout.addWidget(subtitle)
        sidebar_layout.addSpacing(12)

        self.pages = QStackedWidget()

        self.menu = [
            "Inicio",
            "Procesos",
            "Terminal",
            "Registro",
            "Privacidad",
            "Conexiones",
            "Tráfico",
            "Enlaces",
            "Historial",
            "Ajustes",
            "Asistente"
        ]

        self.button_group = QButtonGroup(self)
        self.button_group.setExclusive(True)

        for index, name in enumerate(self.menu):

            button = QPushButton(name)
            button.setObjectName("navigation")
            button.setCheckable(True)

            self.button_group.addButton(
                button, index
            )

            button.clicked.connect(
                lambda checked, i=index:
                self.pages.setCurrentIndex(i)
            )

            sidebar_layout.addWidget(button)

            if index == 0:
                button.setChecked(True)

        sidebar_layout.addStretch()

        version = QLabel("v0.19 Alpha")
        version.setStyleSheet("color: #64748b;")

        sidebar_layout.addWidget(version)

        self.pages.addWidget(self.create_home())
        self.pages.addWidget(self.create_process_page())
        self.pages.addWidget(self.create_terminal_page())

        for name in self.menu[3:]:

            self.pages.addWidget(
                self.create_placeholder(name)
            )

        layout.addWidget(self.sidebar)
        layout.addWidget(self.pages, 1)

        self.setCentralWidget(container)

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

    # FUNCIONES DE INTERFAZ

    def create_title(self, text):

        label = QLabel(text)

        label.setStyleSheet(
            "font-size: 27px;"
            "font-weight: bold;"
        )

        return label

    def create_metric(self, grid, name, row, column):

        card = QFrame()
        card.setObjectName("metric")

        layout = QVBoxLayout(card)
        layout.setContentsMargins(15, 12, 15, 12)

        title = QLabel(name)
        title.setStyleSheet("color: #94a3b8;")

        value = QLabel("--")

        value.setStyleSheet(
            "font-family: Bahnschrift;"
            "font-size: 25px;"
            "font-weight: bold;"
            "color: #56d9f4;"
        )

        layout.addWidget(title)
        layout.addWidget(value)

        grid.addWidget(card, row, column)

        return value

    # PAGINA DE INICIO

    def create_home(self):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            30, 30, 30, 30
        )

        layout.addWidget(
            self.create_title("Vista general")
        )

        subtitle = QLabel(
            "Monitorización del sistema"
        )

        subtitle.setStyleSheet("color: #94a3b8;")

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
            "background-color: #1b2029;"
            "padding: 20px;"
            "border-radius: 10px;"
        )

        layout.addWidget(status)
        layout.addStretch()

        return page

    # MONITOR DE PROCESOS

    def create_process_page(self):

        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 30, 30, 30)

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
            30, 30, 30, 30
        )

        layout.addWidget(
            self.create_title("Monitor de terminales")
        )

        description = QLabel(
            "Historial de ejecuciones de CMD y PowerShell"
        )

        description.setStyleSheet("color: #94a3b8;")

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
            "background-color: #102737;"
            "padding: 10px;"
            "border-radius: 6px;"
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

        self.terminal_status.setStyleSheet(
            "color: #22c55e;"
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
            30, 30, 30, 30
        )

        layout.addWidget(
            self.create_title(name)
        )

        description = QLabel(
            "Este módulo está en desarrollo."
        )

        description.setStyleSheet("color: #94a3b8;")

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

        status = self.terminal_filter.currentText()

        events = self.terminal_monitor.get_events(
            status
        )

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

                item = QTableWidgetItem(value)
                item.setToolTip(value)

                if column == 6:

                    if event["status"] == "Activo":

                        item.setForeground(
                            QColor("#22c55e")
                        )

                    elif event["status"] == "Finalizado":

                        item.setForeground(
                            QColor("#94a3b8")
                        )

                    else:

                        item.setForeground(
                            QColor("#f59e0b")
                        )

                if column == 7 and event["warning"]:

                    item.setForeground(
                        QColor("#f59e0b")
                    )

                self.terminal_table.setItem(
                    row, column, item
                )

        self.terminal_table.setUpdatesEnabled(True)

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
