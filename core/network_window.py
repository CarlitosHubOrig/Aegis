
from PySide6.QtCore import QTimer
from PySide6.QtGui import QColor

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QLineEdit,
    QComboBox,
    QTableWidget,
    QTableWidgetItem
)

from ui.privacy_window import PrivacyWindow
from core.network_monitor import NetworkMonitor


class NetworkWindow(PrivacyWindow):

    def __init__(self):

        super().__init__()

        self.network_monitor = NetworkMonitor()

        self.network_connections = []

        self.network_timer = QTimer(self)

        self.network_timer.timeout.connect(
            self.refresh_network
        )

        self.network_timer.start(4000)

        for label in self.findChildren(QLabel):

            text = label.text()

            if "Monitor de red: pendiente" in text:

                label.setText(
                    text.replace(
                        "Monitor de red: pendiente",
                        "Monitor de conexiones: activo"
                    )
                )

        self.refresh_network()

    def create_placeholder(self, name):

        if name == "Conexiones":

            return self.create_network_page()

        return super().create_placeholder(name)

    def create_network_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            30, 30, 30, 30
        )

        layout.addWidget(
            self.create_title("Monitor de conexiones")
        )

        description = QLabel(
            "Actividad de red de las aplicaciones"
        )

        description.setStyleSheet(
            "color: #94a3b8;"
        )

        layout.addWidget(description)

        grid = QGridLayout()

        self.network_total = self.create_metric(
            grid, "Sockets detectados", 0, 0
        )

        self.network_external = self.create_metric(
            grid, "Conexiones externas", 0, 1
        )

        self.network_new = self.create_metric(
            grid, "Destinos nuevos", 0, 2
        )

        layout.addLayout(grid)

        tools = QHBoxLayout()

        self.network_search = QLineEdit()

        self.network_search.setPlaceholderText(
            "Buscar aplicación, PID, IP o puerto..."
        )

        tools.addWidget(
            self.network_search, 1
        )

        self.network_filter = QComboBox()

        self.network_filter.addItems([
            "Todas",
            "Externas",
            "Destinos nuevos",
            "Locales",
            "Escucha",
            "Sin destino"
        ])

        self.network_filter.setStyleSheet(
            "background-color: #102737;"
            "padding: 10px;"
            "border-radius: 6px;"
        )

        tools.addWidget(self.network_filter)

        layout.addLayout(tools)

        self.network_table = QTableWidget()

        self.network_table.setColumnCount(8)

        self.network_table.setHorizontalHeaderLabels([
            "Aplicación",
            "PID",
            "Protocolo",
            "Dirección local",
            "Dirección remota",
            "Estado TCP",
            "Tipo",
            "Destino"
        ])

        self.network_table.setAlternatingRowColors(
            True
        )

        self.network_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        widths = [
            150, 65, 80, 160,
            180, 120, 125, 110
        ]

        for column, width in enumerate(widths):

            self.network_table.setColumnWidth(
                column, width
            )

        layout.addWidget(self.network_table)

        self.network_status = QLabel(
            "Iniciando monitor..."
        )

        self.network_status.setWordWrap(True)

        layout.addWidget(self.network_status)

        buttons = QHBoxLayout()

        refresh_button = QPushButton(
            "Actualizar conexiones"
        )

        refresh_button.clicked.connect(
            self.refresh_network
        )

        recognize_button = QPushButton(
            "Marcar destinos actuales como revisados"
        )

        recognize_button.clicked.connect(
            self.recognize_network
        )

        buttons.addWidget(refresh_button)

        buttons.addWidget(recognize_button)

        layout.addLayout(buttons)

        self.network_search.textChanged.connect(
            self.render_network
        )

        self.network_filter.currentTextChanged.connect(
            self.render_network
        )

        return page

    def refresh_network(self):

        connections, error = (
            self.network_monitor.scan()
        )

        if error is not None:

            self.network_status.setText(
                "No se pudo actualizar la información. "
                "Los datos anteriores pueden estar desactualizados."
            )

            self.network_status.setToolTip(error)

            self.network_status.setStyleSheet(
                "color: #f59e0b;"
            )

            return

        self.network_connections = connections

        self.network_status.setText(
            "Monitor activo | Actualización cada 4 segundos"
        )

        self.network_status.setToolTip("")

        self.network_status.setStyleSheet(
            "color: #22c55e;"
        )

        self.render_network()

    def render_network(self):

        search = (
            self.network_search.text().lower()
        )

        selected = (
            self.network_filter.currentText()
        )

        connections = self.network_connections

        external = [

            c for c in connections

            if c["scope"] == "Externa"
        ]

        new = {

            c["destination"]

            for c in connections

            if c["new"]
        }

        self.network_total.setText(
            str(len(connections))
        )

        self.network_external.setText(
            str(len(external))
        )

        self.network_new.setText(
            str(len(new))
        )

        filtered = []

        for connection in connections:

            matches_search = search in " ".join([

                connection["name"],

                str(connection["pid"]),

                connection["local"],

                connection["remote"],

                connection["path"]

            ]).lower()

            if not matches_search:

                continue

            if selected == "Externas":

                if connection["scope"] != "Externa":
                    continue

            elif selected == "Destinos nuevos":

                if not connection["new"]:
                    continue

            elif selected == "Locales":

                if connection["scope"] not in (
                    "Local",
                    "Local / privada"
                ):
                    continue

            elif selected == "Escucha":

                if connection["scope"] != "Escucha":
                    continue

            elif selected == "Sin destino":

                if connection["scope"] != "Sin destino":
                    continue

            filtered.append(connection)

        self.network_table.setUpdatesEnabled(
            False
        )

        self.network_table.setRowCount(
            len(filtered)
        )

        for row, connection in enumerate(filtered):

            if connection["scope"] == "Externa":

                destination_status = (

                    "Nuevo"

                    if connection["new"]

                    else "Ya observado"
                )

            else:

                destination_status = "—"

            values = [

                connection["name"],

                str(connection["pid"])
                if connection["pid"] is not None
                else "N/D",

                connection["protocol"],

                connection["local"],

                connection["remote"],

                connection["status"],

                connection["scope"],

                destination_status
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(value)

                item.setToolTip(

                    value + "\n" + connection["path"]

                )

                if column == 7 and connection["new"]:

                    item.setForeground(
                        QColor("#f59e0b")
                    )

                elif column == 6:

                    if connection["scope"] == "Externa":

                        item.setForeground(
                            QColor("#56d9f4")
                        )

                self.network_table.setItem(
                    row, column, item
                )

        self.network_table.setUpdatesEnabled(
            True
        )

    def recognize_network(self):

        self.network_monitor.recognize_destinations(
            self.network_connections
        )

        for connection in self.network_connections:

            connection["new"] = False

        self.render_network()

    def closeEvent(self, event):

        self.network_timer.stop()

        super().closeEvent(event)
