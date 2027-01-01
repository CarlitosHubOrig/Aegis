from time import monotonic
from PySide6.QtCore import QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QPushButton,
    QLineEdit, QComboBox, QTableWidget, QTableWidgetItem,
    QGroupBox, QPlainTextEdit,
)

from ui.privacy_window import PrivacyWindow
from core.network_monitor import NetworkMonitor, matches_connection
from core.network_rules import NetworkRules
from core.health import OK, NO_DATA
from ui.firewall_dialog import FirewallDialog


def row_key(c):
    return (c["pid"], c["protocol"], c["local"], c["remote"], c["path"])


class NetworkWindow(PrivacyWindow):
    def __init__(self):
        super().__init__()
        self.network_monitor = NetworkMonitor()
        self.network_rules = NetworkRules()
        self.network_connections = []
        self.network_findings = []
        self.network_valid = False
        self.network_snapshot_at = None
        self.network_timer = QTimer(self)
        self.network_timer.timeout.connect(self.refresh_network)
        self.network_timer.start(4000)
        self.refresh_network()

    def create_placeholder(self, name):
        if name == "Conexiones":
            return self.create_network_page()
        return super().create_placeholder(name)

    def create_network_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.addWidget(self.create_title("Conexiones de red"))
        grid = QGridLayout()
        self.network_total = self.create_metric(grid, "Conexiones y escuchas", 0, 0)
        self.network_external = self.create_metric(grid, "Conexiones externas", 0, 1)
        self.network_new = self.create_metric(grid, "Destinos nuevos", 0, 2)
        self.network_review = self.create_metric(grid, "Aplicaciones por revisar", 0, 3)
        layout.addLayout(grid)

        tools = QHBoxLayout()
        self.network_search = QLineEdit()
        self.network_search.setPlaceholderText("Buscar aplicación, IP, PID o puerto...")
        self.network_search_mode=QComboBox()
        self.network_search_mode.addItems(["Todo","Programa","IP","Puerto","PID"])
        tools.addWidget(self.network_search_mode)
        tools.addWidget(self.network_search, 1)
        self.network_filter = QComboBox()
        self.network_filter.addItems(["Todas", "Por revisar", "Externas", "Destinos nuevos",
                                      "Locales", "Escucha", "Sin destino", "Sin datos"])
        tools.addWidget(self.network_filter)
        layout.addLayout(tools)

        self.network_table = QTableWidget()
        self.network_table.setColumnCount(6)
        self.network_table.setHorizontalHeaderLabels([
            "Aplicación", "Dirección observada", "Protocolo", "Tipo", "Destino", "Aviso"
        ])
        self.network_table.setAlternatingRowColors(True)
        self.network_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.network_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.network_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.network_table.setWordWrap(False)
        for column, width in enumerate([170, 220, 75, 125, 105, 105]):
            self.network_table.setColumnWidth(column, width)
        self.network_table.horizontalHeader().setStretchLastSection(True)
        self.network_table.verticalHeader().setVisible(False)
        self.network_table.verticalHeader().setDefaultSectionSize(26)
        layout.addWidget(self.network_table, 1)

        details = QGroupBox("Detalles de la conexión seleccionada")
        inner = QVBoxLayout(details)
        self.network_detail = QPlainTextEdit()
        self.network_detail.setReadOnly(True)
        self.network_detail.setFixedHeight(125)
        inner.addWidget(self.network_detail)
        layout.addWidget(details)
        self._network_visible = []
        self.network_table.currentCellChanged.connect(self.show_network_detail)

        self.network_status = QLabel("Iniciando monitor...")
        self.network_status.setWordWrap(True)
        layout.addWidget(self.network_status)
        buttons = QHBoxLayout()
        refresh = QPushButton("Actualizar")
        refresh.clicked.connect(self.refresh_network)
        buttons.addWidget(refresh)
        self.network_recognize = QPushButton("Marcar destinos nuevos como vistos")
        self.network_recognize.setToolTip("Solo cambia la marca de destino nuevo. No autoriza conexiones ni revisa avisos.")
        self.network_recognize.clicked.connect(self.recognize_network)
        buttons.addWidget(self.network_recognize)
        reputation = QPushButton("Consultar IP")
        reputation.clicked.connect(self.check_network_reputation)
        buttons.addWidget(reputation)
        manage = QPushButton("Bloqueos")
        manage.clicked.connect(self.open_firewall_controls)
        buttons.addWidget(manage)
        buttons.addStretch()
        alerts = QPushButton("Ver avisos")
        alerts.clicked.connect(lambda: self.open_alerts())
        buttons.addWidget(alerts)
        layout.addLayout(buttons)
        self.network_search.textChanged.connect(self.render_network)
        self.network_search_mode.currentTextChanged.connect(self.render_network)
        self.network_filter.currentTextChanged.connect(self.render_network)
        return page

    def refresh_network(self):
        connections, error = self.network_monitor.scan()
        self.network_findings = []
        if error is not None:
            self.health.record("network", NO_DATA, "No se pudo obtener la lista de conexiones de Windows. " + str(error)[:240])
            self.network_valid = False
            self.network_connections = []
            self.network_rules.reset_samples()
            self.network_status.setText("No se pudo actualizar la información. Conexiones no disponibles.")
            self.network_status.setToolTip(error)
            self.network_status.setStyleSheet("color: #ffffff;")
            self.render_network()
            return False
        self.network_valid = True
        self.network_snapshot_at = monotonic()
        self.network_findings = self.network_rules.observe(connections)
        self.network_connections = connections
        self.health.record("network", OK, f"{len(connections)} conexiones y escuchas observadas. Un resultado vacío también puede ser válido.")
        self.network_status.setText(f"Actualización cada {self.network_timer.interval()/1000:g} segundos. Un destino nuevo no es una amenaza; sin avisos no garantiza seguridad.")
        self.network_status.setToolTip("Reglas locales sobre conexiones TCP observadas. No se comprueba reputación ni se captura contenido.")
        self.network_status.setStyleSheet("color: #ffffff;")
        self.render_network()
        return True

    def render_network(self):
        search = self.network_search.text().lower()
        selected = self.network_filter.currentText()
        connections = self.network_connections
        external = [c for c in connections if c["scope"] == "Externa"]
        new = {c["destination"] for c in connections if c["new"]}
        reviewing = {c["path"].lower() for c in connections if c["assessment"] == "Revisar"}
        for output, count in ((self.network_total, len(connections)), (self.network_external, len(external)),
                              (self.network_new, len(new)), (self.network_review, len(reviewing))):
            output.setText(str(count) if self.network_valid else "—")
        self.network_review.setStyleSheet("color: #ffffff; font-size: 14px;" if reviewing else "font-size: 14px;")
        self.network_recognize.setEnabled(bool(new) and self.network_valid)

        if not self.page_active(5):
            return

        def matches(c):
            if not matches_connection(c,search,self.network_search_mode.currentText()):
                return False
            return {
                "Por revisar": c["assessment"] == "Revisar",
                "Externas": c["scope"] == "Externa",
                "Destinos nuevos": c["new"],
                "Locales": c["scope"] in ("Local", "Local / privada"),
                "Escucha": c["scope"] == "Escucha",
                "Sin destino": c["scope"] == "Sin destino",
                "Sin datos": c["assessment"] == "Sin datos",
            }.get(selected, True)

        row = self.network_table.currentRow()
        previous = row_key(self._network_visible[row]) if 0 <= row < len(self._network_visible) else None
        filtered = sorted((c for c in connections if matches(c)),
                          key=lambda c: (c["assessment"] != "Revisar", c["assessment"] != "Observando",
                                         not c["new"], c["name"].lower()))
        self._network_visible = filtered
        self.network_table.blockSignals(True)
        self.network_table.setUpdatesEnabled(False)
        self.network_table.setRowCount(len(filtered))
        target = 0 if filtered else -1
        for i, c in enumerate(filtered):
            if row_key(c) == previous:
                target = i
            destination = ("Nuevo" if c["new"] else "Ya observado") if c["scope"] == "Externa" else "—"
            values = [c["name"], c["remote"] if c["scope"] != "Escucha" else c["local"],
                      c["protocol"], c["scope"], destination, c["assessment"]]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(c["reason"] if col == 5 else value + "\n" + c["path"])
                if col == 5 and c["assessment"] in ("Revisar", "Observando"):
                    item.setForeground(QColor("#ffffff"))
                self.network_table.setItem(i, col, item)
        if target >= 0:
            self.network_table.setCurrentCell(target, 0)
        self.network_table.setUpdatesEnabled(True)
        self.network_table.blockSignals(False)
        self.show_network_detail(target)

    def show_network_detail(self, row, *_args):
        if not 0 <= row < len(self._network_visible):
            self.network_detail.setPlainText("No hay conexiones visibles." if self.network_valid else "Datos no disponibles.")
            return
        c = self._network_visible[row]
        text = (f"{c['assessment']}: {c['name']} — {c['reason']}\n"
                f"{c['recommendation']}\n"
                f"Ruta: {c['path']}\nPID: {c['pid']} | Estado: {c['status']} | "
                f"Local: {c['local']} | Remota: {c['remote']}")
        if self.network_detail.toPlainText() != text:
            self.network_detail.setPlainText(text)

    def check_network_reputation(self):
        row = self.network_table.currentRow()
        value = ""
        if self.network_valid and 0 <= row < len(self._network_visible):
            c = self._network_visible[row]
            if c["scope"] == "Externa":
                value = c["destination"][1]
        self.open_reputation("ip", value)

    def open_firewall_controls(self):
        row = self.network_table.currentRow()
        selected = dict(self._network_visible[row]) if self.network_valid and 0 <= row < len(self._network_visible) else None
        dialog = FirewallDialog(self, selected)
        try:
            dialog.exec()
        finally:
            dialog.shutdown()
            dialog.deleteLater()

    def recognize_network(self):
        if not self.network_valid:
            return
        self.network_monitor.recognize_destinations(self.network_connections)
        for c in self.network_connections:
            c["new"] = False
        self.render_network()

    def closeEvent(self, event):
        self.network_timer.stop()
        super().closeEvent(event)
