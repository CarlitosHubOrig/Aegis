
from PySide6.QtCore import QTimer
from PySide6.QtGui import QColor

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QComboBox,
    QMessageBox
)

from ui.security_window import SecurityWindow
from core.registry_monitor import RegistryMonitor
from core.health import coverage


class RegistryWindow(SecurityWindow):

    def __init__(self):

        super().__init__()

        self.registry_monitor = RegistryMonitor()

        self.registry_events = (
            self.registry_monitor.get_history()
        )

        self.registry_timer = QTimer(self)

        self.registry_timer.timeout.connect(
            self.refresh_registry
        )

        self.registry_timer.start(500)

        for label in self.findChildren(QLabel):

            text = label.text()

            if "Monitor de registro: pendiente" in text:

                label.setText(
                    text.replace(

                        "Monitor de registro: pendiente",

                        "Monitor de registro: activo"
                    )
                )

        self.refresh_registry()

        self.render_registry()

    def create_placeholder(self, name):

        if name == "Registro":

            return self.create_registry_page()

        return super().create_placeholder(name)

    def create_registry_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            12, 12, 12, 12
        )

        layout.addWidget(
            self.create_title(
                "Monitor del registro"
            )
        )

        description = QLabel(
            "Vigilancia de ubicaciones sensibles "
            "mediante notificaciones de Windows"
        )

        description.setStyleSheet(
            "color: #ffffff;"
        )

        layout.addWidget(description)

        grid = QGridLayout()

        self.registry_created = self.create_metric(
            grid, "Creados", 0, 0
        )

        self.registry_modified = self.create_metric(
            grid, "Modificados", 0, 1
        )

        self.registry_deleted = self.create_metric(
            grid, "Eliminados", 0, 2
        )

        layout.addLayout(grid)

        self.registry_filter = QComboBox()

        self.registry_filter.addItems([

            "Todos",

            "Creado",

            "Modificado",

            "Eliminado"
        ])

        layout.addWidget(
            self.registry_filter
        )

        self.registry_table = QTableWidget()

        self.registry_table.setColumnCount(7)

        self.registry_table.setHorizontalHeaderLabels([

            "Fecha y hora",

            "Acción",

            "Clave",

            "Nombre",

            "Valor anterior",

            "Valor nuevo",

            "Detección"
        ])

        self.registry_table.setAlternatingRowColors(
            True
        )

        self.registry_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        widths = [

            150, 100, 280, 150,

            200, 200, 110
        ]

        for column, width in enumerate(widths):

            self.registry_table.setColumnWidth(
                column, width
            )

        layout.addWidget(
            self.registry_table
        )

        self.registry_status = QLabel(
            "Iniciando monitor..."
        )

        self.registry_status.setWordWrap(
            True
        )

        layout.addWidget(
            self.registry_status
        )

        button = QPushButton(
            "Borrar historial del registro"
        )

        button.clicked.connect(
            self.clear_registry_history
        )

        layout.addWidget(button)

        self.registry_filter.currentTextChanged.connect(
            self.render_registry
        )

        return page

    def refresh_registry(self):

        events, readable, errors = (

            self.registry_monitor.scan()
        )

        watchers = len(
            self.registry_monitor.watchers
        )

        total = len(
            self.registry_monitor.targets
        )

        self.health.record("registry", coverage(readable, total),
                           f"{readable}/{total} ubicaciones consultables; {watchers} notificaciones; {len(errors)} con error.")
        self.registry_status.setText(

            f"Ubicaciones consultables: {readable}/{total}"

            f" | Notificaciones activas: {watchers}"

            f" | Sin acceso: {len(errors)}"
        )

        self.registry_status.setToolTip(

            "\n".join(errors)
        )

        self.registry_status.setWordWrap(True)
        self.registry_status.setStyleSheet(

            "color: #ffffff;"

            if errors

            else "color: #ffffff;"
        )

        for event in events:

            self.registry_events.insert(
                0, event
            )

        self.registry_events = (

            self.registry_events[:1000]
        )

        if events:

            self.render_registry()

    def render_registry(self, *_):

        if not self.page_active(3):
            return

        counts = {

            "Creado": 0,

            "Modificado": 0,

            "Eliminado": 0
        }

        for event in self.registry_events:

            counts[event["action"]] += 1

        self.registry_created.setText(
            str(counts["Creado"])
        )

        self.registry_modified.setText(
            str(counts["Modificado"])
        )

        self.registry_deleted.setText(
            str(counts["Eliminado"])
        )

        selected = (

            self.registry_filter.currentText()
        )

        filtered = [

            event

            for event in self.registry_events

            if selected == "Todos"

            or event["action"] == selected
        ]

        self.registry_table.setUpdatesEnabled(
            False
        )

        self.registry_table.setRowCount(
            len(filtered)
        )

        colors = {

            "Creado": "#ffffff",

            "Modificado": "#ffffff",

            "Eliminado": "#ffffff"
        }

        for row, event in enumerate(filtered):

            values = [

                event["time"],

                event["action"],

                event["path"],

                event["name"],

                event["old"],

                event["new"],

                event["source"]
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(
                    str(value)
                )

                item.setToolTip(
                    str(value)
                )

                if column == 1:

                    item.setForeground(
                        QColor(
                            colors[event["action"]]
                        )
                    )

                if (

                    column == 6

                    and event["source"] == "Notificación"
                ):

                    item.setForeground(
                        QColor("#ffffff")
                    )

                self.registry_table.setItem(
                    row, column, item
                )

        self.registry_table.setUpdatesEnabled(
            True
        )

    def clear_registry_history(self):

        answer = QMessageBox.question(

            self,

            "Borrar historial",

            "¿Eliminar permanentemente el historial "
            "detallado del registro?"
        )

        if answer == QMessageBox.StandardButton.Yes:

            self.registry_monitor.clear_history()

            self.registry_events.clear()

            self.render_registry()

    def closeEvent(self, event):

        self.registry_timer.stop()

        self.registry_monitor.close()

        super().closeEvent(event)
