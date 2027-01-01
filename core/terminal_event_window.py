
from PySide6.QtGui import QColor

from PySide6.QtWidgets import QTableWidgetItem

from ui.verification_window import VerificationWindow
from ui.dashboard_window import DashboardWindow


class TerminalEventWindow(
    VerificationWindow,
    DashboardWindow
):

    def create_terminal_page(self):

        page = super().create_terminal_page()

        self.terminal_table.setColumnCount(10)

        self.terminal_table.setHorizontalHeaderLabels([
            "Inicio",
            "Cierre detectado",
            "PID",
            "Proceso",
            "Origen",
            "Duración",
            "Estado",
            "Aviso",
            "Ruta / argumentos",
            "Detección"
        ])

        self.terminal_table.setColumnWidth(
            9, 150
        )

        return page

    def render_terminals(self):

        super().render_terminals()

        events = self.terminal_monitor.get_events(

            self.terminal_filter.currentText()
        )

        for row, event in enumerate(events):

            source = event.get(
                "source",
                "Sondeo"
            )

            item = QTableWidgetItem(source)

            if "WMI" in source:

                item.setForeground(
                    QColor("#56d9f4")
                )

            self.terminal_table.setItem(
                row, 9, item
            )

        watcher = self.terminal_monitor.watcher

        self.terminal_status.setText(

            f"{watcher.status}"

            f" | Eventos WMI recibidos: "

            f"{self.terminal_monitor.wmi_count}"

            f" | Descartados: {watcher.dropped}"
        )

        self.terminal_status.setToolTip(
            watcher.error
        )

        if watcher.status == "Sondeo de respaldo":

            self.terminal_status.setStyleSheet(
                "color: #f59e0b;"
            )

        else:

            self.terminal_status.setStyleSheet(
                "color: #22c55e;"
            )
