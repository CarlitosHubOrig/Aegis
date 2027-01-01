
from PySide6.QtGui import QColor
from PySide6.QtCore import Qt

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
    QTableWidgetItem,
    QHeaderView
)

from ui.main_window import MainWindow
from core.threat_detector import analyze_process


class SecurityWindow(MainWindow):

    def create_process_page(self):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            12, 12, 12, 12
        )

        layout.addWidget(
            self.create_title("Monitor de procesos")
        )

        description = QLabel(
            "Programas en ejecución. Un aviso indica que conviene revisar, no que sea malware."
        )

        description.setStyleSheet(
            "color: #ffffff;"
        )

        description.setWordWrap(True)
        layout.addWidget(description)

        grid = QGridLayout()

        self.review_label = self.create_metric(
            grid, "Por revisar", 0, 0
        )

        self.normal_label = self.create_metric(
            grid, "Sin avisos", 0, 1
        )

        self.unavailable_label = self.create_metric(
            grid, "Sin datos", 0, 2
        )

        layout.addLayout(grid)

        tools = QHBoxLayout()

        self.search = QLineEdit()

        self.search.setPlaceholderText(
            "Buscar nombre, PID o ruta..."
        )

        self.process_filter = QComboBox()

        self.process_filter.addItems([
            "Todos",
            "Revisar",
            "Sin avisos",
            "Sin datos"
        ])

        self.process_filter.setStyleSheet(
            "background-color: #323232;"
            "padding: 10px;"
            "border-radius: 2px;"
        )

        tools.addWidget(self.search, 1)
        tools.addWidget(self.process_filter)

        layout.addLayout(tools)

        self.table = QTableWidget()
        self.table.setColumnCount(6)

        self.table.setHorizontalHeaderLabels([
            "PID",
            "Proceso",
            "RAM (MB)",
            "Estado",
            "Ruta",
            "Motivo"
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

        widths = [
            65, 155, 90, 105, 260, 300
        ]

        for column, width in enumerate(widths):

            self.table.setColumnWidth(
                column, width
            )

        layout.addWidget(self.table, 1)

        self.security_status = QLabel(
            "Analizando procesos..."
        )

        self.security_status.setStyleSheet(
            "color: #ffffff;"
        )

        layout.addWidget(self.security_status)

        button = QPushButton("Actualizar análisis")
        button.clicked.connect(self.refresh)

        layout.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)

        self.search.textChanged.connect(
            self.render_processes
        )

        self.process_filter.currentTextChanged.connect(
            self.render_processes
        )

        return page

    def render_processes(self):

        search = self.search.text().lower()

        selected_filter = (
            self.process_filter.currentText()
        )

        analyzed = []

        counts = {
            "Revisar": 0,
            "Sin avisos": 0,
            "Sin datos": 0
        }

        for process in self.processes:

            result = analyze_process(process)

            counts[result["status"]] += 1

            analyzed.append({
                **process,
                **result
            })

        self.review_label.setText(
            str(counts["Revisar"])
        )

        self.normal_label.setText(
            str(counts["Sin avisos"])
        )

        self.unavailable_label.setText(
            str(counts["Sin datos"])
        )

        filtered = []

        for process in analyzed:

            matches_search = (

                search in process["name"].lower()

                or search in str(process["pid"])

                or search in process["path"].lower()
            )

            matches_filter = (

                selected_filter == "Todos"

                or process["status"] == selected_filter
            )

            if matches_search and matches_filter:

                filtered.append(process)

        priority = {
            "Revisar": 0,
            "Sin datos": 1,
            "Sin avisos": 2
        }

        filtered.sort(
            key=lambda p: priority[p["status"]]
        )

        self.table.setUpdatesEnabled(False)

        self.table.setRowCount(
            len(filtered)
        )

        for row, process in enumerate(filtered):

            ram = process["ram"]

            values = [
                str(process["pid"]),
                process["name"],
                f"{ram:.2f}" if ram is not None
                else "N/D",
                process["status"],
                process["path"],
                process["reason"]
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(value)

                item.setToolTip(value)

                if column == 3:

                    if process["status"] == "Revisar":

                        item.setForeground(
                            QColor("#ffffff")
                        )

                    elif process["status"] == "Sin avisos":

                        item.setForeground(
                            QColor("#ffffff")
                        )

                    else:

                        item.setForeground(
                            QColor("#ffffff")
                        )

                self.table.setItem(
                    row, column, item
                )

        self.table.setUpdatesEnabled(True)

        self.security_status.setText(
            f"Procesos analizados: {len(analyzed)}"
            f" | Visibles: {len(filtered)}"
            f" | Por revisar: {counts['Revisar']}"
        )
