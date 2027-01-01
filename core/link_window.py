
from PySide6.QtCore import Qt

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QLineEdit,
    QPlainTextEdit
)

from ui.traffic_window import TrafficWindow
from core.link_scanner import LinkScanner


class LinkWindow(TrafficWindow):

    def __init__(self):

        super().__init__()

        self.link_scanner = LinkScanner()

    def create_placeholder(self, name):

        if name == "Enlaces":

            return self.create_link_page()

        return super().create_placeholder(name)

    def create_link_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            30, 30, 30, 30
        )

        layout.addWidget(
            self.create_title("Analizador de enlaces")
        )

        description = QLabel(
            "Analiza una dirección sin abrir el sitio web."
        )

        description.setStyleSheet(
            "color: #94a3b8;"
        )

        layout.addWidget(description)

        self.link_input = QLineEdit()

        self.link_input.setPlaceholderText(
            "https://ejemplo.com"
        )

        self.link_input.setMaxLength(8192)

        self.link_input.returnPressed.connect(
            self.analyze_link
        )

        layout.addWidget(self.link_input)

        analyze_button = QPushButton(
            "Analizar enlace"
        )

        analyze_button.setStyleSheet(
            "background-color: #167a99;"
            "color: white;"
            "padding: 12px;"
            "border-radius: 6px;"
        )

        analyze_button.clicked.connect(
            self.analyze_link
        )

        layout.addWidget(analyze_button)

        layout.addSpacing(15)

        grid = QGridLayout()

        self.link_result = self.create_metric(
            grid, "Resultado", 0, 0
        )

        self.link_protocol = self.create_metric(
            grid, "Protocolo", 0, 1
        )

        self.link_signals = self.create_metric(
            grid, "Indicios", 0, 2
        )

        layout.addLayout(grid)

        domain_title = QLabel(
            "Destino identificado"
        )

        domain_title.setStyleSheet(
            "color: #94a3b8;"
        )

        layout.addWidget(domain_title)

        self.link_domain = QLabel("—")

        self.link_domain.setTextFormat(
            Qt.TextFormat.PlainText
        )

        self.link_domain.setWordWrap(True)

        self.link_domain.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        self.link_domain.setStyleSheet(
            "background-color: #1b2029;"
            "padding: 15px;"
            "border-radius: 6px;"
            "font-size: 16px;"
        )

        layout.addWidget(self.link_domain)

        details_title = QLabel(
            "Detalles del análisis"
        )

        details_title.setStyleSheet(
            "font-weight: bold;"
        )

        layout.addWidget(details_title)

        self.link_details = QPlainTextEdit()

        self.link_details.setReadOnly(True)

        self.link_details.setPlaceholderText(
            "Los resultados aparecerán aquí."
        )

        self.link_details.setStyleSheet(
            "background-color: #0c1c29;"
            "border: 1px solid #284654;"
            "border-radius: 6px;"
            "padding: 10px;"
        )

        layout.addWidget(
            self.link_details, 1
        )

        notice = QLabel(
            "Análisis local. Aegis no abre el enlace "
            "ni envía la dirección a servicios externos."
        )

        notice.setWordWrap(True)

        notice.setStyleSheet(
            "color: #94a3b8;"
        )

        layout.addWidget(notice)

        clear_button = QPushButton(
            "Limpiar análisis"
        )

        clear_button.clicked.connect(
            self.clear_link
        )

        layout.addWidget(clear_button)

        return page

    def analyze_link(self):

        url = self.link_input.text()

        result = self.link_scanner.scan(url)

        status = result["status"]

        self.link_result.setText(status)

        self.link_result.setStyleSheet(
            "font-size: 22px;"
            "font-weight: bold;"
        )

        if status == "Revisar":

            color = "#f59e0b"

        elif status == "Sin avisos":

            color = "#22c55e"

        else:

            color = "#94a3b8"

        self.link_result.setStyleSheet(
            f"color: {color};"
            "font-size: 22px;"
            "font-weight: bold;"
        )

        self.link_protocol.setText(
            result["protocol"]
        )

        self.link_domain.setText(
            result["domain"]
        )

        signals = result["signals"]

        if status == "No analizable":

            self.link_signals.setText("—")

        else:

            self.link_signals.setText(
                str(len(signals))
            )

        if signals:

            details = "\n\n".join(

                f"• {signal}"

                for signal in signals
            )

        else:

            details = (

                "No se encontraron indicios "
                "con las reglas actuales.\n\n"

                "Esto no garantiza que el sitio sea seguro."
            )

        self.link_details.setPlainText(
            details
        )

    def clear_link(self):

        self.link_input.clear()

        self.link_result.setText("—")

        self.link_protocol.setText("—")

        self.link_signals.setText("—")

        self.link_domain.setText("—")

        self.link_details.clear()
