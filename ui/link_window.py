
from PySide6.QtCore import Qt, QTimer
from concurrent.futures import ThreadPoolExecutor
from core.reputation import VT, ReputationError, link_indicator
from ui.reputation_dialog import confirm_query

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QLineEdit,
    QPlainTextEdit, QHBoxLayout, QComboBox, QCheckBox
)

from ui.traffic_window import TrafficWindow
from core.link_scanner import LinkScanner


class LinkWindow(TrafficWindow):

    def __init__(self):

        super().__init__()

        self.link_scanner = LinkScanner()
        self.link_vt_pool = ThreadPoolExecutor(max_workers=1)
        self.link_vt_job = None
        self.link_vt_context = None
        self.link_vt_timer = QTimer(self)
        self.link_vt_timer.timeout.connect(self.poll_link_reputation)
        self.link_vt_timer.setInterval(150)

    def create_placeholder(self, name):

        if name == "Enlaces":

            return self.create_link_page()

        return super().create_placeholder(name)

    def create_link_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            12, 12, 12, 12
        )

        layout.addWidget(
            self.create_title("Analizador de enlaces")
        )

        description = QLabel(
            "Analiza una dirección sin abrir el sitio web."
        )

        description.setStyleSheet(
            "color: #ffffff;"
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
            "background-color: #3b3b3b;"
            "color: white;"
            "padding: 6px;"
            "border-radius: 2px;"
        )

        analyze_button.clicked.connect(
            self.analyze_link
        )

        actions = QHBoxLayout()
        actions.addWidget(analyze_button, 1)
        self.link_vt_mode = QComboBox()
        self.link_vt_mode.addItems(["Enlace completo", "Solo dominio"])
        self.link_vt_mode.hide()
        actions.addWidget(self.link_vt_mode)
        self.link_vt_button = QPushButton("Analizar con VirusTotal")
        self.link_vt_button.clicked.connect(self.check_link_reputation)
        self.link_vt_button.hide()
        actions.addWidget(self.link_vt_button)
        layout.addLayout(actions)
        self.link_vt_note = QLabel("VirusTotal: configura una clave en Ajustes para consultar informes existentes.")
        self.link_vt_note.setWordWrap(True)
        self.link_vt_note.setObjectName("muted")
        layout.addWidget(self.link_vt_note)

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
            "color: #ffffff;"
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
            "background-color: #202020;"
            "padding: 6px;"
            "border-radius: 2px;"
            "font-size: 14px;"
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
            "background-color: #212121;"
            "border: 1px solid #494949;"
            "border-radius: 2px;"
            "padding: 10px;"
        )

        layout.addWidget(
            self.link_details, 1
        )

        self.link_vt_result = QPlainTextEdit()
        self.link_vt_result.setReadOnly(True)
        self.link_vt_result.setMaximumHeight(105)
        self.link_vt_result.setMinimumHeight(65)
        self.link_details.setMinimumHeight(55)
        self.link_vt_result.setPlaceholderText("Resultado de VirusTotal")
        self.link_vt_result.hide()
        layout.addWidget(self.link_vt_result)
        self.link_vt_save = QCheckBox("Guardar aviso de VirusTotal si hay indicios (solo dominio)")
        self.link_vt_save.setChecked(True)
        self.link_vt_save.hide()
        layout.addWidget(self.link_vt_save)
        self.link_input.textChanged.connect(self.clear_link_reputation)
        self.link_vt_mode.currentIndexChanged.connect(self.clear_link_reputation)

        notice = QLabel(
            "Analizar enlace es local. Consultar reputación es opcional y requiere tu confirmación."
        )

        notice.setWordWrap(True)

        notice.setStyleSheet(
            "color: #ffffff;"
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

    def refresh_link_reputation_controls(self):
        linked = bool(getattr(self, "reputation_keys", {}).get(VT))
        busy = self.link_vt_job is not None
        self.link_vt_button.setVisible(linked)
        self.link_vt_mode.setVisible(linked)
        self.link_vt_result.setVisible(linked)
        self.link_vt_save.setVisible(linked)
        self.link_vt_button.setEnabled(linked and not busy)
        self.link_vt_mode.setEnabled(not busy)
        self.link_vt_save.setEnabled(not busy)
        self.link_vt_note.setVisible(not linked)

    def clear_link_reputation(self, *_):
        if getattr(self, "link_vt_job", None) is None:
            self.link_vt_result.clear()

    def check_link_reputation(self):
        if self.link_vt_job is not None:
            return
        key = self.reputation_keys.get(VT)
        if not key:
            return
        raw = self.link_input.text()
        domain_only = self.link_vt_mode.currentIndex() == 1
        try:
            kind, value = link_indicator(raw, domain_only)
        except ReputationError as error:
            self.link_vt_result.setPlainText(str(error))
            return
        if not confirm_query(self, VT, value):
            return
        self.link_vt_context = (raw, kind, value, self.link_vt_save.isChecked())
        self.link_vt_result.setPlainText("VirusTotal: consultando informe existente…")
        self.link_vt_job = self.link_vt_pool.submit(self.reputation_client.lookup, kind, value, key)
        self.link_vt_timer.start()
        self.refresh_link_reputation_controls()

    def poll_link_reputation(self):
        if self.link_vt_job is None or not self.link_vt_job.done():
            return
        job, context = self.link_vt_job, self.link_vt_context
        self.link_vt_job = None
        self.link_vt_context = None
        self.link_vt_timer.stop()
        self.refresh_link_reputation_controls()
        raw, kind, value, save = context
        try:
            result = job.result()
        except ReputationError as error:
            self.link_vt_result.setPlainText(str(error) if self.link_input.text() == raw else "La consulta anterior terminó. Vuelve a consultar el enlace actual.")
            return
        except Exception:
            self.link_vt_result.setPlainText("No se pudo completar la consulta.")
            return
        if self.link_input.text() == raw:
            self.link_vt_result.setPlainText(f"VirusTotal — {result.status}\n{result.details}")
        else:
            self.link_vt_result.setPlainText("La consulta anterior terminó. Vuelve a consultar el enlace actual.")
        if result.review and save:
            try:
                saved = self.register_reputation_alert(kind, value, result)
                if self.link_input.text() == raw:
                    self.link_vt_result.appendPlainText("Aviso guardado." if saved else "El aviso ya estaba registrado.")
            except Exception:
                self.link_vt_result.appendPlainText("No se pudo guardar el aviso.")

    def closeEvent(self, event):
        super().closeEvent(event)
        if event.isAccepted():
            self.link_vt_timer.stop()
            self.link_vt_pool.shutdown(wait=False, cancel_futures=True)

    def analyze_link(self):

        url = self.link_input.text()

        result = self.link_scanner.scan(url)

        status = result["status"]

        self.link_result.setText(status)

        self.link_result.setStyleSheet(
            "font-size: 14px;"
            "font-weight: bold;"
        )

        if status == "Revisar":

            color = "#ffffff"

        elif status == "Sin avisos":

            color = "#ffffff"

        else:

            color = "#ffffff"

        self.link_result.setStyleSheet(
            f"color: {color};"
            "font-size: 14px;"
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
