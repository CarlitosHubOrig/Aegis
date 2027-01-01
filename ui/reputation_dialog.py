"""Consultas de reputación separadas por función, con credenciales en Ajustes."""
from concurrent.futures import ThreadPoolExecutor
from PySide6.QtCore import Qt, QTimer, QProcess
from PySide6.QtWidgets import (
    QDialog, QWidget, QVBoxLayout, QHBoxLayout, QFormLayout, QLabel, QLineEdit,
    QPushButton, QPlainTextEdit, QFileDialog, QMessageBox, QCheckBox, QStackedWidget, QGroupBox
)
from core.reputation import KINDS, VT, ABUSE, normalize, local_hash, ReputationError
from core.file_scan import scan_file, FileScanError
from core.local_tools import compare_sha256

def confirm_query(parent, provider, value):
    warning = QMessageBox(parent)
    warning.setWindowTitle("Confirmar consulta externa")
    warning.setIcon(QMessageBox.Icon.Question)
    warning.setTextFormat(Qt.TextFormat.PlainText)
    warning.setText(f"Se enviará este indicador a {provider}:\n\n{value}\n\n"
                    "El proveedor recibe la consulta y podría conservarla. No compartas información privada.")
    warning.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
    warning.setDefaultButton(QMessageBox.StandardButton.No)
    return warning.exec() == QMessageBox.StandardButton.Yes

class ReputationPanel(QWidget):
    """Panel fijo: archivo para la pestaña Archivos; IP para Conexiones."""
    def __init__(self, owner, kind="hash", value="", parent=None):
        super().__init__(parent)
        self.owner = owner
        self.kind = kind
        self.provider = KINDS[kind]
        self.job = None
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.setInterval(150)
        self.context = None
        self.selected_path = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        title = QLabel("Analizar archivo" if kind == "hash" else "Reputación de dirección IP")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        note = QLabel("Selecciona un archivo. Aegis calcula su huella SHA-256 sin subirlo." if kind == "hash" else
                      "Consulta reportes de una IP pública sin bloquear ni reportar la dirección.")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.file_name = QLabel("Ningún archivo seleccionado")
        self.file_name.setTextFormat(Qt.TextFormat.PlainText)
        self.file_name.setWordWrap(True)
        self.choose = QPushButton("Seleccionar archivo")
        self.choose.clicked.connect(self.select_file)
        if kind == "hash":
            layout.addWidget(self.choose)
            layout.addWidget(self.file_name)
        form = QFormLayout()
        self.value = QLineEdit(value)
        self.value.setMaxLength(64 if kind == "hash" else 100)
        if kind == "hash":
            self.value.textEdited.connect(self.manual_hash)
        self.value.setPlaceholderText("SHA-256 (se calcula automáticamente)" if kind == "hash" else "8.8.8.8")
        form.addRow("Huella SHA-256" if kind == "hash" else "Dirección IP", self.value)
        self.key_status = QLabel("Consulta la configuración en Ajustes.")
        form.addRow(self.provider, self.key_status)
        layout.addLayout(form)
        if kind == "hash":
            integrity = QGroupBox("Comparar integridad (local)")
            check = QFormLayout(integrity)
            self.expected_hash = QLineEdit()
            self.expected_hash.setPlaceholderText("SHA-256 publicado por la fuente de confianza")
            self.expected_hash.setMaxLength(256)
            check.addRow("Huella esperada", self.expected_hash)
            self.hash_comparison = QLabel("Introduce ambas huellas.")
            self.hash_comparison.setWordWrap(True)
            self.hash_comparison.setTextFormat(Qt.TextFormat.PlainText)
            check.addRow("Resultado", self.hash_comparison)
            self.value.textChanged.connect(self.update_hash_comparison)
            self.expected_hash.textChanged.connect(self.update_hash_comparison)
            layout.addWidget(integrity)
        self.save_alert = QCheckBox("Guardar aviso si un resultado requiere revisión")
        self.save_alert.setChecked(True)
        layout.addWidget(self.save_alert)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setPlaceholderText("El informe aparecerá aquí.")
        self.result_stack = QStackedWidget()
        self.result_stack.addWidget(self.output)
        if kind == "hash":
            self.defender_page = QWidget()
            results = QVBoxLayout(self.defender_page)
            results.setContentsMargins(0, 0, 0, 0)
            group = QGroupBox("Resultado de Microsoft Defender")
            summary = QVBoxLayout(group)
            self.defender_title = QLabel()
            self.defender_title.setTextFormat(Qt.TextFormat.PlainText)
            self.defender_title.setWordWrap(True)
            self.defender_file = QLabel()
            self.defender_file.setTextFormat(Qt.TextFormat.PlainText)
            self.defender_file.setWordWrap(True)
            self.defender_message = QLabel()
            self.defender_message.setTextFormat(Qt.TextFormat.PlainText)
            self.defender_message.setWordWrap(True)
            self.defender_history = QLabel()
            self.defender_history.setTextFormat(Qt.TextFormat.PlainText)
            self.defender_history.setWordWrap(True)
            summary.addWidget(self.defender_title)
            summary.addWidget(self.defender_file)
            summary.addWidget(self.defender_message)
            summary.addWidget(self.defender_history)
            self.defender_details_button = QPushButton("Ver detalles técnicos")
            self.defender_details_button.clicked.connect(self.toggle_defender_details)
            summary.addWidget(self.defender_details_button, 0, Qt.AlignmentFlag.AlignLeft)
            results.addWidget(group)
            self.defender_details = QPlainTextEdit()
            self.defender_details.setReadOnly(True)
            self.defender_details.hide()
            results.addWidget(self.defender_details, 1)
            results.addStretch()
            self.result_stack.addWidget(self.defender_page)
        layout.addWidget(self.result_stack, 1)
        buttons = QHBoxLayout()
        self.settings = QPushButton("Configurar clave en Ajustes")
        self.settings.clicked.connect(self.go_settings)
        buttons.addWidget(self.settings)
        buttons.addStretch()
        self.query = QPushButton("Consultar VirusTotal" if kind == "hash" else "Consultar reputación")
        self.query.clicked.connect(self.submit)
        if kind == "hash":
            self.defender = QPushButton("Analizar con Defender")
            self.defender.setEnabled(False)
            self.defender.clicked.connect(self.start_defender)
            buttons.addWidget(self.defender)
        buttons.addWidget(self.query)
        layout.addLayout(buttons)
        if kind == "hash":
            security = QPushButton("Abrir Seguridad de Windows")
            security.clicked.connect(lambda: self.owner.open_windows_security())
            layout.addWidget(security, 0, Qt.AlignmentFlag.AlignLeft)

    def update_hash_comparison(self, *_):
        actual, expected = self.value.text(), self.expected_hash.text()
        if not actual.strip() or not expected.strip():
            result, color = "Introduce ambas huellas.", "#ffffff"
        else:
            try:
                matches = compare_sha256(actual, expected)
            except ReputationError:
                result, color = "Se necesitan dos huellas hexadecimales completas de 64 caracteres.", "#ffffff"
            else:
                if matches:
                    result, color = "Coinciden. Esto no garantiza que el archivo sea seguro.", "#ffffff"
                else:
                    result, color = "No coinciden. Revisa el origen y la versión del archivo.", "#ffffff"
        self.hash_comparison.setText(result)
        self.hash_comparison.setStyleSheet(f"color: {color};")

    def go_settings(self):
        dialog = self.parentWidget()
        if isinstance(dialog, QDialog):
            dialog.reject()
        self.owner.navigate_to(9)

    def refresh_key(self):
        linked = bool(getattr(self.owner, "reputation_keys", {}).get(self.provider))
        self.key_status.setText("Clave guardada" if linked else "Sin clave configurada")
        self.query.setEnabled(linked and self.job is None)
        self.settings.setEnabled(self.job is None)
        if self.kind == "hash":
            self.defender.setEnabled(bool(self.selected_path) and self.job is None)

    def show_text_result(self):
        self.result_stack.setCurrentWidget(self.output)

    def toggle_defender_details(self):
        show = self.defender_details.isHidden()
        self.defender_details.setVisible(show)
        self.defender_details_button.setText("Ocultar detalles técnicos" if show else "Ver detalles técnicos")

    def show_defender_result(self, path, result, saved_text=""):
        from pathlib import Path
        color = "#ffffff" if result.confirmed_no_threats else "#ffffff" if result.review or result.status != "Análisis completado" else "#ffffff"
        self.defender_title.setText(result.status)
        self.defender_title.setStyleSheet(f"font-size: 14px; font-weight: 600; color: {color};")
        self.defender_file.setText("Archivo: " + Path(path).name)
        self.defender_file.setToolTip(str(path))
        self.defender_message.setText(result.message)
        self.defender_history.setText(saved_text)
        self.defender_history.setVisible(bool(saved_text))
        code = str(result.code) if result.code is not None else "No disponible"
        self.defender_details.setPlainText(f"Código de salida: {code}\n\nSalida de Defender:\n{result.output or 'No disponible'}")
        self.defender_details.hide()
        self.defender_details_button.setText("Ver detalles técnicos")
        self.result_stack.setCurrentWidget(self.defender_page)

    def manual_hash(self, *_):
        self.selected_path = None
        self.file_name.setText("Huella introducida manualmente")
        self.file_name.setToolTip("")
        self.show_text_result()
        self.output.clear()
        self.refresh_key()

    @property
    def defender_busy(self):
        return self.job is not None and self.context is not None and self.context[0] == "defender"

    def start_defender(self):
        if self.kind != "hash" or self.job is not None or not self.selected_path:
            return
        if getattr(self.owner, "usb_page", None) and self.owner.usb_page.scan_busy:
            self.show_text_result()
            self.output.setPlainText("Espera a que termine el análisis USB de Defender.")
            return
        if self.owner.scan_process.state() != QProcess.ProcessState.NotRunning:
            self.show_text_result()
            self.output.setPlainText("Espera a que termine el análisis rápido de Defender.")
            return
        path = self.selected_path
        question = QMessageBox(self)
        question.setWindowTitle("Analizar archivo con Defender")
        question.setTextFormat(Qt.TextFormat.PlainText)
        question.setIcon(QMessageBox.Icon.Question)
        question.setText(f"Archivo: {path}\n\nDefender analizará este archivo sin aplicar acciones de remediación en este análisis. "
                         "La protección en tiempo real y las políticas existentes de Defender siguen activas. "
                         "Puede ser necesario abrir Aegis como administrador.")
        question.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        question.setDefaultButton(QMessageBox.StandardButton.No)
        if question.exec() != QMessageBox.StandardButton.Yes:
            return
        self.show_text_result()
        if (getattr(self.owner, "usb_page", None) and self.owner.usb_page.scan_busy) or self.owner.scan_process.state() != QProcess.ProcessState.NotRunning:
            self.output.setPlainText("Ya hay otro análisis de Defender en curso.")
            return
        self.context = ("defender", path, self.save_alert.isChecked())
        self.output.setPlainText("Defender está analizando el archivo. Esperando resultado (hasta 3 minutos)…")
        self.job = self.pool.submit(scan_file, path)
        self.set_busy(True)

    def select_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Elegir archivo local")
        if path:
            self.start_hash(path)

    def start_hash(self, path):
        if self.job is not None:
            return
        from pathlib import Path
        self.show_text_result()
        self.value.clear()
        self.selected_path = str(path)
        self.file_name.setText(Path(path).name)
        self.file_name.setToolTip(str(path))
        self.output.setPlainText("Calculando huella SHA-256 localmente…")
        self.context = ("hash_local",)
        self.job = self.pool.submit(local_hash, path)
        self.set_busy(True)

    def submit(self):
        if self.job is not None:
            return
        self.show_text_result()
        try:
            value = normalize(self.kind, self.value.text())
        except ReputationError as error:
            self.output.setPlainText(str(error))
            return
        key = self.owner.reputation_keys.get(self.provider)
        if not key:
            self.output.setPlainText("Configura la clave en Ajustes.")
            return
        if not confirm_query(self, self.provider, value):
            return
        self.context = ("lookup", self.kind, value, self.save_alert.isChecked())
        self.output.setPlainText("Consultando informe existente…")
        self.job = self.pool.submit(self.owner.reputation_client.lookup, self.kind, value, key)
        self.set_busy(True)

    def set_busy(self, busy):
        if busy:
            self.timer.start()
        else:
            self.timer.stop()
        for widget in (self.value, self.choose, self.save_alert, self.settings):
            widget.setEnabled(not busy)
        self.refresh_key()

    def poll(self):
        if self.job is None or not self.job.done():
            return
        job, context = self.job, self.context
        self.job = None
        self.context = None
        self.set_busy(False)
        try:
            result = job.result()
        except (ReputationError, FileScanError) as error:
            self.output.setPlainText(str(error))
            return
        except Exception:
            self.output.setPlainText("No se pudo completar la comprobación.")
            return
        if context[0] == "hash_local":
            self.value.setText(result)
            self.output.setPlainText("Huella calculada. Puedes consultar VirusTotal o analizar el archivo con Defender.")
            return
        if context[0] == "defender":
            _, path, save = context
            saved_text = ""
            if result.review and save:
                try:
                    self.owner.register_file_scan_alert(path, result)
                    saved_text = "Aviso guardado en Historial."
                except Exception:
                    saved_text = "No se pudo guardar el aviso."
            self.show_defender_result(path, result, saved_text)
            return
        _, kind, value, save = context
        self.output.setPlainText(f"{result.provider} — {result.status}\n\n{result.details}")
        if result.review and save:
            try:
                stored = self.owner.register_reputation_alert(kind, value, result)
                self.output.appendPlainText("\nAviso registrado." if stored else "\nYa existe un aviso de esta consulta en esta sesión.")
            except Exception:
                self.output.appendPlainText("\nNo se pudo guardar el aviso.")

    def shutdown(self):
        self.timer.stop()
        self.pool.shutdown(wait=False, cancel_futures=True)

class IpReputationDialog(QDialog):
    def __init__(self, owner, value=""):
        super().__init__(owner)
        self.setWindowTitle("Aegis — Reputación de IP")
        self.resize(650, 400)
        layout = QVBoxLayout(self)
        self.panel = ReputationPanel(owner, "ip", value, self)
        layout.addWidget(self.panel)
        close = QPushButton("Cerrar")
        close.clicked.connect(self.reject)
        layout.addWidget(close)
        self.panel.refresh_key()

    def reject(self):
        if self.panel.job is None:
            super().reject()

    def closeEvent(self, event):
        if self.panel.job is not None:
            event.ignore()
        else:
            super().closeEvent(event)
