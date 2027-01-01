"""Ayuda local y conexión opcional a un modelo instalado en Ollama."""
import json
from pathlib import Path
from PySide6.QtGui import QPixmap
from ui.brand import ASSETS
from PySide6.QtCore import Qt, QUrl, QTimer, QByteArray
from PySide6.QtNetwork import QNetworkAccessManager, QNetworkRequest, QNetworkReply, QNetworkProxy
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QFrame, QLabel,
                               QPlainTextEdit, QLineEdit, QPushButton, QListWidget,
                               QComboBox, QCheckBox, QTabWidget)
from core.assistant_knowledge import ENTRIES, normalize, answer, format_entry

BASE = "http://127.0.0.1:11434"
SYSTEM = ("Eres el asistente de ciberseguridad de Aegis. Responde en español sencillo, "
          "con consejos defensivos, prudentes y no destructivos. No tienes acceso al "
          "equipo ni a sus resultados; no inventes diagnósticos. Si no sabes, dilo. "
          "No pidas contraseñas ni recomiendes desactivar protecciones.")

def local_model_names(data):
    names = []
    for item in data.get("models", []):
        if not isinstance(item, dict):
            continue
        name = item.get("name") or item.get("model")
        if (isinstance(name, str) and name and "cloud" not in name.lower()
                and not item.get("remote_model") and not item.get("remote_host")
                and isinstance(item.get("size"), (int, float)) and item["size"] > 0):
            names.append(name)
    return sorted(set(names))

class AssistantPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.manager = QNetworkAccessManager(self)
        self.manager.setProxy(QNetworkProxy(QNetworkProxy.ProxyType.NoProxy))
        self.reply = None
        self.response_too_large = False
        self.response = bytearray()
        self.timeout = QTimer(self)
        self.timeout.setSingleShot(True)
        self.timeout.timeout.connect(self.cancel_request)
        self.closing = False
        self.mode = "local"

        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        title = QLabel("Ayuda de Aegis")
        title.setObjectName("pageTitle")
        root.addWidget(title)
        caption = QLabel("Guía de uso, consultas y documentación de la aplicación.")
        caption.setStyleSheet("color: #ffffff;")
        caption.setWordWrap(True)
        root.addWidget(caption)
        self.alert_context = ""
        self.tabs = QTabWidget()
        self.tabs.addTab(self.create_dictionary(), "Diccionario")
        self.tabs.addTab(self.create_chat(), "Preguntas")
        self.tabs.addTab(self.create_document("GUIA.txt"), "Guía de uso")
        self.tabs.addTab(self.create_document("TERMINOS.txt"), "Términos")
        self.tabs.addTab(self.create_document("CREDITOS.txt", logo=True), "Créditos")
        root.addWidget(self.tabs, 1)

    def create_document(self, name, logo=False):
        page = QWidget()
        layout = QVBoxLayout(page)
        if logo:
            mark = QLabel()
            pix = QPixmap(str(ASSETS / "logo.png"))
            if not pix.isNull():
                mark.setPixmap(pix.scaled(88, 88, Qt.AspectRatioMode.KeepAspectRatio,
                                          Qt.TransformationMode.SmoothTransformation))
            mark.setAlignment(Qt.AlignmentFlag.AlignHCenter)
            layout.addWidget(mark)
        document = QPlainTextEdit()
        document.setReadOnly(True)
        try:
            document.setPlainText((Path(__file__).resolve().parents[1] / "docs" / name).read_text(encoding="utf-8"))
        except OSError:
            document.setPlainText("No se encontró el documento. Reinstala Aegis desde el paquete original.")
        layout.addWidget(document, 1)
        return page

    def create_chat(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        panel = QFrame()
        panel.setObjectName("panel")
        config = QVBoxLayout(panel)
        self.consent = QCheckBox("Usar un modelo de IA de Ollama (opcional)")
        self.consent.toggled.connect(self.change_mode)
        config.addWidget(self.consent)
        self.privacy = QLabel("Modo local: respuestas del diccionario, no es IA generativa.")
        self.privacy.setWordWrap(True)
        self.privacy.setStyleSheet("color: #ffffff;")
        config.addWidget(self.privacy)
        models = QHBoxLayout()
        self.model = QComboBox()
        self.model.setEnabled(False)
        self.model.setPlaceholderText("Modelo instalado")
        models.addWidget(self.model, 1)
        self.discover = QPushButton("Buscar modelos")
        self.discover.setEnabled(False)
        self.discover.clicked.connect(self.discover_models)
        models.addWidget(self.discover)
        config.addLayout(models)
        layout.addWidget(panel)
        self.context_panel = QFrame()
        self.context_panel.setObjectName("panel")
        context_layout = QVBoxLayout(self.context_panel)
        context_layout.addWidget(QLabel("Aviso seleccionado · explicación local"))
        self.context_view = QPlainTextEdit()
        self.context_view.setReadOnly(True)
        self.context_view.setMinimumHeight(110)
        self.context_view.setMaximumHeight(160)
        context_layout.addWidget(self.context_view)
        context_actions = QHBoxLayout()
        self.explain_ai = QPushButton("Consultar este aviso con IA")
        self.explain_ai.setEnabled(False)
        self.explain_ai.clicked.connect(self.submit_alert)
        context_actions.addWidget(self.explain_ai)
        remove = QPushButton("Quitar aviso")
        remove.clicked.connect(self.clear_alert_context)
        context_actions.addWidget(remove)
        context_layout.addLayout(context_actions)
        self.context_note = QLabel("")
        self.context_note.setWordWrap(True)
        context_layout.addWidget(self.context_note)
        layout.addWidget(self.context_panel)
        self.context_panel.hide()
        self.model.currentTextChanged.connect(self.update_alert_button)
        self.transcript = QPlainTextEdit()
        self.transcript.setReadOnly(True)
        self.transcript.setMaximumBlockCount(1000)
        self.transcript.setPlainText("AEGIS · AYUDA LOCAL\nPregunta por un concepto, por ejemplo: ¿Qué es un PID?\n")
        layout.addWidget(self.transcript, 1)
        shortcuts = QHBoxLayout()
        for label, question in (("¿Qué es un PID?", "¿Qué es un PID?"),
                                ("¿Qué significa una alerta?", "¿Qué significa una alerta?"),
                                ("¿Qué es phishing?", "¿Qué es phishing?")):
            btn = QPushButton(label)
            btn.clicked.connect(lambda checked=False, q=question: self.question.setText(q))
            shortcuts.addWidget(btn)
        layout.addLayout(shortcuts)
        actions = QHBoxLayout()
        self.question = QLineEdit()
        self.question.setMaxLength(1500)
        self.question.setPlaceholderText("Escribe tu pregunta…")
        self.question.returnPressed.connect(self.submit)
        actions.addWidget(self.question, 1)
        self.send = QPushButton("Consultar")
        self.send.setObjectName("primary")
        self.send.clicked.connect(self.submit)
        actions.addWidget(self.send)
        self.cancel = QPushButton("Cancelar")
        self.cancel.setEnabled(False)
        self.cancel.clicked.connect(self.cancel_request)
        actions.addWidget(self.cancel)
        clear = QPushButton("Limpiar")
        clear.clicked.connect(self.transcript.clear)
        actions.addWidget(clear)
        layout.addLayout(actions)
        self.status = QLabel("Sin conexión externa · consultas no guardadas por Aegis")
        self.status.setWordWrap(True)
        self.status.setStyleSheet("color: #ffffff;")
        layout.addWidget(self.status)
        return page

    def create_dictionary(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        search = QLineEdit()
        search.setPlaceholderText("Buscar término (IP, malware, firewall…)")
        layout.addWidget(search)
        split = QHBoxLayout()
        self.words = QListWidget()
        self.words.setMinimumWidth(210)
        self.words.setWordWrap(True)
        self.words.setMaximumWidth(290)
        self.definition = QPlainTextEdit()
        self.definition.setReadOnly(True)
        split.addWidget(self.words, 1)
        split.addWidget(self.definition, 3)
        layout.addLayout(split, 1)
        self.words.currentTextChanged.connect(self.show_definition)
        search.textChanged.connect(self.filter_words)
        self.filter_words("")
        return page

    def filter_words(self, query):
        self.words.clear()
        q = normalize(query)
        for entry in sorted(ENTRIES, key=lambda e: e[0]):
            if not q or q in normalize(entry[0] + " " + entry[1]):
                self.words.addItem(entry[0])
        if self.words.count():
            self.words.setCurrentRow(0)
        else:
            self.definition.setPlainText("No hay coincidencias.")

    def show_definition(self, title):
        for entry in ENTRIES:
            if entry[0] == title:
                self.definition.setPlainText(format_entry(entry))
                return

    def change_mode(self, enabled):
        self.model.setEnabled(enabled)
        self.discover.setEnabled(enabled)
        self.privacy.setText(
            "Se envía únicamente tu pregunta o el resumen del aviso que elijas al servidor Ollama de este equipo. "
            "Selecciona un modelo descargado localmente; no introduzcas datos privados. "
            "Ollama administra el modelo y su configuración. No se comparte automáticamente el historial ni los detalles técnicos del PC."
            if enabled else "Modo local: respuestas del diccionario, no es IA generativa.")
        self.status.setText("IA opcional: busca y selecciona un modelo instalado." if enabled else
                            "Sin conexión externa · consultas no guardadas por Aegis")
        self.update_alert_button()

    def load_alert_context(self, context):
        self.alert_context = context
        self.context_view.setPlainText(context)
        self.context_panel.show()
        self.tabs.setCurrentIndex(1)
        self.update_alert_button()
        if self.reply is None:
            self.status.setText("Aviso cargado. Sigue las indicaciones para consultar con IA.")
            if not self.consent.isChecked():
                self.consent.setFocus()
            elif not self.model.currentText():
                self.discover.setFocus()
            else:
                self.explain_ai.setFocus()

    def clear_alert_context(self):
        self.alert_context = ""
        self.context_view.clear()
        self.context_panel.hide()
        self.update_alert_button()

    def update_alert_button(self, *_):
        ready = bool(self.alert_context and self.consent.isChecked()
                     and self.model.currentText() and self.reply is None)
        self.explain_ai.setEnabled(ready)
        if self.reply is not None:
            self.context_note.setText("Espera a que termine la consulta actual o pulsa Cancelar.")
        elif not self.consent.isChecked():
            self.context_note.setText("Para usar IA real: activa la casilla Usar un modelo de IA de Ollama de arriba.")
        elif not self.model.currentText():
            self.context_note.setText("Abre Ollama, instala un modelo local y pulsa Buscar modelos. Luego selecciona un modelo.")
        else:
            self.context_note.setText("Pulsa Consultar este aviso con IA para enviar únicamente el resumen visible a Ollama.")

    def submit_alert(self):
        if not (self.alert_context and self.consent.isChecked()
                and self.model.currentText() and self.reply is None):
            return
        context = self.alert_context
        self.transcript.appendPlainText("\nAVISO CONSULTADO · RESUMEN LOCAL\n" + context)
        self.start_request("alert", "/api/chat", {
            "model": self.model.currentText(),
            "messages": [
                {"role": "system", "content": SYSTEM +
                 " Recibirás un resumen de reglas de Aegis, no un diagnóstico. "
                 "Explica qué ocurrió, qué no se sabe y qué paso seguro dar primero. "
                 "No cambies la prioridad asignada, no inventes datos, no ofrezcas comandos "
                 "ni instrucciones para modificar el sistema. No tienes herramientas ni puedes actuar."},
                {"role": "user", "content": context},
            ],
            "stream": False,
            "keep_alive": 0,
            "options": {"num_predict": 450, "num_ctx": 2048},
        })

    def discover_models(self):
        if self.consent.isChecked() and self.reply is None:
            self.model.clear()
            self.start_request("models", "/api/tags")

    def submit(self):
        question = self.question.text().strip()
        if not question or self.reply is not None:
            return
        if self.consent.isChecked() and not self.model.currentText():
            self.status.setText("Busca un modelo local instalado o desactiva el modo IA.")
            return
        self.question.clear()
        self.transcript.appendPlainText("\nTÚ\n" + question)
        if not self.consent.isChecked():
            self.transcript.appendPlainText("\nAEGIS · DICCIONARIO\n" + answer(question))
            self.status.setText("Respuesta de la guía local, no generada por IA.")
            return
        self.start_request("chat", "/api/chat", {
            "model": self.model.currentText(),
            "messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": question}],
            "stream": False,
            "keep_alive": 0,
            "options": {"num_predict": 450, "num_ctx": 2048},
        })

    def start_request(self, mode, path, payload=None):
        self.mode = mode
        self.response = bytearray()
        self.response_too_large = False
        request = QNetworkRequest(QUrl(BASE + path))
        request.setAttribute(QNetworkRequest.Attribute.RedirectPolicyAttribute,
                             QNetworkRequest.RedirectPolicy.ManualRedirectPolicy)
        request.setHeader(QNetworkRequest.KnownHeaders.ContentTypeHeader, "application/json")
        self.reply = (self.manager.get(request) if payload is None else
                      self.manager.post(request, QByteArray(json.dumps(payload).encode("utf-8"))))
        self.reply.readyRead.connect(self.read_response)
        self.reply.finished.connect(self.finish_request)
        self.consent.setEnabled(False)
        self.model.setEnabled(False)
        self.discover.setEnabled(False)
        self.send.setEnabled(False)
        self.cancel.setEnabled(True)
        self.update_alert_button()
        self.status.setText("Consultando Ollama en este equipo…")
        self.timeout.start(5000 if mode == "models" else 120000)

    def read_response(self):
        if self.reply is None:
            return
        self.response.extend(bytes(self.reply.readAll()))
        if len(self.response) > 2_000_000:
            self.response_too_large = True
            self.reply.abort()

    def cancel_request(self):
        if self.reply is not None:
            self.reply.abort()

    def finish_request(self):
        reply = self.reply
        if reply is None:
            return
        self.timeout.stop()
        self.response.extend(bytes(reply.readAll()))
        self.reply = None
        try:
            if self.closing:
                return
            http = reply.attribute(QNetworkRequest.Attribute.HttpStatusCodeAttribute)
            if self.response_too_large or len(self.response) > 2_000_000:
                raise ValueError("Respuesta demasiado extensa.")
            if reply.error() != QNetworkReply.NetworkError.NoError or http != 200:
                raise ValueError("No se pudo completar la consulta. Comprueba que Ollama esté abierto "
                                 "y tenga un modelo local descargado. También puedes usar el diccionario.")
            data = json.loads(self.response)
            if self.mode == "models":
                names = local_model_names(data)
                self.model.addItems(names)
                if len(names) == 1:
                    self.model.setCurrentIndex(0)
                self.status.setText((f"{len(names)} modelos disponibles; selecciona uno." if len(names) > 1 else "1 modelo disponible.") if names else
                                    "No hay modelos locales compatibles instalados.")
            else:
                text = data.get("message", {}).get("content", "")
                if not isinstance(text, str) or not text.strip():
                    raise ValueError("El modelo no devolvió una respuesta de texto.")
                self.transcript.appendPlainText("\nAEGIS · IA (verifica la respuesta)\n" + text)
                self.status.setText("Respuesta del modelo; puede contener errores. No se ejecutó ninguna acción.")
        except (ValueError, TypeError, AttributeError, KeyError) as error:
            self.status.setText(str(error))
        finally:
            reply.deleteLater()
            if not self.closing:
                enabled = self.consent.isChecked()
                self.consent.setEnabled(True)
                self.model.setEnabled(enabled)
                self.discover.setEnabled(enabled)
                self.send.setEnabled(True)
                self.cancel.setEnabled(False)
                self.update_alert_button()

    def shutdown(self):
        self.closing = True
        self.timeout.stop()
        if self.reply is not None:
            self.reply.abort()
