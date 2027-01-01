"""Ayuda local y conexión opcional a un modelo instalado en Ollama."""
import json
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
        root.setContentsMargins(22, 18, 22, 22)
        title = QLabel("Asistente Aegis")
        title.setObjectName("pageTitle")
        root.addWidget(title)
        caption = QLabel("Consulta conceptos de seguridad y aprende a interpretar los avisos.")
        caption.setStyleSheet("color: #89a6b9;")
        caption.setWordWrap(True)
        root.addWidget(caption)
        tabs = QTabWidget()
        tabs.addTab(self.create_chat(), "Preguntas")
        tabs.addTab(self.create_dictionary(), "Diccionario")
        root.addWidget(tabs, 1)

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
        self.privacy.setStyleSheet("color: #8faabb;")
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
        self.status.setStyleSheet("color: #89a6b9;")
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
            "Se envía únicamente tu pregunta al servidor Ollama de este equipo. "
            "Selecciona un modelo descargado localmente; no introduzcas datos privados. "
            "Ollama administra el modelo y su configuración. No se comparte el historial ni el estado del PC."
            if enabled else "Modo local: respuestas del diccionario, no es IA generativa.")
        self.status.setText("IA opcional: busca y selecciona un modelo instalado." if enabled else
                            "Sin conexión externa · consultas no guardadas por Aegis")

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

    def shutdown(self):
        self.closing = True
        self.timeout.stop()
        if self.reply is not None:
            self.reply.abort()
