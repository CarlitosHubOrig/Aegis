"""Explicación inmediata de un aviso, sin conexión ni modelo de IA."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout, QHBoxLayout
)

from core.alert_context import build_alert_context


class AlertExplanationDialog(QDialog):
    def __init__(self, alert, parent=None):
        super().__init__(parent)
        alert = dict(alert)
        self.context = build_alert_context(alert)
        self.setWindowTitle("Aegis — Explicación del aviso")
        self.resize(660, 420)
        layout = QVBoxLayout(self)
        title = QLabel(str(alert.get("title") or "Aviso seleccionado"))
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setWordWrap(True)
        title.setStyleSheet("font-size: 14px; font-weight: bold;")
        layout.addWidget(title)
        self.explanation = QPlainTextEdit(self.context)
        self.explanation.setReadOnly(True)
        layout.addWidget(self.explanation, 1)
        note = QLabel("Esta explicación procede de las reglas de Aegis. No requiere internet ni IA. "
                      "Para una explicación generativa puedes consultar un modelo local de Ollama.")
        note.setWordWrap(True)
        layout.addWidget(note)
        row = QHBoxLayout()
        self.ask_ai = QPushButton("Abrir asistente de IA")
        self.ask_ai.clicked.connect(self.accept)
        row.addWidget(self.ask_ai)
        row.addStretch()
        self.back = QPushButton("Volver a alertas")
        self.back.clicked.connect(self.reject)
        self.back.setDefault(True)
        row.addWidget(self.back)
        layout.addLayout(row)
