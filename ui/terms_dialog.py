"""Diálogo previo a la supervisión; no inicia ningún monitor."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog, QLabel, QPlainTextEdit, QCheckBox, QPushButton, QVBoxLayout,
    QHBoxLayout, QMessageBox,
)
from core.terms_acceptance import TermsAcceptance, require_acceptance
from core.version import VERSION_LABEL
from ui.brand import aegis_icon
from ui.styles import STYLE

class TermsDialog(QDialog):
    def __init__(self, text):
        super().__init__()
        self.setWindowTitle("Aegis — Términos y condiciones")
        self.setWindowIcon(aegis_icon())
        self.setWindowModality(Qt.WindowModality.ApplicationModal)
        self.setStyleSheet(STYLE)
        self.resize(660, 505)
        self.setMinimumSize(480, 360)
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 12)
        root.setSpacing(9)
        title = QLabel("Términos y condiciones")
        title.setObjectName("pageTitle")
        root.addWidget(title)
        intro = QLabel(f"Antes de iniciar Aegis {VERSION_LABEL}, lee y acepta las condiciones de uso.")
        intro.setWordWrap(True)
        root.addWidget(intro)
        self.document = QPlainTextEdit()
        self.document.setReadOnly(True)
        self.document.setPlainText(text)
        root.addWidget(self.document, 1)
        self.consent = QCheckBox("He leído y acepto los términos y condiciones.")
        root.addWidget(self.consent)
        actions = QHBoxLayout()
        actions.addStretch()
        decline = QPushButton("No aceptar")
        decline.clicked.connect(self.reject)
        actions.addWidget(decline)
        self.accept_button = QPushButton("Aceptar y abrir Aegis")
        self.accept_button.setEnabled(False)
        self.accept_button.setAutoDefault(False)
        self.accept_button.setObjectName("primary")
        self.accept_button.clicked.connect(self.accept_checked)
        self.consent.toggled.connect(self.accept_button.setEnabled)
        actions.addWidget(self.accept_button)
        root.addLayout(actions)

    def accept_checked(self):
        if self.consent.isChecked():
            self.accept()

def confirm_terms():
    try:
        store = TermsAcceptance()
        return require_acceptance(
            store, lambda text: TermsDialog(text).exec() == QDialog.DialogCode.Accepted
        )
    except (OSError, ValueError) as error:
        QMessageBox.critical(None, "Aegis",
            "No se pudo leer o guardar la aceptación de los términos. "
            "No se iniciará la supervisión.\n\n" + str(error))
        return False
