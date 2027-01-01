"""Vista de estado interno: no ejecuta comandos ni modifica Windows."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QTableWidget, QTableWidgetItem, QHeaderView, QPlainTextEdit)
from core.health import OK, LIMITED, NO_DATA, ERROR, STALE, PENDING, OFF, ATTENTION

COLORS = {OK:"#ffffff", LIMITED:"#ffffff", NO_DATA:"#ffffff",
          ERROR:"#ffffff", STALE:"#ffffff", PENDING:"#ffffff", OFF:"#ffffff"}

def summary(rows):
    healthy = sum(r.state == OK for r in rows)
    limited = sum(r.state == LIMITED for r in rows)
    attention = sum(r.state in ATTENTION for r in rows)
    pending = sum(r.state == PENDING for r in rows)
    manual = sum(r.state == OFF for r in rows)
    return (f"{healthy} operativos · {limited} limitados · {attention} sin supervisión confirmada"
            + (f" · {pending} esperando" if pending else "")
            + (f" · {manual} manuales" if manual else ""))

class DiagnosticPage(QWidget):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.rows = []
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.addWidget(owner.create_title("Estado de los monitores"))
        note = QLabel("Comprueba si Aegis recibe datos. «Operativo» significa que la consulta funciona; no garantiza que el equipo esté protegido.")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.summary = QLabel("Esperando la primera comprobación…")
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Monitor", "Estado", "Último intento", "Última lectura útil"])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().hide()
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for column, width in enumerate((300, 155, 125, 140)):
            self.table.setColumnWidth(column, width)
        header.setStretchLastSection(True)
        layout.addWidget(self.table, 1)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setMinimumHeight(100)
        self.detail.setMaximumHeight(155)
        self.detail.setPlaceholderText("Selecciona un monitor para conocer su estado y qué puedes hacer.")
        layout.addWidget(self.detail)
        row = QHBoxLayout()
        self.open_module = QPushButton("Abrir apartado")
        self.open_module.setEnabled(False)
        self.open_module.clicked.connect(self.navigate)
        row.addWidget(self.open_module)
        refresh = QPushButton("Actualizar vista")
        refresh.setToolTip("Vuelve a mostrar el estado registrado. No inicia análisis ni cambia permisos.")
        refresh.clicked.connect(self.update_view)
        row.addWidget(refresh)
        row.addStretch()
        layout.addLayout(row)
        self.table.currentCellChanged.connect(self.selection_changed)

    def update_view(self, *_):
        self.render(self.owner.health.snapshot())

    def render(self, rows):
        self.rows = rows
        self.summary.setText(summary(rows))
        self.table.blockSignals(True)
        try:
            if self.table.rowCount() != len(rows):
                self.table.setRowCount(len(rows))
            for i, row in enumerate(rows):
                values = (row.spec.name, row.state, row.last_attempt, row.last_usable)
                for col,value in enumerate(values):
                    item = self.table.item(i, col)
                    if item is None or item.text() != value:
                        item = QTableWidgetItem(value)
                        if col == 1:
                            item.setForeground(QColor(COLORS[row.state]))
                        self.table.setItem(i, col, item)
            if rows and self.table.currentRow() < 0:
                self.table.setCurrentCell(0, 0)
        finally:
            self.table.blockSignals(False)
        self.selection_changed()

    def selection_changed(self, *_):
        index = self.table.currentRow()
        self.open_module.setEnabled(0 <= index < len(self.rows))
        if not 0 <= index < len(self.rows):
            self.detail.clear()
            return
        row = self.rows[index]
        text = (f"{row.spec.name} — {row.state}\n{row.detail}\n\nQué puedes hacer: {row.spec.advice}"
                if row.state != OK else f"{row.spec.name} — {row.state}\n{row.detail}\n\nNo se requiere ninguna acción por este diagnóstico.")
        if self.detail.toPlainText() != text:
            self.detail.setPlainText(text)

    def navigate(self):
        index = self.table.currentRow()
        if 0 <= index < len(self.rows):
            self.owner.navigate_to(self.rows[index].spec.page)
