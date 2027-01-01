"""Panel de auditoría manual, con resultados parciales y acceso a ajustes."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import os
from pathlib import Path
import subprocess

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTableWidget, QTableWidgetItem, QAbstractItemView, QHeaderView, QPlainTextEdit, QCheckBox, QMessageBox)

from core.system_audit import CHECKS, scan_one, unknown

COLORS = {"Correcto":"#ffffff", "Revisar":"#ffffff", "Sin datos":"#ffffff"}
URI = {"windowsupdate":"ms-settings:windowsupdate", "remotedesktop":"ms-settings:remotedesktop"}
EXE = {"uac":("UserAccountControlSettings.exe", []), "features":("OptionalFeatures.exe", []),
       "bitlocker":("control.exe", ["/name", "Microsoft.BitLockerDriveEncryption"]),
       "sharing":("mmc.exe", ["fsmgmt.msc"]), "msinfo":("msinfo32.exe", [])}

def open_settings(target):
    if target in URI:
        os.startfile(URI[target])
        return
    import win32api
    system = Path(win32api.GetSystemDirectory())
    exe, args = EXE[target]
    # Evitar que MMC cargue archivos de otra ubicación.
    if target == "sharing":
        args = [str(system / "fsmgmt.msc")]
    subprocess.Popen([str(system / exe), *args], shell=False, cwd=str(system))

class AuditPage(QWidget):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.pool = ThreadPoolExecutor(max_workers=3)
        self.jobs = {}
        self.results = {}
        self.keys = list(CHECKS)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8,8,8,8)
        layout.addWidget(owner.create_title("Auditoría de seguridad"))
        info = QLabel("Comprueba configuraciones de Windows que pueden influir en tu seguridad. No instala actualizaciones ni cambia los ajustes.")
        info.setWordWrap(True)
        layout.addWidget(info)
        tools = QHBoxLayout()
        self.run_button = QPushButton("Comprobar equipo")
        self.run_button.clicked.connect(self.start)
        tools.addWidget(self.run_button)
        self.online = QCheckBox("Buscar actualizaciones en línea")
        self.online.setToolTip("Windows Update consultará su servicio configurado. Sin marcar, se usa la información local disponible.")
        tools.addWidget(self.online)
        tools.addStretch()
        layout.addLayout(tools)
        self.table = QTableWidget(len(self.keys),3)
        self.table.setHorizontalHeaderLabels(["Comprobación","Estado","Resultado"])
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        self.table.setColumnWidth(0,250)
        self.table.setColumnWidth(1,110)
        layout.addWidget(self.table,1)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setMaximumHeight(145)
        layout.addWidget(self.detail)
        actions = QHBoxLayout()
        self.open_button = QPushButton("Abrir ajustes de esta comprobación")
        self.open_button.clicked.connect(self.open_selected)
        actions.addWidget(self.open_button)
        actions.addStretch()
        layout.addLayout(actions)
        self.status = QLabel("Pulsa Comprobar equipo para iniciar la auditoría.")
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status)
        self.table.currentCellChanged.connect(self.show_detail)
        self.render()
        self.table.setCurrentCell(0,0)
        self.show_detail()

    def start(self):
        if self.jobs:
            return
        use_online = self.online.isChecked()
        if use_online:
            answer = QMessageBox.question(self, "Windows Update",
                "Windows consultará el servicio de actualizaciones configurado. Aegis no descargará ni instalará actualizaciones de software. ¿Continuar?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if answer != QMessageBox.StandardButton.Yes:
                return
        self.results = {}
        self.jobs = {key:self.pool.submit(scan_one, key, use_online if key == "updates" else False) for key in self.keys}
        self.run_button.setEnabled(False)
        self.online.setEnabled(False)
        self.render()
        self.status.setText("Comprobando 7 configuraciones… Los resultados aparecerán a medida que Windows responda.")
        self.timer.start(200)

    def render(self):
        self.table.setUpdatesEnabled(False)
        try:
            for row,key in enumerate(self.keys):
                result = self.results.get(key)
                state = result.state if result else ("Consultando…" if key in self.jobs else "Sin comprobar")
                values = (CHECKS[key][0], state, result.summary if result else "—")
                for col,value in enumerate(values):
                    item = QTableWidgetItem(value)
                    item.setToolTip(value)
                    if col==1 and result:
                        item.setForeground(QColor(COLORS[result.state]))
                    self.table.setItem(row,col,item)
        finally:
            self.table.setUpdatesEnabled(True)
        self.show_detail()

    def poll(self):
        changed = False
        for key,job in list(self.jobs.items()):
            if not job.done():
                continue
            try:
                self.results[key] = job.result()
            except Exception:
                self.results[key] = unknown(key)
            del self.jobs[key]
            changed = True
        if not changed:
            return
        self.render()
        counts = {state:sum(r.state==state for r in self.results.values()) for state in COLORS}
        summary = f'{counts["Correcto"]} correctas | {counts["Revisar"]} por revisar | {counts["Sin datos"]} sin datos'
        if self.jobs:
            self.status.setText(f"{len(self.results)} de 7 comprobadas | {summary}")
        else:
            self.timer.stop()
            self.run_button.setEnabled(True)
            self.online.setEnabled(True)
            self.status.setText(f"{summary} | {datetime.now():%H:%M:%S} | No garantiza ausencia de amenazas.")
            try:
                # Registrar solo un resumen informativo, sin rutas de carpetas ni datos de discos.
                self.owner.event_store.add("Auditoría", "Info", "Auditoría de configuración completada", summary)
            except Exception:
                self.status.setText(self.status.text() + " | Historial no disponible")

    def selected_key(self):
        row = self.table.currentRow()
        return self.keys[row] if 0<=row<len(self.keys) else None

    def show_detail(self, *_):
        key = self.selected_key()
        self.open_button.setEnabled(key is not None)
        if not key:
            self.detail.setPlainText("Selecciona una comprobación para ver sus detalles.")
            return
        result = self.results.get(key)
        self.detail.setPlainText((result.detail if result else "Todavía no hay un resultado confirmado.") +
                                 "\n\nQué puedes hacer:\n" + CHECKS[key][1])

    def open_selected(self):
        key = self.selected_key()
        if not key:
            return
        try:
            open_settings(CHECKS[key][2])
        except Exception:
            QMessageBox.information(self, "Ajustes de Windows", "No se pudo abrir esta herramienta.\n\n" + CHECKS[key][1])

    def shutdown(self):
        self.timer.stop()
        self.pool.shutdown(wait=False, cancel_futures=True)
