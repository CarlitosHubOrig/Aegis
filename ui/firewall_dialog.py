"""Controles manuales de bloqueo de red, con confirmación y recuperación."""
from concurrent.futures import ThreadPoolExecutor
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTableWidget, QTableWidgetItem, QMessageBox, QAbstractItemView
)
from core.firewall_control import FirewallControl, FirewallError, normalize_ip, normalize_app

class FirewallDialog(QDialog):
    def __init__(self, owner, connection=None, app_path=None, app_name=""):
        super().__init__(owner)
        self.owner = owner
        self.control = FirewallControl()
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.job = None
        self.context = None
        self.rows = []
        self.snapshot_valid = False
        self.ip = None
        self.app = None
        if connection:
            try:
                if connection["scope"] == "Externa":
                    self.ip = normalize_ip(connection["destination"][1])
            except FirewallError:
                pass
            try:
                if connection.get("pid"):
                    self.app = normalize_app(connection["path"])
            except FirewallError:
                pass
        if app_path and connection is None:
            try:
                self.app = normalize_app(app_path)
            except FirewallError:
                pass
        self.setWindowTitle("Aegis — Bloqueos de red")
        self.resize(790, 460)
        layout = QVBoxLayout(self)
        note = QLabel("Los bloqueos de salida se guardan en el firewall de Windows y permanecen al cerrar Aegis. Solo puedes revertir aquí las reglas creadas por Aegis.")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.selection = QLabel("Seleccionado: " + (connection["name"] if connection else app_name or "ninguna conexión")
                                + "\nIP pública: " + (self.ip or "No disponible")
                                + "\nAplicación: " + (self.app or "No disponible o protegida"))
        self.selection.setTextFormat(Qt.TextFormat.PlainText)
        self.selection.setWordWrap(True)
        layout.addWidget(self.selection)
        actions = QHBoxLayout()
        self.block_ip = QPushButton("Bloquear IP")
        self.block_ip.clicked.connect(lambda: self.ask_block("ip"))
        actions.addWidget(self.block_ip)
        self.block_app = QPushButton("Bloquear aplicación")
        self.block_app.clicked.connect(lambda: self.ask_block("app"))
        actions.addWidget(self.block_app)
        actions.addStretch()
        layout.addLayout(actions)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Tipo", "Dirección o aplicación", "Estado de regla"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setColumnWidth(0, 105)
        self.table.setColumnWidth(1, 410)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.currentCellChanged.connect(self.update_controls)
        layout.addWidget(self.table, 1)
        self.status = QLabel("Consultando reglas de Windows…")
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status)
        buttons = QHBoxLayout()
        self.refresh = QPushButton("Actualizar bloqueos")
        self.refresh.clicked.connect(lambda: self.start_job("list"))
        buttons.addWidget(self.refresh)
        self.undo = QPushButton("Quitar bloqueo seleccionado")
        self.undo.clicked.connect(self.ask_remove)
        buttons.addWidget(self.undo)
        buttons.addStretch()
        self.close_button = QPushButton("Cerrar")
        self.close_button.clicked.connect(self.reject)
        buttons.addWidget(self.close_button)
        layout.addLayout(buttons)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(100)
        self.start_job("list")

    def update_controls(self, *_):
        busy = self.job is not None
        self.block_ip.setEnabled(not busy and self.snapshot_valid and self.ip is not None)
        self.block_app.setEnabled(not busy and self.snapshot_valid and self.app is not None)
        self.refresh.setEnabled(not busy)
        self.undo.setEnabled(not busy and self.snapshot_valid and 0 <= self.table.currentRow() < len(self.rows))
        self.close_button.setEnabled(not busy)

    def confirm(self, text):
        box = QMessageBox(self)
        box.setWindowTitle("Confirmar cambio en el firewall")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setIcon(QMessageBox.Icon.Question)
        box.setText(text)
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        return box.exec() == QMessageBox.StandardButton.Yes

    def ask_block(self, kind):
        if self.job is not None:
            return
        target = self.ip if kind == "ip" else self.app
        if not target:
            return
        consequence = ("Todas las aplicaciones podrían perder acceso a esta IP pública, incluso servicios legítimos que la compartan."
                       if kind == "ip" else
                       "La aplicación perderá conexiones salientes, tanto a internet como a la red local. No se finalizará el proceso.")
        if self.confirm(f"Bloquear salida: {target}\n\n{consequence}\n\nPodrás quitar la regla en esta ventana. ¿Continuar?"):
            self.start_job(kind, target)

    def ask_remove(self):
        row = self.table.currentRow()
        if self.job is not None or not 0 <= row < len(self.rows):
            return
        rule = self.rows[row]
        if self.confirm(f"Quitar regla de Aegis para:\n{rule['Target']}\n\nEsto no elimina otras reglas ni garantiza que el acceso vuelva. ¿Continuar?"):
            self.start_job("remove", rule["Name"], rule["Target"])

    def start_job(self, op, target=None, label=None):
        if self.job is not None:
            return
        fn = {"list":self.control.list, "ip":self.control.add_ip,
              "app":self.control.add_app, "remove":self.control.remove}[op]
        self.context = (op, label or target)
        self.status.setText("Consultando Windows…" if op == "list" else "Solicitando el cambio y verificando la regla…")
        self.job = self.pool.submit(fn, *(() if op == "list" else (target,)))
        self.update_controls()

    def poll(self):
        if self.job is None or not self.job.done():
            return
        job, context = self.job, self.context
        self.job = None
        self.context = None
        try:
            result = job.result()
            snapshot = result["Snapshot"]
            rows = snapshot["Rules"]
            if not isinstance(rows, list):
                raise ValueError()
            self.rows = rows
            self.snapshot_valid = True
            self.table.blockSignals(True)
            self.table.setRowCount(len(rows))
            for i, row in enumerate(rows):
                state = ("Modificada" if not row["Expected"] else "Deshabilitada" if not row["Enabled"]
                         else "En política activa" if row["Active"] else "Aplicación no confirmada")
                values = ["IP pública" if row["Kind"] == "ip" else "Aplicación", row["Target"], state]
                for col, value in enumerate(values):
                    item = QTableWidgetItem(str(value))
                    item.setToolTip(str(value))
                    self.table.setItem(i, col, item)
            self.table.blockSignals(False)
            if rows:
                self.table.setCurrentCell(0, 0)
            op, target = context
            changed = result.get("Changed") is True
            message = (f"{len(rows)} reglas de Aegis." if op == "list" else
                       "Regla eliminada del almacén local." if op == "remove" and changed else
                       "Regla guardada en el firewall de Windows." if changed else
                       "Ya existía una regla de Aegis. Revisa su estado en la lista.")
            if not snapshot.get("ActiveKnown") or not snapshot.get("ProfilesKnown"):
                message += " No se pudo comprobar toda la política activa."
            elif snapshot.get("DisabledProfiles"):
                message += " Hay perfiles del firewall desactivados; una regla guardada no garantiza el bloqueo."
            else:
                message += " No se ha comprobado la conectividad efectiva."
            self.status.setText(message)
            if changed:
                try:
                    self.owner.event_store.add("Conexiones", "Info",
                        "Regla de salida creada" if op != "remove" else "Regla de salida retirada",
                        str(target))
                except Exception:
                    self.status.setText(message + " No se pudo registrar en Historial.")
        except FirewallError as error:
            self.snapshot_valid = False
            self.rows = []
            self.table.setRowCount(0)
            self.status.setText(str(error))
        except Exception:
            self.snapshot_valid = False
            self.rows = []
            self.table.setRowCount(0)
            self.status.setText("No se pudo confirmar el resultado. Actualiza la lista antes de repetir el cambio.")
        finally:
            self.table.blockSignals(False)
            self.update_controls()

    def reject(self):
        if self.job is None:
            super().reject()

    def closeEvent(self, event):
        if self.job is not None:
            event.ignore()
        else:
            super().closeEvent(event)

    def shutdown(self):
        self.timer.stop()
        self.pool.shutdown(wait=False, cancel_futures=True)
