"""Monitor de inicio de sesión integrado; lectura y análisis manual."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from time import monotonic
import os
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTableWidget, QTableWidgetItem, QAbstractItemView, QLineEdit, QPlainTextEdit, QMessageBox)
from core.health import OK, LIMITED, NO_DATA, ERROR, guarded
from core.startup_monitor import collect, StartupBaseline, local_executable
from core.file_verifier import FileVerifier
from core.startup_control import StartupControl, StartupControlError, Recovery, eligible, BACKUP_SOURCE, USER_RUN

def check_signature(path):
    path = local_executable(path)
    return FileVerifier().verify_signature(path)

class StartupPage(QWidget):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.baseline = StartupBaseline()
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.job = None
        self.rows = []
        self.visible_rows = []
        self.signatures = {}
        self.errors = {}
        self.last_read = None
        self.control = StartupControl()
        self.recoveries = {}
        self.recovery_ok = False
        self.manual_restore = None
        self.last_change = ""
        self.focus_entry = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.addWidget(owner.create_title("Programas de inicio automático"))
        note = QLabel("Programas registrados para iniciarse al entrar en Windows. Una entrada registrada no confirma que esté habilitada.")
        note.setWordWrap(True)
        layout.addWidget(note)
        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Buscar programa o ruta…")
        bar.addWidget(self.search, 1)
        self.refresh_button = QPushButton("Actualizar")
        self.refresh_button.clicked.connect(self.refresh)
        bar.addWidget(self.refresh_button)
        layout.addLayout(bar)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Programa", "Origen", "Estado", "Última firma", "Firmante"])
        widths = [165, 170, 170, 110, 180]
        for col, width in enumerate(widths):
            self.table.setColumnWidth(col, width)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().hide()
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table, 1)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setMaximumHeight(90)
        layout.addWidget(self.detail)
        actions = QHBoxLayout()
        self.signature_button = QPushButton("Comprobar firma")
        self.signature_button.clicked.connect(self.start_signature)
        actions.addWidget(self.signature_button)
        self.analyze_button = QPushButton("Analizar archivo")
        self.analyze_button.clicked.connect(self.start_analysis)
        actions.addWidget(self.analyze_button)
        self.toggle_button = QPushButton("Deshabilitar inicio")
        self.toggle_button.clicked.connect(self.toggle)
        actions.addWidget(self.toggle_button)
        settings = QPushButton("Inicio de Windows")
        settings.clicked.connect(self.open_settings)
        actions.addWidget(settings)
        actions.addStretch()
        layout.addLayout(actions)
        self.status = QLabel("Esperando primera lectura…")
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status)
        self.search.textChanged.connect(self.render)
        self.table.currentCellChanged.connect(self.selection_changed)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.poll_timer = QTimer(self)
        self.poll_timer.timeout.connect(self.poll)
        self.selection_changed()

    def start(self):
        self.timer.start(15000)
        self.poll_timer.start(200)
        self.refresh()

    def selected(self):
        index = self.table.currentRow()
        return self.visible_rows[index] if 0 <= index < len(self.visible_rows) else None

    def entry_id(self, entry):
        return (entry.source, entry.key, entry.fingerprint, entry.path)

    def collect_with_recovery(self):
        sources, errors = collect()
        try:
            return sources, errors, self.control.list(), True
        except Exception:
            return sources, errors, [], False

    def refresh(self):
        if self.job is not None:
            return
        self.job = ("scan", None, self.pool.submit(self.collect_with_recovery))
        self.status.setText("Consultando ubicaciones de inicio…")
        self.selection_changed()

    def render(self, *_):
        prev = self.selected()
        prev_key = self.focus_entry or ((prev.source, prev.key) if prev else None)
        self.focus_entry = None
        term = self.search.text().casefold()
        self.visible_rows = [r for r in self.rows if term in (r.name + r.source + r.path).casefold()]
        self.table.blockSignals(True)
        self.table.setRowCount(len(self.visible_rows))
        selected = -1
        for i, entry in enumerate(self.visible_rows):
            changed = (entry.source, entry.key) in self.baseline.changed
            stale = entry.source in self.errors
            state = "Sin datos actuales" if stale else "Por revisar" if changed else "Una vez" if entry.once else "Registrada"
            if entry.source == BACKUP_SOURCE:
                recovery = self.recoveries.get(entry.key)
                state = {"missing": "Deshabilitada por Aegis", "present": "Entrada presente", "conflict": "Conflicto", "unknown": "Sin confirmar"}.get(recovery.status if recovery else "", "Sin confirmar")
            sig = self.signatures.get(self.entry_id(entry), {})
            status = {"Valid": "Válida", "NotSigned": "Sin firma", "HashMismatch": "No coincide",
                      "NotTrusted": "No confiable"}.get(sig.get("Status"), "No comprobada" if not sig else "No concluyente")
            values = [entry.name or "(Sin nombre)", entry.source, state, status,
                      sig.get("Publisher") or "—"]
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value) + (" | Consulta: " + sig["checked"] if col in (3, 4) and "checked" in sig else ""))
                if col == 2 and changed and not stale:
                    item.setForeground(QColor("#ffffff"))
                self.table.setItem(i, col, item)
            if (entry.source, entry.key) == prev_key:
                selected = i
        if selected >= 0:
            self.table.setCurrentCell(selected, 0)
        elif self.visible_rows:
            self.table.setCurrentCell(0, 0)
        self.table.blockSignals(False)
        self.selection_changed()

    def selection_changed(self, *_):
        entry = self.selected()
        valid = bool(entry and entry.path and entry.source not in self.errors and self.job is None)
        self.signature_button.setEnabled(valid)
        self.analyze_button.setEnabled(valid)
        self.refresh_button.setEnabled(self.job is None)
        recover = self.recoveries.get(entry.key) if entry and entry.source == BACKUP_SOURCE else None
        self.toggle_button.setText("Reactivar inicio" if recover else "Deshabilitar inicio")
        can_toggle = self.recovery_ok and self.job is None and USER_RUN not in self.errors
        self.toggle_button.setEnabled(bool(can_toggle and ((recover and recover.status in ("missing", "present")) or eligible(entry))))
        if not entry:
            self.detail.setPlainText("Selecciona una entrada para ver su ubicación.")
            return
        reason = ("Se detectó un cambio mientras Aegis estaba abierto. Puede ser legítimo." if
                  (entry.source, entry.key) in self.baseline.changed else "No se ha confirmado si Windows ejecutará esta entrada.")
        if recover:
            reason = {"missing": "Aegis conserva la copia. Reactivar restaura la entrada, no cambia la aprobación de Windows.", "present": "La entrada ya está presente. Reactivar verifica y cierra la copia.", "conflict": "Otra entrada usa este nombre. Aegis no la sobrescribirá.", "unknown": "No se pudo confirmar el estado de la entrada."}.get(recover.status, reason)
        elif not eligible(entry):
            reason += " Para administrarla usa Inicio de Windows."
        self.detail.setPlainText(f"Ruta: {entry.path or 'No identificada (acceso directo, script o comando ambiguo)'}\n{reason}")

    def toggle(self):
        entry = self.selected()
        if not entry or self.job is not None or not self.toggle_button.isEnabled():
            return
        restoring = entry.source == BACKUP_SOURCE
        box = QMessageBox(self)
        box.setWindowTitle("Confirmar cambio de inicio")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setIcon(QMessageBox.Icon.Question)
        consequence = ("Se restaurará la entrada original de Aegis. Windows podría ejecutarla en el siguiente inicio de sesión. Solo continúa si reconoces el programa." if restoring else "Se guardará una copia cifrada y se retirará esta entrada de inicio de tu cuenta. No se cierra ni desinstala el programa. No deshabilites herramientas de seguridad.")
        box.setText(f"{entry.name}\n{entry.path}\n\n{consequence}\n\n¿Continuar?")
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        if box.exec() != QMessageBox.StandardButton.Yes or self.job is not None:
            return
        kind = "enable" if restoring else "disable"
        fn = self.control.enable if restoring else self.control.disable
        self.job = (kind, entry, self.pool.submit(fn, entry))
        self.status.setText("Guardando y verificando el cambio…")
        self.selection_changed()

    def start_signature(self):
        entry = self.selected()
        if self.job is not None or not entry or not entry.path or entry.source in self.errors:
            return
        self.job = ("signature", entry, self.pool.submit(check_signature, entry.path))
        self.status.setText("Comprobando firma digital…")
        self.selection_changed()

    def start_analysis(self):
        entry = self.selected()
        if self.job is not None or not entry or not entry.path or entry.source in self.errors:
            return
        self.job = ("analysis", entry, self.pool.submit(local_executable, entry.path))
        self.status.setText("Comprobando ruta local…")
        self.selection_changed()

    def open_settings(self):
        try:
            os.startfile("ms-settings:startupapps")
        except (OSError, AttributeError):
            QMessageBox.information(self, "Inicio de Windows", "Abre Configuración > Aplicaciones > Inicio. No desactives aplicaciones de seguridad o controladores.")

    @guarded("startup", child=True)
    def poll(self):
        if self.job is None or not self.job[2].done():
            return
        kind, entry, future = self.job
        self.job = None
        try:
            result = future.result()
            if kind == "scan":
                sources, errors, backups, recovery_ok = result
                self.last_read = monotonic()
                self.errors = errors
                self.recovery_ok = recovery_ok
                if recovery_ok:
                    self.recoveries = {r.entry.key:r for r in backups}
                else:
                    self.recoveries = {k:Recovery(r.entry, "unknown") for k,r in self.recoveries.items()}
                previous = {self.entry_id(r) for r in self.rows}
                for changed, action in self.baseline.update(sources):
                    level = "Info" if changed.once or action.endswith("retirada") else "Revisar"
                    if self.manual_restore == (changed.source, changed.key, changed.fingerprint):
                        level = "Info"
                        self.baseline.changed.discard((changed.source, changed.key))
                    self.owner.event_store.add("Arranque", level, action + ": " + (changed.name or "(Sin nombre)"),
                                               changed.source + "\n" + (changed.path or "Ruta no identificada"))
                if USER_RUN in sources:
                    self.manual_restore = None
                self.rows = sorted([r for source in self.baseline.previous.values() for r in source.values()] +
                                   [r.entry for r in self.recoveries.values()], key=lambda r: (r.name.casefold(), r.source))
                current = {self.entry_id(r) for r in self.rows}
                self.signatures = {k: v for k, v in self.signatures.items() if k in current and k in previous}
                self.render()
                message = self.last_change
                self.last_change = ""
                self.owner.health.record("startup", NO_DATA if not sources else LIMITED if errors or not recovery_ok else OK,
                                         f"{len(sources)} ubicaciones leídas; {len(errors)} sin datos. "
                                         + ("Copias consultadas." if recovery_ok else "Copias sin consultar: control directo no disponible."))
                self.status.setText((message + " | " if message else "") + f"{len(self.rows)-len(self.recoveries)} entradas registradas | {len(self.recoveries)} copias | {len(sources)} ubicaciones leídas | "
                                    f"{len(errors)} sin datos | {datetime.now():%H:%M:%S}"
                                    + (" | " + ", ".join(errors) if errors else "")
                                    + (" | Copias sin consultar: control directo no disponible" if not recovery_ok else ""))
            elif kind in ("disable", "enable"):
                self.focus_entry = (BACKUP_SOURCE if kind == "disable" else USER_RUN, entry.key)
                self.last_change = "Entrada deshabilitada; copia guardada" if kind == "disable" else "Entrada original restaurada; revisa su aprobación en Windows"
                if kind == "enable":
                    self.manual_restore = (USER_RUN, entry.key, entry.fingerprint)
                try:
                    self.owner.event_store.add("Arranque", "Info", self.last_change, entry.name + "\n" + entry.path)
                except Exception:
                    self.last_change += "; no se registró en Historial"
                self.refresh()
            elif kind == "signature":
                result["checked"] = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
                self.signatures[self.entry_id(entry)] = result
                self.render()
                self.status.setText("Firma consultada. Una firma válida no garantiza que el archivo sea seguro.")
            else:
                if self.owner.files_page.job is not None or self.owner.files_page.defender_busy:
                    self.status.setText("Espera a que termine el análisis actual de Archivos.")
                else:
                    self.owner.open_reputation("hash", path=result)
                    self.status.setText("Archivo seleccionado en Archivos. Elige Defender o VirusTotal.")
        except StartupControlError as error:
            self.last_change = str(error)
            self.refresh()
        except Exception:
            if kind in ("enable", "disable"):
                self.last_change = "Cambio no confirmado. Revisa la lista de copias antes de repetir."
                self.refresh()
            if kind == "scan":
                self.owner.health.record("startup", ERROR, "No se pudo completar la consulta de arranque.")
                self.last_read = None
                self.recovery_ok = False
                self.errors = {r.source: "No se pudo consultar" for r in self.rows}
                self.render()
            if kind not in ("enable", "disable"):
                self.status.setText("No se pudo completar la consulta. Comprueba permisos o que el archivo siga disponible.")
        finally:
            self.selection_changed()

    @property
    def changing(self):
        return self.job is not None and self.job[0] in ("disable", "enable")

    def shutdown(self):
        self.timer.stop()
        self.poll_timer.stop()
        self.pool.shutdown(wait=False, cancel_futures=True)
