"""Pestañas directas de inventario y un único planificador de consultas."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from time import monotonic
from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QLabel,QPushButton,QLineEdit,
    QTableWidget,QTableWidgetItem,QAbstractItemView,QPlainTextEdit,QMessageBox)
from core.inventory import SOURCES, Baseline, Snapshot, collect, fixed_file
from core.health import OK, LIMITED, NO_DATA
from core.file_verifier import FileVerifier

def signature(path):
    local=fixed_file(path)
    before=local.stat()
    result=FileVerifier().verify_signature(local)
    after=local.stat()
    if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):
        raise ValueError("El archivo cambió durante la consulta")
    return result

class InventoryPage(QWidget):
    def __init__(self, owner, source):
        super().__init__(owner)
        self.owner=owner; self.source=source; self.rows=(); self.visible=(); self.snapshot=None
        self.signature_job=None; self.signature_timer=None; self.signature_pool=None
        _, title, _, note=SOURCES[source]
        layout=QVBoxLayout(self); layout.setContentsMargins(8,8,8,8)
        layout.addWidget(owner.create_title(title))
        self.note=QLabel(note); self.note.setWordWrap(True); layout.addWidget(self.note)
        row=QHBoxLayout()
        self.search=QLineEdit(); self.search.setPlaceholderText("Buscar nombre, estado o detalle…"); row.addWidget(self.search,1)
        refresh=QPushButton("Actualizar"); refresh.clicked.connect(lambda:owner.inventory_controller.request(source)); row.addWidget(refresh)
        layout.addLayout(row)
        self.table=QTableWidget(0,3); self.table.setHorizontalHeaderLabels(["Nombre","Estado","Detalle"])
        for col,w in enumerate((230,155,390)): self.table.setColumnWidth(col,w)
        self.table.horizontalHeader().setStretchLastSection(True); self.table.verticalHeader().hide()
        self.table.setAlternatingRowColors(True); self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        layout.addWidget(self.table,1)
        self.detail=QPlainTextEdit(); self.detail.setReadOnly(True); self.detail.setMaximumHeight(105)
        layout.addWidget(self.detail)
        if source=="downloads":
            actions=QHBoxLayout()
            self.verify=QPushButton("Consultar firma"); self.verify.clicked.connect(self.check_signature); actions.addWidget(self.verify)
            self.analyze=QPushButton("Abrir en Archivos"); self.analyze.clicked.connect(self.open_file); actions.addWidget(self.analyze)
            actions.addStretch(); layout.addLayout(actions)
            self.signature_pool=ThreadPoolExecutor(max_workers=1)
            self.signature_timer=QTimer(self); self.signature_timer.timeout.connect(self.poll_signature)
        self.status=QLabel("Esperando primera lectura…"); self.status.setWordWrap(True); self.status.setTextFormat(Qt.TextFormat.PlainText); layout.addWidget(self.status)
        self.search.textChanged.connect(self.render); self.table.currentCellChanged.connect(self.selection)
        self.selection()

    def selected(self):
        index=self.table.currentRow()
        return self.visible[index] if 0<=index<len(self.visible) else None

    def update_snapshot(self,snapshot):
        self.snapshot=snapshot; self.rows=snapshot.rows
        state="Lectura completa" if snapshot.complete else "Lectura parcial" if snapshot.rows else "Sin datos"
        self.status.setText(f"{state} · {len(snapshot.rows)} registros · {datetime.now():%H:%M:%S}"+(" · "+snapshot.note if snapshot.note else ""))
        if self.owner.page_active(SOURCES[self.source][0]):
            self.render()

    def render(self,*_):
        previous=self.selected()
        search=self.search.text().casefold()
        self.visible=tuple(row for row in self.rows if search in f"{row.name} {row.state} {row.detail}".casefold())
        self.table.blockSignals(True); self.table.setUpdatesEnabled(False)
        try:
            self.table.setRowCount(len(self.visible))
            target=-1
            for i,row in enumerate(self.visible):
                if previous and row.key==previous.key: target=i
                for col,value in enumerate((row.name,row.state,row.detail)):
                    item=QTableWidgetItem(value); item.setToolTip(value); self.table.setItem(i,col,item)
            if self.visible: self.table.setCurrentCell(max(0,target),0)
        finally:
            self.table.setUpdatesEnabled(True); self.table.blockSignals(False)
        self.selection()

    def selection(self,*_):
        row=self.selected()
        text=f"{row.name}\n{row.state}\n{row.detail}" if row else ""
        if row and row.path: text+="\n"+row.path
        if self.detail.toPlainText()!=text: self.detail.setPlainText(text)
        if self.source=="downloads":
            enabled=bool(row and row.path) and self.signature_job is None
            self.verify.setEnabled(enabled); self.analyze.setEnabled(enabled)

    def check_signature(self):
        row=self.selected()
        if not row or not row.path or self.signature_job: return
        self.signature_job=(row.name,self.signature_pool.submit(signature,row.path))
        self.signature_timer.start(250); self.selection()
        self.status.setText("Consultando firma Authenticode del archivo seleccionado…")

    def poll_signature(self):
        if not self.signature_job or not self.signature_job[1].done(): return
        name,future=self.signature_job; self.signature_job=None; self.signature_timer.stop()
        try:
            result=future.result()
            text=f"{name}\nFirma: {result.get('Status','No confirmada')}\nFirmante: {result.get('Publisher') or 'No disponible'}\nLa firma no garantiza seguridad."
        except Exception as exc:
            text=f"{name}\nNo se pudo confirmar la firma ({type(exc).__name__})."
        self.selection(); self.detail.setPlainText(text); self.status.setText("Consulta de firma finalizada.")

    def open_file(self):
        row=self.selected()
        if not row or not row.path: return
        try: path=str(fixed_file(row.path))
        except Exception:
            QMessageBox.warning(self,"Archivo","No se confirmó un archivo local accesible."); return
        self.owner.open_reputation("hash",path=path)

    def shutdown(self):
        if self.signature_timer: self.signature_timer.stop()
        if self.signature_pool: self.signature_pool.shutdown(wait=False,cancel_futures=True)

class InventoryController:
    """Una sola consulta en curso; cada fuente tiene su intervalo y estado."""
    def __init__(self,owner,pages):
        self.owner=owner; self.pages=pages; self.baseline=Baseline()
        self.pool=ThreadPoolExecutor(max_workers=1); self.job=None
        now=monotonic(); self.due={k:now+i*2 for i,k in enumerate(SOURCES)}
        self.multiplier=1; self.storage_alerted=set()
        self.timer=QTimer(owner); self.timer.timeout.connect(self.tick); self.timer.start(400)

    def request(self,source):
        if self.job and self.job[0]==source: return
        self.due[source]=monotonic()-1
        self.pages[source].status.setText("Consulta en cola…")
        self.tick()

    def tick(self):
        if self.job:
            source,future=self.job
            if not future.done(): return
            self.job=None
            try: result=future.result()
            except Exception: result=Snapshot((),False,"Falló la consulta")
            self.due[source]=monotonic()+SOURCES[source][2]*self.multiplier
            self.pages[source].update_snapshot(result)
            self.owner.health.record("inv_"+source, OK if result.complete else LIMITED if result.rows else NO_DATA,
                                     f"{len(result.rows)} registros. {result.note}")
            changes=self.baseline.update(source,result)
            # Los registros antiguos de sesiones/descargas que salen de una ventana no son desinstalaciones.
            if source in ("sessions","downloads"):
                changes=[(action,row) for action,row in changes if action!="Retirado"]
            if source=="storage":
                changes=[]
                for row in result.rows:
                    warning=(row.state=="Poco espacio" or (row.key.startswith("disk:") and row.state.lower() in ("unhealthy","warning")))
                    if warning and row.key not in self.storage_alerted:
                        self.storage_alerted.add(row.key)
                        changes.append(("Estado para revisar",row))
                    elif not warning:
                        self.storage_alerted.discard(row.key)
            if changes:
                # Un agregado por lectura evita inundar el historial durante una instalación.
                examples="; ".join((f"{action}: {row.name} | {row.state} | {row.detail}" if source in ("sessions","storage") else f"{action}: {row.name}")[:240] for action,row in changes[:12])
                risk=source in ("services","tasks","dns_proxy","hosts","shares","certificates") and any(action!="Observado" for action,_ in changes)
                if source=="storage": risk=any(row.state=="Poco espacio" or (row.key.startswith("disk:") and row.state not in ("Healthy","Unknown")) for _,row in changes)
                try:
                    self.owner.event_store.add(SOURCES[source][1],"Revisar" if risk else "Info",
                        f"{len(changes)} cambios observados",examples+("… (más cambios)" if len(changes)>12 else "")+" | No demuestra actividad maliciosa.")
                except Exception:
                    self.pages[source].status.setText("Lectura disponible, pero no se pudo guardar el resumen en Historial.")
                    self.owner.health.record("inv_"+source,LIMITED,"No se pudo conservar el resumen de cambios.")

        now=monotonic()
        source=min(self.due,key=self.due.get)
        if self.due[source]<=now:
            self.job=(source,self.pool.submit(collect,source))

    def shutdown(self):
        self.timer.stop()
        self.pool.shutdown(wait=False,cancel_futures=True)
        for page in self.pages.values(): page.shutdown()
