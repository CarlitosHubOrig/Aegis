"""Vista de herramientas de acceso remoto, usando muestras de los monitores existentes."""
from concurrent.futures import ThreadPoolExecutor
from time import monotonic
from PySide6.QtCore import Qt,QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QLabel,QPushButton,QTableWidget,
    QTableWidgetItem,QAbstractItemView,QPlainTextEdit,QComboBox,QMessageBox)
from core.health import OK, LIMITED, NO_DATA, guarded
from core.remote_access import Inventory, collect_installations, correlate, RemoteAlertTracker, WINDOWS_TOOLS
from core.startup_monitor import local_executable
from core.firewall_control import normalize_app, FirewallError
from ui.firewall_dialog import FirewallDialog

class RemotePage(QWidget):
    def __init__(self,owner):
        super().__init__(owner)
        self.owner=owner
        self.pool=ThreadPoolExecutor(max_workers=1)
        self.job=None
        self.inventory=Inventory((),0,0)
        self.installed_at=None
        self.findings=[]
        self.alerts=RemoteAlertTracker()
        self.process_known=False
        self.startup_known=False
        self.startup_partial=False
        self.timer=QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.inventory_timer=QTimer(self)
        self.inventory_timer.timeout.connect(self.refresh_installed)
        layout=QVBoxLayout(self)
        layout.setContentsMargins(8,8,8,8)
        layout.addWidget(owner.create_title("Acceso remoto"))
        label=QLabel("Herramientas conocidas que permiten asistencia o acceso remoto. Una coincidencia de nombre o conexión no confirma una sesión remota ni malware.")
        label.setWordWrap(True)
        layout.addWidget(label)
        bar=QHBoxLayout()
        self.refresh_button=QPushButton("Actualizar registros")
        self.refresh_button.clicked.connect(self.refresh_installed)
        bar.addWidget(self.refresh_button)
        bar.addStretch()
        layout.addLayout(bar)
        self.table=QTableWidget(0,5)
        self.table.setHorizontalHeaderLabels(["Aplicación","Proceso","TCP observadas","Instalación","Arranque"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().hide()
        for col,width in enumerate((190,145,125,150,120)):
            self.table.setColumnWidth(col,width)
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table,1)
        self.detail=QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setMaximumHeight(125)
        layout.addWidget(self.detail)
        actions=QHBoxLayout()
        self.paths=QComboBox()
        self.paths.setMinimumWidth(170)
        self.paths.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.paths.setMinimumContentsLength(20)
        actions.addWidget(self.paths,1)
        self.analyze=QPushButton("Analizar archivo")
        self.analyze.clicked.connect(self.start_analysis)
        actions.addWidget(self.analyze)
        self.block=QPushButton("Bloqueos de red")
        self.block.clicked.connect(self.open_blocks)
        actions.addWidget(self.block)
        layout.addLayout(actions)
        self.status=QLabel("Iniciando monitor…")
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.table.currentCellChanged.connect(self.selection_changed)
        self.paths.currentIndexChanged.connect(self.update_controls)
        self.selection_changed()

    def start(self):
        self.timer.start(2000)
        self.inventory_timer.start(60000)
        self.refresh_installed()
        self.refresh()

    def refresh_installed(self):
        if self.job is None:
            self.job=("inventory",self.pool.submit(collect_installations),None)
            self.refresh_button.setEnabled(False)

    @staticmethod
    def recent(timestamp,seconds):
        return timestamp is not None and monotonic()-timestamp<=seconds

    @guarded("remote", child=True)
    def refresh(self):
        if self.job and self.job[1].done():
            kind,future,path=self.job
            self.job=None
            try:
                result=future.result()
                if kind=="inventory":
                    self.inventory=result
                    self.installed_at=monotonic()
                else:
                    if self.owner.files_page.job is not None or self.owner.files_page.defender_busy:
                        QMessageBox.information(self,"Archivos","Espera a que termine el análisis actual.")
                    else:
                        self.owner.open_reputation("hash",path=result)
            except Exception:
                if kind=="inventory":
                    self.inventory=Inventory((),0,0)
                    self.installed_at=None
                else:
                    QMessageBox.information(self,"Archivo no disponible","No se pudo comprobar la ruta local del ejecutable.")
        self.refresh_button.setEnabled(self.job is None)
        if self.paths.count() and self.paths.view().isVisible():
            return
        startup_page=self.owner.startup_page
        scales=getattr(getattr(self.owner,"preferences",None),"scales",{})
        self.process_known=self.recent(getattr(self.owner,"process_snapshot_at",None),12*scales.get("process",1))
        network_known=self.owner.network_valid and self.recent(getattr(self.owner,"network_snapshot_at",None),12*scales.get("network",1))
        startup_fresh=self.recent(startup_page.last_read,40*scales.get("startup",1))
        baseline=startup_page.baseline.previous
        self.startup_known=startup_fresh and bool(baseline) and not startup_page.errors
        self.startup_partial=startup_fresh and bool(baseline)
        startup=[entry for source,rows in baseline.items() for entry in rows.values() if source not in startup_page.errors] if startup_fresh else []
        inv_fresh=self.recent(self.installed_at,120)
        self.findings=self.render_findings(
            self.owner.processes if self.process_known else None,
            self.owner.network_connections if network_known else None,
            startup,self.inventory.entries if inv_fresh else ())
        for f,level in self.alerts.new(self.findings):
            try:
                self.owner.event_store.add("Acceso remoto",level,
                    f"Herramienta en ejecución: {f.product}",
                    "Coincidencia por nombre de ejecutable. No confirma identidad del producto ni una sesión remota.")
            except Exception:
                pass
        status=f"{len(self.findings)} herramientas coincidentes | Procesos: "+("actualizados" if self.process_known else "sin datos")
        status+=" | Red: "+("actualizada" if network_known else "sin datos")
        status+=" | Instalación: "+(f"{self.inventory.read}/{self.inventory.total} fuentes" if inv_fresh else "sin datos")
        status+=" | Arranque: "+("consultado" if self.startup_known else "parcial" if self.startup_partial else "sin datos")
        self.status.setText(status)
        installed_known = inv_fresh and self.inventory.total > 0 and self.inventory.read == self.inventory.total
        installed_partial = inv_fresh and self.inventory.read > 0
        state = (OK if self.process_known and network_known and self.startup_known and installed_known
                 else LIMITED if self.process_known or network_known or self.startup_partial or installed_partial
                 else NO_DATA)
        self.owner.health.record("remote", state, status + ". Coincidencias por nombre; no verifica sesiones remotas.")
        self.update_controls()

    def selected(self):
        row=self.table.currentRow()
        return self.findings[row] if 0<=row<len(self.findings) else None

    def render_findings(self,processes,network,startup,installations):
        selected=self.selected()
        product=selected.product if selected else None
        current_path=self.paths.currentData()
        results=correlate(processes,network,startup,installations)
        self.findings=results
        self.table.blockSignals(True)
        self.table.setRowCount(len(results))
        selected_row=-1
        installed_known=self.recent(self.installed_at,120) and self.inventory.total>0 and self.inventory.read==self.inventory.total
        for i,f in enumerate(results):
            running=f"{len(f.processes)} en ejecución" if f.processes else "No observado" if self.process_known else "Sin datos"
            installed="Registro detectado" if f.installed else "No observado" if installed_known else "Sin datos"
            start="Registrado" if f.startup else "No observado" if self.startup_known else "Sin datos"
            tcp = ("—" if not f.network_known else f"{len(f.connections)}"+(" (parcial)" if f.network_partial else ""))
            for col,value in enumerate((f.product,running,tcp,installed,start)):
                item=QTableWidgetItem(value)
                item.setToolTip(value)
                if col==1 and f.processes:
                    item.setForeground(QColor("#ffffff"))
                self.table.setItem(i,col,item)
            if f.product==product:
                selected_row=i
        if results:
            self.table.setCurrentCell(selected_row if selected_row>=0 else 0,0)
        self.table.blockSignals(False)
        self.selection_changed(preferred=current_path if selected_row>=0 else None)
        return results

    def selection_changed(self,*_,preferred=None):
        f=self.selected()
        self.paths.blockSignals(True)
        self.paths.clear()
        if not f:
            self.paths.addItem("Sin ejecutable identificado",None)
            self.detail.setPlainText("No hay coincidencias en las fuentes disponibles. La lista no cubre todas las herramientas de acceso remoto.")
        else:
            for path in f.paths():
                self.paths.addItem(path,path)
            if not self.paths.count():
                self.paths.addItem("Sin ejecutable identificado",None)
            if preferred:
                i=self.paths.findData(preferred)
                if i>=0:
                    self.paths.setCurrentIndex(i)
            network=("Sin datos" if not f.network_known else
                     f"{len(f.connections)} TCP establecida(s) observada(s)"+(" (atribución parcial)" if f.network_partial else ""))
            lines=[f"Conexiones: {network}. No confirma control remoto.",
                   "Procesos: "+(", ".join(f'{p["name"]} (PID {p["pid"]})' for p in f.processes) or "No observados."),
                   "Instalación: "+("; ".join(f'{x.name} {x.version} — {x.publisher or "editor no disponible"}' for x in f.installed) or "Sin coincidencias disponibles."),
                   "Inicio: "+("; ".join(f'{x.name} ({x.source})' for x in f.startup) or "Sin coincidencias disponibles.")]
            if f.product=="Cliente RDP de Windows":
                lines.append("Este cliente puede iniciar conexiones a otros equipos; no demuestra acceso entrante.")
            lines.append("Si no reconoces la herramienta, no aceptes solicitudes de acceso ni compartas códigos de sesión.")
            self.detail.setPlainText("\n".join(lines))
        self.paths.blockSignals(False)
        self.update_controls()

    def update_controls(self,*_):
        f=self.selected()
        path=self.paths.currentData()
        self.analyze.setEnabled(bool(path and self.job is None))
        can_block=False
        if f and path and f.product not in WINDOWS_TOOLS:
            try:
                normalize_app(path)
                can_block=True
            except FirewallError:
                pass
        self.block.setEnabled(can_block)
        self.paths.setToolTip(path or "No se identificó el ejecutable.")

    def start_analysis(self):
        path=self.paths.currentData()
        if self.job is not None or not path:
            return
        if self.owner.files_page.job is not None or self.owner.files_page.defender_busy:
            QMessageBox.information(self,"Archivos","Espera a que termine el análisis actual.")
            return
        self.job=("analysis",self.pool.submit(local_executable,path),path)
        self.update_controls()

    def open_blocks(self):
        f=self.selected()
        path=self.paths.currentData()
        if not f or not path or not self.block.isEnabled():
            return
        dialog=FirewallDialog(self.owner,app_path=path,app_name=f.product)
        try:
            dialog.exec()
        finally:
            dialog.shutdown()
            dialog.deleteLater()

    def shutdown(self):
        self.timer.stop()
        self.inventory_timer.stop()
        self.pool.shutdown(wait=False,cancel_futures=True)
