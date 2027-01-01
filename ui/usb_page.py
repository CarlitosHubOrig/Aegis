"""Monitor USB con inventario, reconocimiento local y análisis manual."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from PySide6.QtCore import Qt,QTimer,QProcess
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QLabel,QPushButton,QTableWidget,
    QTableWidgetItem,QAbstractItemView,QMessageBox,QGroupBox)
from core.health import OK, LIMITED, NO_DATA, guarded
from core.usb_monitor import collect, RecognizedStore, Tracker, scan_volume, Snapshot

class UsbPage(QWidget):
    def __init__(self,owner):
        super().__init__(owner)
        self.owner=owner
        self.pool=ThreadPoolExecutor(max_workers=1)
        self.scan_pool=ThreadPoolExecutor(max_workers=1)
        self.job=None
        self.scan_job=None
        self.tracker=Tracker()
        self.devices=[]
        self.volumes=[]
        self.times={}
        self.known=set()
        self.known_valid=False
        self.devices_valid=False
        self.volumes_valid=False
        self.store=None
        self.last_result=None
        layout=QVBoxLayout(self)
        layout.setContentsMargins(8,8,8,8)
        layout.addWidget(owner.create_title("Dispositivos USB"))
        note=QLabel("Supervisa conexiones USB mientras Aegis está abierto. Reconocer un dispositivo no certifica que sea seguro.")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.table=QTableWidget(0,5)
        self.setup_table(self.table,["Dispositivo","Fabricante informado","Tipo","Reconocimiento","Visto desde"],[190,160,160,132,118])
        layout.addWidget(self.table,1)
        actions=QHBoxLayout()
        self.recognize=QPushButton("Reconocer dispositivo")
        self.recognize.clicked.connect(self.toggle_known)
        actions.addWidget(self.recognize)
        self.refresh_button=QPushButton("Actualizar")
        self.refresh_button.clicked.connect(self.refresh)
        actions.addWidget(self.refresh_button)
        actions.addStretch()
        layout.addLayout(actions)
        self.status=QLabel("Iniciando monitor…")
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status)
        group=QGroupBox("Unidades USB disponibles para analizar")
        inner=QVBoxLayout(group)
        self.volume_table=QTableWidget(0,2)
        self.setup_table(self.volume_table,["Unidad","Disco informado por Windows"],[90,500])
        self.volume_table.setMaximumHeight(110)
        inner.addWidget(self.volume_table)
        buttons=QHBoxLayout()
        self.scan_button=QPushButton("Analizar unidad con Defender")
        self.scan_button.clicked.connect(self.start_scan)
        buttons.addWidget(self.scan_button)
        self.details_button=QPushButton("Ver resultado técnico")
        self.details_button.clicked.connect(self.show_scan_details)
        buttons.addWidget(self.details_button)
        buttons.addStretch()
        inner.addLayout(buttons)
        self.scan_status=QLabel("Selecciona una unidad para analizarla. Los teléfonos MTP no son unidades de disco.")
        self.scan_status.setWordWrap(True)
        self.scan_status.setTextFormat(Qt.TextFormat.PlainText)
        inner.addWidget(self.scan_status)
        layout.addWidget(group)
        self.table.currentCellChanged.connect(self.update_controls)
        self.volume_table.currentCellChanged.connect(self.update_controls)
        self.poll_timer=QTimer(self)
        self.poll_timer.timeout.connect(self.poll)
        self.timer=QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.update_controls()

    @staticmethod
    def setup_table(table,headers,widths):
        table.setHorizontalHeaderLabels(headers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.verticalHeader().hide()
        for i,w in enumerate(widths):
            table.setColumnWidth(i,w)
        table.horizontalHeader().setStretchLastSection(True)

    def start(self):
        try:
            self.store=RecognizedStore()
            self.known=self.store.all()
            self.known_valid=True
        except Exception:
            self.known_valid=False
        self.timer.start(8000)
        self.poll_timer.start(200)
        self.refresh()

    @property
    def scan_busy(self):
        return self.scan_job is not None

    def selected_device(self):
        row=self.table.currentRow()
        return self.devices[row] if 0<=row<len(self.devices) else None

    def selected_volume(self):
        row=self.volume_table.currentRow()
        return self.volumes[row] if 0<=row<len(self.volumes) else None

    def update_controls(self,*_):
        device=self.selected_device()
        self.recognize.setText("Olvidar reconocimiento" if device and device.id in self.known else "Reconocer dispositivo")
        self.recognize.setEnabled(bool(device and self.devices_valid and self.known_valid))
        self.refresh_button.setEnabled(self.job is None)
        self.scan_button.setEnabled(bool(self.selected_volume() and self.volumes_valid and not self.scan_busy))
        self.details_button.setEnabled(self.last_result is not None)

    def refresh(self):
        if self.job is not None:
            return
        self.job=self.pool.submit(collect)
        self.update_controls()

    def toggle_known(self):
        d=self.selected_device()
        if not d or not self.devices_valid or not self.known_valid:
            return
        known=d.id not in self.known
        if known:
            box=QMessageBox(self)
            box.setWindowTitle("Reconocer dispositivo")
            box.setTextFormat(Qt.TextFormat.PlainText)
            box.setText(f"¿Reconoces este dispositivo?\n{d.name}\n\nNo se desactivará la protección ni se autorizarán acciones automáticas.")
            box.setStandardButtons(QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No)
            box.setDefaultButton(QMessageBox.StandardButton.No)
            if box.exec()!=QMessageBox.StandardButton.Yes:
                return
        try:
            self.store.set(d.id,known)
            self.known=self.store.all()
            self.render_devices(d.id)
        except Exception:
            self.known_valid=False
            self.status.setText("No se pudo guardar el reconocimiento. Se mantiene la protección.")
            self.update_controls()

    def render_devices(self,selection=None):
        self.table.blockSignals(True)
        self.table.setRowCount(len(self.devices))
        selected=-1
        for i,d in enumerate(self.devices):
            state="Sin datos" if not self.known_valid else "Reconocido" if d.id in self.known else "No reconocido"
            values=(d.name,d.manufacturer,d.type,state,self.times.get(d.id,"—"))
            for col,value in enumerate(values):
                item=QTableWidgetItem(value)
                item.setToolTip(value + (" | VID:PID "+d.vidpid if col==0 else ""))
                if col==3 and self.known_valid:
                    item.setForeground(QColor("#ffffff" if d.id in self.known else "#ffffff"))
                self.table.setItem(i,col,item)
            if d.id==selection:
                selected=i
        if self.devices:
            self.table.setCurrentCell(selected if selected>=0 else 0,0)
        self.table.blockSignals(False)
        self.update_controls()

    def render_volumes(self,selection=None):
        self.volume_table.blockSignals(True)
        self.volume_table.setRowCount(len(self.volumes))
        selected=-1
        for i,v in enumerate(self.volumes):
            for col,value in enumerate((v.drive,v.name)):
                item=QTableWidgetItem(value)
                item.setToolTip(value)
                self.volume_table.setItem(i,col,item)
            if v.id==selection:
                selected=i
        if self.volumes:
            self.volume_table.setCurrentCell(selected if selected>=0 else 0,0)
        self.volume_table.blockSignals(False)
        self.update_controls()

    def apply_snapshot(self,snapshot):
        d,v=self.selected_device(),self.selected_volume()
        self.devices_valid=snapshot.devices is not None
        self.volumes_valid=snapshot.volumes is not None
        if self.devices_valid:
            current={device.id for device in snapshot.devices}
            self.times={k:t for k,t in self.times.items() if k in current}
            for device in snapshot.devices:
                self.times.setdefault(device.id,datetime.now().strftime("%H:%M:%S"))
            for action,device,level in self.tracker.update(snapshot.devices,self.known):
                if not self.known_valid:
                    level="Info"
                try:
                    self.owner.event_store.add("USB",level,action+": "+device.name,
                        f"{device.type} | {device.manufacturer} | VID:PID {device.vidpid}")
                except Exception:
                    pass
            self.devices=sorted(snapshot.devices,key=lambda x:(x.name.casefold(),x.id))
            self.render_devices(d.id if d else None)
        else:
            self.devices=[]
            self.render_devices()
        self.volumes=sorted(snapshot.volumes or [],key=lambda x:x.drive)
        self.render_volumes(v.id if v else None)
        msg=f"{len(self.devices)} dispositivos detectados" if self.devices_valid else "Dispositivos sin datos actuales"
        msg+=f" | {len(self.volumes)} unidades compatibles" if self.volumes_valid else " | Unidades sin datos (pueden requerir permisos)"
        if not self.known_valid:
            msg+=" | Reconocimiento no disponible"
        self.status.setText(msg+f" | {datetime.now():%H:%M:%S}")
        self.owner.health.record("usb", NO_DATA if not self.devices_valid and not self.volumes_valid
                                 else OK if self.devices_valid and self.volumes_valid and self.known_valid else LIMITED,
                                 msg)

    def defender_available(self):
        return (self.owner.scan_process.state()==QProcess.ProcessState.NotRunning
                and not self.owner.files_page.defender_busy and not self.scan_busy)

    def start_scan(self):
        volume=self.selected_volume()
        if not volume or not self.volumes_valid or not self.defender_available():
            QMessageBox.information(self,"Defender","Selecciona una unidad disponible y espera a que terminen otros análisis de Aegis.")
            return
        box=QMessageBox(self)
        box.setWindowTitle("Analizar unidad USB")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(f"Unidad {volume.drive} — {volume.name}\n\nDefender analizará la unidad sin aplicar remediación en este análisis personalizado. La protección habitual sigue activa. No desconectes la unidad mientras dure el análisis. ¿Continuar?")
        box.setStandardButtons(QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        if box.exec()!=QMessageBox.StandardButton.Yes or not self.defender_available():
            return
        self.last_result=None
        self.scan_status.setText(f"Analizando {volume.drive} con Microsoft Defender… hasta 5 minutos.")
        self.scan_job=(volume,self.scan_pool.submit(scan_volume,volume))
        self.update_controls()

    def show_scan_details(self):
        if not self.last_result:
            return
        volume,result=self.last_result
        box=QMessageBox(self)
        box.setWindowTitle("Resultado de Defender")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(f"Unidad {volume.drive}: {result.status}\n{result.message}")
        box.setDetailedText(f"Código: {result.code if result.code is not None else 'No disponible'}\n\n{result.output or 'Sin salida'}")
        box.exec()

    @guarded("usb", child=True)
    def poll(self):
        if self.job is not None and self.job.done():
            future,self.job=self.job,None
            try:
                snap=future.result()
            except Exception:
                snap=Snapshot(None,None)
            self.apply_snapshot(snap)
        if self.scan_job is not None and self.scan_job[1].done():
            volume,future=self.scan_job
            self.scan_job=None
            try:
                result=future.result()
                self.last_result=(volume,result)
                self.scan_status.setText(f"{volume.drive}: {result.status} — {result.message}")
                self.owner.event_store.add("USB","Revisar" if result.review else "Info",
                    f"Análisis USB: {result.status}",volume.drive+" | "+result.message)
            except Exception:
                self.scan_status.setText("No se pudo confirmar el análisis. Comprueba la unidad y los permisos antes de repetir.")
            self.update_controls()

    def shutdown(self):
        self.timer.stop()
        self.poll_timer.stop()
        self.pool.shutdown(wait=False,cancel_futures=True)
        self.scan_pool.shutdown(wait=False,cancel_futures=True)
