from concurrent.futures import ThreadPoolExecutor
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QLabel,QPushButton,
    QTableWidget,QTableWidgetItem,QAbstractItemView,QFileDialog,QMessageBox)
from core.user_settings import trusted_entry

class TrustPage(QWidget):
    def __init__(self,owner):
        super().__init__(owner); self.owner=owner; self.job=None; self.pool=ThreadPoolExecutor(max_workers=1)
        layout=QVBoxLayout(self); layout.setContentsMargins(8,8,8,8)
        layout.addWidget(owner.create_title("Aplicaciones de confianza"))
        note=QLabel("Silencia solo nuevas notificaciones heurísticas de Procesos para un ejecutable identificado. Los avisos quedan pendientes en Historial y Defender permanece activo. Si cambian los metadatos de identidad del archivo, se deja de aplicar la excepción. No se recalcula el hash en cada sondeo.")
        note.setWordWrap(True); layout.addWidget(note)
        self.table=QTableWidget(0,3); self.table.setHorizontalHeaderLabels(["Ejecutable","Identidad","SHA-256 al autorizar"])
        self.table.setColumnWidth(0,360); self.table.setColumnWidth(1,160)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        layout.addWidget(self.table,1)
        bar=QHBoxLayout(); self.add_btn=QPushButton("Silenciar avisos de ejecutable…"); self.add_btn.clicked.connect(self.choose); bar.addWidget(self.add_btn)
        self.remove_btn=QPushButton("Quitar excepción"); self.remove_btn.clicked.connect(self.remove); bar.addWidget(self.remove_btn)
        bar.addStretch(); layout.addLayout(bar)
        self.status=QLabel(""); self.status.setWordWrap(True); layout.addWidget(self.status)
        self.timer=QTimer(self); self.timer.timeout.connect(self.poll)
        self.render()

    def render(self):
        entries=list(self.owner.trust_store.entries.values())
        self.table.setRowCount(len(entries))
        for i,row in enumerate(entries):
            for c,val in enumerate((row["path"],"Sin cambios observados" if self.owner.trust_store.matches(row["path"]) else "Cambio o no disponible",row["sha256"])):
                item=QTableWidgetItem(val); item.setToolTip(val); self.table.setItem(i,c,item)
        self.remove_btn.setEnabled(bool(entries) and self.job is None)

    def choose(self):
        path,_=QFileDialog.getOpenFileName(self,"Seleccionar ejecutable de confianza","","Ejecutables (*.exe)")
        if path: self.add_path(path)

    def add_path(self,path):
        if self.job: return
        if QMessageBox.question(self,"Excepción de notificación","¿Autorizar este ejecutable? El historial conserva los avisos; no se modifica Defender ni el firewall.",QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes: return
        self.job=self.pool.submit(trusted_entry,path); self.status.setText("Calculando identidad local…"); self.add_btn.setEnabled(False); self.remove_btn.setEnabled(False); self.timer.start(200)

    def poll(self):
        if not self.job or not self.job.done(): return
        try:
            self.owner.trust_store.add(self.job.result()); self.status.setText("Excepción guardada. Solo afecta a avisos heurísticos futuros.")
        except Exception as exc:
            self.status.setText("No se pudo guardar la excepción: "+str(exc)[:180])
        self.job=None; self.timer.stop(); self.add_btn.setEnabled(True); self.render()

    def remove(self):
        row=self.table.currentRow()
        item=self.table.item(row,0)
        if not item: return
        try: self.owner.trust_store.remove(item.text()); self.status.setText("Excepción retirada.")
        except OSError: self.status.setText("No se pudo guardar el cambio.")
        self.render()

    def shutdown(self):
        self.timer.stop(); self.pool.shutdown(wait=False,cancel_futures=True)
