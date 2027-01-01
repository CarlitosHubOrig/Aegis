
from datetime import datetime, timedelta
from time import time

from PySide6.QtCore import QTimer, QDate
from PySide6.QtGui import QColor

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QGridLayout, QHBoxLayout, QDateEdit, QCheckBox,
    QLabel,
    QPushButton,
    QComboBox,
    QTableWidget,
    QTableWidgetItem
)

from ui.link_window import LinkWindow
from core.event_store import EventStore
from core.threat_detector import analyze_process


class HistoryWindow(LinkWindow):

    def __init__(self):

        super().__init__()

        self.event_store = EventStore()

        self.process_seen = set()

        self.network_seen = set()

        self.terminal_seen = {

            (event["pid"], event["started"]):

            event["status"]

            for event in self.terminal_monitor.get_events()
        }

        self.privacy_seen = set()

        self.power_finished = set()
        self.privacy_finished = set()
        self.history_timer = QTimer(self)

        self.history_timer.timeout.connect(
            self.refresh_history
        )

        self.history_timer.start(1000)

        self.refresh_history()

    # INTERFAZ DEL HISTORIAL

    def create_placeholder(self, name):

        if name == "Historial":

            return self.create_history_page()

        return super().create_placeholder(name)

    def create_history_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            12, 12, 12, 12
        )

        layout.addWidget(
            self.create_title("Centro de actividad")
        )

        description = QLabel(
            "Historial unificado de seguridad de Aegis"
        )

        description.setStyleSheet(
            "color: #ffffff;"
        )

        layout.addWidget(description)

        grid = QGridLayout()

        self.event_total = self.create_metric(
            grid, "Eventos registrados", 0, 0
        )

        self.event_pending = self.create_metric(
            grid, "Por revisar", 0, 1
        )

        self.event_reviewed = self.create_metric(
            grid, "Revisados", 0, 2
        )

        self.event_pending.setStyleSheet(
            "color: #ffffff;"
            "font-size: 14px;"
            "font-weight: bold;"
        )

        layout.addLayout(grid)

        self.history_filter = QComboBox()

        self.history_filter.addItems([

            "Todos",

            "Por revisar",

            "Informativos",

            "Revisados"
        ])

        self.history_filter.setStyleSheet(
            "background-color: #323232;"
            "padding: 10px;"
            "border-radius: 2px;"
        )

        filters=QHBoxLayout()
        filters.addWidget(self.history_filter)
        self.history_module=QComboBox(); self.history_module.addItem("Todos los módulos"); filters.addWidget(self.history_module)
        self.history_severity=QComboBox(); self.history_severity.addItems(["Todos los niveles","Info","Precaución","Alto","Crítico"]); filters.addWidget(self.history_severity)
        self.history_period=QComboBox(); self.history_period.addItems(["Todas las fechas","Últimas 24 h","Últimos 7 días","Últimos 30 días","Rango personalizado"]); filters.addWidget(self.history_period)
        layout.addLayout(filters)
        dates=QHBoxLayout(); dates.addWidget(QLabel("Desde"))
        self.history_from=QDateEdit(QDate.currentDate().addDays(-7)); self.history_from.setCalendarPopup(True); dates.addWidget(self.history_from)
        dates.addWidget(QLabel("Hasta"))
        self.history_to=QDateEdit(QDate.currentDate()); self.history_to.setCalendarPopup(True); dates.addWidget(self.history_to); dates.addStretch()
        layout.addLayout(dates)
        for control in (self.history_module,self.history_severity,self.history_period):
            control.currentTextChanged.connect(lambda _: self.render_history())
        for control in (self.history_from,self.history_to):
            control.dateChanged.connect(lambda _: self.render_history())


        self.history_table = QTableWidget()

        self.history_table.setColumnCount(6)

        self.history_table.setHorizontalHeaderLabels([

            "Fecha y hora",

            "Módulo",

            "Nivel",

            "Evento",

            "PID",

            "Detalles"
        ])

        self.history_table.setAlternatingRowColors(
            True
        )

        self.history_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        widths = [

            155, 100, 160,

            200, 75, 350
        ]

        for column, width in enumerate(widths):

            self.history_table.setColumnWidth(
                column, width
            )

        layout.addWidget(
            self.history_table
        )

        button = QPushButton(
            "Marcar todos los avisos como revisados"
        )

        button.clicked.connect(
            self.mark_history_reviewed
        )

        layout.addWidget(button)

        self.history_filter.currentTextChanged.connect(
            lambda _: self.render_history()
        )

        return page

    # RECOPILACION DE EVENTOS DE PROCESOS

    def refresh(self):

        super().refresh()

        store = getattr(
            self, "event_store", None
        )

        if store is None:

            return

        current = set()

        for process in self.processes:

            result = analyze_process(process)

            if result["status"] != "Revisar":

                continue

            identity = (

                process["pid"], process.get("started"),

                process["path"],

                result["reason"]
            )

            current.add(identity)

            if identity not in self.process_seen:

                store.add(

                    "Procesos",

                    "Revisar",

                    process["name"],

                    result["reason"],

                    process["pid"], process_started=process.get("started"),
                    notify=not (getattr(self,"trust_store",None) and self.trust_store.matches(process["path"]))
                )

        self.process_seen = current

    # RECOPILACION DE TERMINALES

    def refresh_terminals(self):

        super().refresh_terminals()

        store = getattr(
            self, "event_store", None
        )

        if store is None:

            return

        events = self.terminal_monitor.get_events()

        for event in events:

            identity = (

                event["pid"],

                event["started"]
            )

            previous = self.terminal_seen.get(
                identity
            )

            if previous is None:

                store.add(

                    "Terminal",

                    "Revisar" if event["warning"]
                    else "Info",

                    f"Terminal detectada: {event['name']}",

                    f"Origen: {event['parent']}. "
                    f"{event['warning']}",

                    event["pid"], process_started=event.get("started")
                )

            elif (

                previous == "Activo"

                and event["status"] == "Finalizado"
            ):

                store.add(

                    "Terminal",

                    "Info",

                    f"Terminal finalizada: {event['name']}",

                    "Aegis detectó el cierre del proceso.",

                    event["pid"], process_started=event.get("started")
                )

            self.terminal_seen[identity] = (
                event["status"]
            )

    # RECOPILACION DEL REGISTRO

    def refresh_registry(self):

        previous = list(

            getattr(
                self,
                "registry_events",
                []
            )
        )

        super().refresh_registry()

        store = getattr(
            self, "event_store", None
        )

        if store is None:

            return

        previous_ids = {

            id(event)

            for event in previous
        }

        for event in reversed(self.registry_events):

            if id(event) not in previous_ids:

                test = (

                    "\\Atlas\\MonitorTest"

                    in event["path"]
                )

                store.add(

                    "Registro",

                    "Info" if test else "Revisar",

                    f"{event['action']}: {event['name']}",

                    event["path"]
                )

    # RECOPILACION DE PRIVACIDAD

    def refresh_privacy(self):

        super().refresh_privacy()

        store = getattr(
            self, "event_store", None
        )

        if store is None:

            return

        for event in self.privacy_events:

            identity = (

                event["name"],

                event["sensor"],

                event["raw_start"],

                event["path"]
            )

            if (

                event["status"] == "Posible uso"

                and identity not in self.privacy_seen
            ):

                store.add(

                    "Privacidad",

                    "Info",

                    event["name"],

                    ("La cámara pasó de reposo a D0. Indicio de actividad; "
                     "no confirma captura de vídeo."
                     if event.get("source") == "power" else
                     f"Posible uso de {event['sensor']}")
                )

                self.privacy_seen.add(identity)

            if (event.get("source") == "power"
                    and event["status"] == "Finalizado"
                    and identity in self.privacy_seen
                    and identity not in self.power_finished):
                seconds = max(0, int(event["raw_stop"] - event["raw_start"]))
                store.add(
                    "Privacidad", "Info", event["name"],
                    f"Regreso a {event['end_power']} (reposo). "
                    f"Intervalo de energía activa observado: {seconds} s. "
                    "No es una duración confirmada de captura."
                )
                self.power_finished.add(identity)
            if (event.get("source") != "power" and event["status"] == "Finalizado"
                    and identity in self.privacy_seen and identity not in self.privacy_finished):
                store.add("Privacidad","Info",event["name"],
                          f"Fin de señal observada de {event['sensor']}. No confirma una grabación.")
                self.privacy_finished.add(identity)

    # RECOPILACION DE CONEXIONES

    def refresh_network(self):
        if not super().refresh_network():
            return
        store = getattr(self, "event_store", None)
        if store is None:
            return

        for finding in self.network_findings:
            store.add("Conexiones", "Revisar", finding["title"],
                      finding["details"], finding["pid"], process_started=finding.get("process_started"))

        for connection in self.network_connections:
            identity = connection["destination"]
            if connection["new"] and identity not in self.network_seen:
                store.add("Conexiones", "Info", connection["name"],
                          "Nuevo destino observado: " + connection["remote"], connection["pid"], process_started=connection.get("process_started"))
                self.network_seen.add(identity)

    # RECOPILACION DEL ANALISIS DE ENLACES

    def analyze_link(self):

        super().analyze_link()

        store = getattr(
            self, "event_store", None
        )

        if store is None:

            return

        result = self.link_scanner.scan(
            self.link_input.text()
        )

        if result["status"] == "Revisar":

            store.add(

                "Enlaces",

                "Revisar",

                "Enlace con indicios",

                f"Dominio: {result['domain']}. "

                + " ".join(result["signals"])
            )

    # MOSTRAR HISTORIAL

    def refresh_history(self):

        if self.event_store.dirty:

            self.render_history()

    def render_history(self):

        store = getattr(
            self, "event_store", None
        )

        if store is None:

            return

        counts = store.get_counts()

        self.event_total.setText(
            str(counts["total"])
        )

        self.event_pending.setText(
            str(counts["pending"])
        )

        self.event_reviewed.setText(
            str(counts["reviewed"])
        )

        if not self.page_active(8):
            store.dirty = False
            return

        prior=self.history_module.currentText()
        modules=["Todos los módulos"]+sorted(set(store.event_modules())|{"Privacidad"})
        if modules!=[self.history_module.itemText(i) for i in range(self.history_module.count())]:
            self.history_module.blockSignals(True)
            self.history_module.clear(); self.history_module.addItems(modules)
            if prior in modules: self.history_module.setCurrentText(prior)
            self.history_module.blockSignals(False)
        period=self.history_period.currentIndex()
        self.history_from.setEnabled(period==4); self.history_to.setEnabled(period==4)
        since=until=None
        if period in (1,2,3): since=time()-{1:86400,2:7*86400,3:30*86400}[period]
        elif period==4:
            start=self.history_from.date(); end=self.history_to.date()
            since=datetime(start.year(),start.month(),start.day()).timestamp()
            until=(datetime(end.year(),end.month(),end.day())+timedelta(days=1)).timestamp()
        events=store.get_events(self.history_filter.currentText(),
             module=self.history_module.currentText() if self.history_module.currentIndex()>0 else None,
             severity=self.history_severity.currentText() if self.history_severity.currentIndex()>0 else None,
             since=since,until=until)

        self.history_table.setUpdatesEnabled(
            False
        )

        self.history_table.setRowCount(
            len(events)
        )

        for row, event in enumerate(events):

            timestamp = datetime.fromtimestamp(

                event["timestamp"]

            ).strftime(
                "%d/%m/%Y %H:%M:%S"
            )

            level = event["level"]

            if level == "Revisar":
                severity = event["priority"] or "Precaución"
                level = f"Revisado · {severity}" if event["reviewed"] else severity

            values = [

                timestamp,

                event["module"],

                level,

                event["title"],

                str(event["pid"])
                if event["pid"] is not None
                else "—",

                event["details"]
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(
                    str(value)
                )

                item.setToolTip(
                    str(value)
                )

                if column == 2:

                    if level == "Precaución":

                        item.setForeground(
                            QColor("#ffffff")
                        )

                    elif level in ("Alto", "Crítico"):
                        item.setForeground(QColor("#ffffff"))

                    elif level.startswith("Revisado"):

                        item.setForeground(
                            QColor("#ffffff")
                        )

                    else:

                        item.setForeground(
                            QColor("#ffffff")
                        )

                self.history_table.setItem(
                    row, column, item
                )

        self.history_table.setUpdatesEnabled(
            True
        )

        store.dirty = False

    def mark_history_reviewed(self):
        from PySide6.QtWidgets import QMessageBox
        if QMessageBox.question(self,"Revisar avisos","¿Marcar todos los avisos pendientes, incluso los ocultos por filtros?",QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes: return
        self.event_store.mark_reviewed()

        self.render_history()

    def closeEvent(self, event):

        self.history_timer.stop()

        self.event_store.close()

        super().closeEvent(event)
