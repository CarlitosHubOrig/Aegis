"""Aegis: interfaz de utilidad de escritorio con navegación directa."""
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QWidget, QLabel, QVBoxLayout, QHBoxLayout,
                               QGridLayout, QGroupBox, QPushButton, QLineEdit, QMessageBox, QSystemTrayIcon, QMenu,
                               QDialog, QPlainTextEdit, QFileDialog, QApplication, QComboBox, QCheckBox)
from ui.alert_window import AlertWindow
from ui.assistant_page import AssistantPage
from ui.startup_page import StartupPage
from ui.audit_page import AuditPage
from ui.usb_page import UsbPage
from ui.remote_page import RemotePage
from ui.reputation_dialog import ReputationPanel, IpReputationDialog
from core.reputation import ReputationClient, VT, ABUSE
from core.credential_store import CredentialStore, CredentialError
from urllib.parse import urlsplit
import hashlib
from time import monotonic
from core.performance import PerformanceSampler
from core.lifecycle import close_action
from core.health import guarded, FaultNotifier, ATTENTION, LIMITED, OK
from ui.diagnostic_page import DiagnosticPage, summary
from ui.brand import aegis_icon
from core.local_tools import diagnostic_report
from core.inventory import SOURCES
from ui.inventory_page import InventoryPage, InventoryController
from core.user_settings import Preferences, TrustStore, INTERVALS, startup_state, set_startup
from ui.trust_page import TrustPage

GREEN = "#ffffff"
AMBER = "#ffffff"
MUTED = "#ffffff"

def readout(text="—", wrap=False):
    widget = label(text, wrap)
    widget.setObjectName("readout")
    return widget

def label(text="", wrap=False):
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setWordWrap(wrap)
    return widget

def button(text, action):
    widget = QPushButton(text)
    widget.clicked.connect(action)
    return widget

def numeric(text):
    try:
        return max(0, int(text))
    except (TypeError, ValueError):
        return None

def hide_item(item):
    if item.widget():
        item.widget().hide()
    elif item.layout():
        for i in range(item.layout().count()):
            hide_item(item.layout().itemAt(i))

class AegisWindow(AlertWindow):
    def __init__(self):
        self._exit_requested = False
        self._background_hidden = False
        self._background_notified = False
        self.inventory_pages = {}
        self.preferences = Preferences()
        self.trust_store = TrustStore()
        super().__init__()
        self.tray_menu = QMenu(self)
        self.tray_menu.addAction("Abrir Aegis", self.restore_window)
        self.tray_menu.addAction("Ver alertas", self.open_alerts)
        self.tray_menu.addSeparator()
        self.tray_menu.addAction("Salir de Aegis", self.exit_application)
        self.alert_tray.setContextMenu(self.tray_menu)
        self.alert_tray.setIcon(aegis_icon())
        self.reputation_client = ReputationClient()
        self.reputation_keys = {}
        self.reputation_seen = set()
        self.credential_store = CredentialStore()
        self.load_reputation_keys()
        try:
            self.performance_sampler = PerformanceSampler()
        except Exception:
            self.performance_sampler = None
        self.performance_at = monotonic()
        self.performance_text = "Calculando consumo…"
        self._presentation_ready = True
        self.simple_timer = QTimer(self)
        self.simple_timer.timeout.connect(self.refresh_simple)
        self.simple_timer.start(1000)
        self.refresh_simple()
        self.startup_page.start()
        self.usb_page.start()
        self.remote_page.start()
        self.inventory_controller = InventoryController(self,self.inventory_pages)
        self.apply_intervals()
        self.refresh_autostart()
        self.health_notifier = FaultNotifier()
        self.health_timer = QTimer(self)
        self.health_timer.timeout.connect(self.refresh_diagnostics)
        self.health_timer.start(2500)
        self.refresh_diagnostics()

    # Estas envolturas cubren también los fallos de los manejadores superiores
    # (por ejemplo al registrar un evento). Los intervalos se ajustan aparte.
    @guarded("process")
    def refresh(self):
        return super().refresh()

    @guarded("terminal")
    def refresh_terminals(self):
        return super().refresh_terminals()

    @guarded("registry")
    def refresh_registry(self):
        return super().refresh_registry()

    @guarded("camera", "microphone")
    def refresh_privacy(self):
        return super().refresh_privacy()

    @guarded("network")
    def refresh_network(self):
        return super().refresh_network()

    @guarded("traffic")
    def refresh_traffic(self):
        return super().refresh_traffic()

    @guarded("protection")
    def refresh_protection(self):
        return super().refresh_protection()

    @guarded("alerts")
    def refresh_alerts(self):
        result = super().refresh_alerts()
        available = self.alert_notifications
        self.health.record("alerts", OK if available else LIMITED,
                           "Lectura de avisos locales correcta. "
                           + ("Notificaciones disponibles según Qt." if available else "Notificaciones de Windows no disponibles; consulta Inicio."))
        return result

    def render_diagnostic_summary(self, rows):
        count = sum(r.state in ATTENTION for r in rows)
        limited = sum(r.state == LIMITED for r in rows)
        self.simple_health.setText(summary(rows))
        self.simple_health.setStyleSheet(f"color: {AMBER if count or limited else MUTED};")
        tab = self.tab_by_page.get(17)
        if tab is not None:
            self.tabs.setTabTextColor(tab, QColor(AMBER if count else "#ffffff"))
        if self.page_active(17):
            self.diagnostic_page.render(rows)

    def refresh_diagnostics(self):
        rows = self.health.snapshot()
        self.render_diagnostic_summary(rows)
        ready = self.health_notifier.update(rows, monotonic())
        if ready and self.alert_notifications:
            names = ", ".join(row.spec.name for row in ready)
            self.alert_tray.showMessage("Aegis: supervisión no confirmada",
                f"{names[:180]}. Consulta Diagnóstico; esto no indica malware.",
                QSystemTrayIcon.MessageIcon.Warning, 8000)

    def create_placeholder(self, name):
        if name == "Confianza":
            self.trust_page=TrustPage(self)
            return self.trust_page
        for key, (_, title, _, _) in SOURCES.items():
            if name == title:
                page = InventoryPage(self,key)
                self.inventory_pages[key] = page
                return page
        if name == "Diagnóstico":
            self.diagnostic_page = DiagnosticPage(self)
            return self.diagnostic_page
        if name == "Acceso remoto":
            self.remote_page = RemotePage(self)
            return self.remote_page
        if name == "USB":
            self.usb_page = UsbPage(self)
            return self.usb_page
        if name == "Auditoría":
            self.audit_page = AuditPage(self)
            return self.audit_page
        if name == "Arranque":
            self.startup_page = StartupPage(self)
            return self.startup_page
        if name == "Asistente":
            self.assistant_page = AssistantPage(self)
            return self.assistant_page
        if name == "Protección":
            return self.legacy_home
        if name == "Ajustes":
            return self.create_settings()
        if name == "Archivos":
            self.files_page = ReputationPanel(self)
            return self.files_page
        return super().create_placeholder(name)

    def create_settings(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 8, 8, 8)
        group = QGroupBox("Notificaciones")
        inner = QVBoxLayout(group)
        self.settings_notifications = label("Consultando disponibilidad…", True)
        inner.addWidget(self.settings_notifications)
        self.settings_test = button("Probar notificación", self.test_alert_notification)
        inner.addWidget(self.settings_test, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(group)
        group = QGroupBox("Funcionamiento")
        inner = QVBoxLayout(group)
        inner.addWidget(label("Al pulsar la X, Aegis sigue supervisando en segundo plano si la bandeja de Windows está disponible. Usa el icono junto al reloj para volver. Salir de Aegis detiene la supervisión.", True))
        inner.addWidget(button("Abrir Seguridad de Windows", self.open_windows_security), 0, Qt.AlignmentFlag.AlignLeft)
        inner.addWidget(button("Salir de Aegis", self.exit_application), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(group)
        group = QGroupBox("Consumo de Aegis")
        inner = QVBoxLayout(group)
        self.settings_usage = label("Calculando consumo…", True)
        inner.addWidget(self.settings_usage)
        note = label("Proceso principal: CPU respecto al total del equipo y memoria residente. No incluye PowerShell, Defender ni otros procesos auxiliares.", True)
        note.setObjectName("muted")
        inner.addWidget(note)
        layout.addWidget(group)
        group=QGroupBox("Inicio automático y frecuencia")
        inner=QGridLayout(group)
        self.autostart_status=label("Consultando inicio automático…",True)
        inner.addWidget(self.autostart_status,0,0,1,2)
        inner.addWidget(button("Activar inicio con Windows",lambda:self.change_autostart(True)),1,0)
        inner.addWidget(button("Desactivar inicio con Windows",lambda:self.change_autostart(False)),1,1)
        self.interval_fields={}
        for i,(key,(milliseconds,title)) in enumerate(INTERVALS.items(),2):
            field=QComboBox()
            for scale in (1,2,3):
                field.addItem(f"{milliseconds*scale/1000:g} s" if milliseconds else ("Normal" if scale==1 else f"Cada intervalo ×{scale}"),scale)
            field.setCurrentIndex(self.preferences.scales[key]-1)
            self.interval_fields[key]=field; inner.addWidget(label(title),i,0); inner.addWidget(field,i,1)
        inner.addWidget(label("Intervalos más largos reducen consultas, pero pueden perder actividad breve. No cambia la protección de Windows ni el intervalo interno de ETW.",True),len(INTERVALS)+2,0,1,2)
        inner.addWidget(button("Guardar intervalos",self.save_intervals),len(INTERVALS)+3,0,1,2)
        layout.addWidget(group)
        group = QGroupBox("Claves API")
        inner = QGridLayout(group)
        inner.addWidget(label("Se guardan para tu cuenta en el Administrador de credenciales de Windows.", True), 0, 0, 1, 4)
        self.key_fields = {}
        self.key_labels = {}
        for i, provider in enumerate((VT, ABUSE)):
            field = QLineEdit()
            field.setEchoMode(QLineEdit.EchoMode.Password)
            field.setMaxLength(512)
            field.setPlaceholderText("Pegar clave API")
            self.key_fields[provider] = field
            status = label("Consultando…", True)
            self.key_labels[provider] = status
            inner.addWidget(label(provider), i*2+1, 0)
            inner.addWidget(field, i*2+1, 1)
            inner.addWidget(button("Guardar", lambda checked=False, p=provider: self.save_api_key(p)), i*2+1, 2)
            inner.addWidget(button("Olvidar", lambda checked=False, p=provider: self.forget_api_key(p)), i*2+1, 3)
            inner.addWidget(status, i*2+2, 1, 1, 3)
        inner.setColumnStretch(1, 1)
        layout.addWidget(group)
        layout.addStretch()
        return page

    def refresh_autostart(self):
        try:
            state=startup_state()
            self.autostart_status.setText({"on":"Inicio automático activado para esta cuenta.","off":"Inicio automático desactivado.","other":"Existe una entrada de Aegis distinta; no se modifica automáticamente."}[state])
        except Exception:
            self.autostart_status.setText("No se pudo consultar el inicio automático.")

    def change_autostart(self,enabled):
        action="activar" if enabled else "desactivar"
        if QMessageBox.question(self,"Inicio automático",f"¿{action.capitalize()} el inicio de Aegis al entrar en Windows para esta cuenta?",QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes: return
        try: set_startup(enabled)
        except Exception as exc: QMessageBox.warning(self,"Inicio automático",str(exc)[:200])
        self.refresh_autostart()

    def save_intervals(self):
        try:
            self.preferences.set_scales({key:field.currentData() for key,field in self.interval_fields.items()})
            self.apply_intervals()
        except Exception as exc:
            QMessageBox.warning(self,"Intervalos",str(exc)[:200])
            return
        QMessageBox.information(self,"Intervalos","Preferencias guardadas y aplicadas.")

    def apply_intervals(self):
        timers={"process":(self.timer,("process",)),"terminal":(self.terminal_timer,("terminal",)),
            "registry":(self.registry_timer,("registry",)),"privacy":(self.privacy_timer,("camera","microphone")),
            "network":(self.network_timer,("network",)),"traffic":(self.traffic_timer,("traffic",)),
            "startup":(self.startup_page.timer,("startup",)),"usb":(self.usb_page.timer,("usb",)),
            "remote":(self.remote_page.timer,("remote",))}
        for key,(timer,health_keys) in timers.items():
            scale=self.preferences.scales[key]
            timer.setInterval(INTERVALS[key][0]*scale)
            for health_key in health_keys: self.health.timeout_scale[health_key]=scale
        old=self.inventory_controller.multiplier
        self.inventory_controller.multiplier=self.preferences.scales["inventory"]
        if old!=self.inventory_controller.multiplier:
            now=monotonic()
            for key,due in self.inventory_controller.due.items():
                self.inventory_controller.due[key]=now+max(0,due-now)*self.inventory_controller.multiplier/old
        for key in SOURCES: self.health.timeout_scale["inv_"+key]=self.inventory_controller.multiplier

    def load_reputation_keys(self):
        for provider in (VT, ABUSE):
            try:
                key = self.credential_store.read(provider)
                if key:
                    self.reputation_keys[provider] = key
                self.key_labels[provider].setText("Clave guardada (sin comprobar)" if key else "Sin clave configurada")
            except CredentialError as error:
                self.key_labels[provider].setText(str(error))
        self.update_reputation_controls()

    def save_api_key(self, provider):
        field = self.key_fields[provider]
        key = field.text().strip()
        try:
            self.credential_store.save(provider, key)
        except CredentialError as error:
            self.key_labels[provider].setText(str(error))
            return
        self.reputation_keys[provider] = key
        field.clear()
        self.key_labels[provider].setText("Clave guardada (sin comprobar)")
        self.update_reputation_controls()

    def forget_api_key(self, provider):
        try:
            self.credential_store.delete(provider)
        except CredentialError as error:
            self.key_labels[provider].setText(str(error))
            return
        self.reputation_keys.pop(provider, None)
        self.key_fields[provider].clear()
        self.key_labels[provider].setText("Clave eliminada")
        self.update_reputation_controls()

    def update_reputation_controls(self):
        self.files_page.refresh_key()
        self.refresh_link_reputation_controls()

    def open_reputation(self, kind="hash", value="", path=None):
        if kind == "hash":
            self.navigate_to(12)
            if path:
                self.files_page.start_hash(path)
            elif value and self.files_page.job is None:
                self.files_page.value.setText(value)
            return
        if kind != "ip":
            return
        dialog = IpReputationDialog(self, value)
        try:
            dialog.exec()
        finally:
            dialog.panel.shutdown()
            dialog.deleteLater()

    def register_reputation_alert(self, kind, value, result):
        # No almacenar URL completa, ruta local ni clave. Huella de la consulta
        # solo en memoria para evitar repetir el mismo aviso en la sesión.
        identifier = hashlib.sha256((kind + ":" + value).encode()).hexdigest()
        if identifier in self.reputation_seen:
            return False
        target = urlsplit(value).hostname if kind == "url" else value
        kind_name = {"url": "Enlace (dominio)", "ip": "IP", "domain": "Dominio", "hash": "Huella SHA-256"}[kind]
        details = f"{kind_name}: {target}\nProveedor: {result.provider}\n{result.details}"
        self.event_store.add("Reputación", "Revisar", f"Informe de {result.provider} para revisar", details)
        self.reputation_seen.add(identifier)
        self.refresh_alerts()
        self.refresh_simple()
        return True

    def start_quick_scan(self):
        if self.usb_page.scan_busy:
            QMessageBox.information(self, "Defender", "Espera a que termine el análisis USB.")
            return
        if getattr(self, "files_page", None) is not None and self.files_page.defender_busy:
            QMessageBox.information(self, "Defender", "Espera a que termine el análisis del archivo.")
            return
        super().start_quick_scan()

    def register_file_scan_alert(self, path, result):
        from pathlib import Path
        self.event_store.add("Protección", "Revisar", "Análisis de archivo requiere revisión",
                             f"Archivo: {Path(path).name}\n{result.message}\nConsulta la salida de Defender. No se ha confirmado malware.")
        self.refresh_alerts()
        self.refresh_simple()

    def create_home(self):
        # Conservar las referencias de los monitores existentes. La página
        # Protección muestra las comprobaciones completas de Windows.
        self.legacy_home = super().create_home()
        old = self.legacy_home.widget().layout()
        old.setContentsMargins(8, 8, 8, 8)
        old.setSpacing(5)
        hide_item(old.itemAt(0))
        hide_item(old.itemAt(1))
        hide_item(old.itemAt(3))
        for i in range(5, old.count()):
            hide_item(old.itemAt(i))

        page = QWidget()
        main = QVBoxLayout(page)
        main.setContentsMargins(8, 7, 8, 7)
        main.setSpacing(5)

        alerts = QGroupBox("Estado de seguridad")
        box = QGridLayout(alerts)
        box.setVerticalSpacing(4)
        box.addWidget(label("Avisos"), 0, 0)
        self.simple_alert = readout("Consultando avisos…", True)
        box.addWidget(self.simple_alert, 0, 1)
        self.simple_review = button("Ver avisos", self.open_alerts)
        box.addWidget(self.simple_review, 0, 2)
        self.simple_alert_detail = label("", True)
        self.simple_alert_detail.setObjectName("muted")
        box.addWidget(self.simple_alert_detail, 1, 1, 1, 2)
        box.addWidget(label("Monitores"), 2, 0)
        self.simple_health = readout("Comprobando…", True)
        box.addWidget(self.simple_health, 2, 1)
        box.addWidget(button("Diagnóstico", lambda: self.navigate_to(17)), 2, 2)
        box.setColumnStretch(1, 1)
        main.addWidget(alerts)

        protection = QGroupBox("Protección de Windows")
        pl = QVBoxLayout(protection)
        pl.setSpacing(4)
        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.setVerticalSpacing(3)
        self.simple_protection = {}
        for i, (key, title) in enumerate((("antivirus", "Antivirus"),
                ("updates", "Actualizaciones"), ("firewall", "Firewall"),
                ("threats", "Amenazas (Defender)"))):
            grid.addWidget(label(title), i, 0)
            value = readout("Comprobando…", True)
            self.simple_protection[key] = value
            grid.addWidget(value, i, 1)
        grid.setColumnStretch(1, 1)
        pl.addLayout(grid)
        row = QHBoxLayout()
        self.simple_check = button("Comprobar", self.start_protection_check)
        self.simple_scan = button("Análisis rápido", self.start_quick_scan)
        row.addWidget(self.simple_check)
        row.addWidget(self.simple_scan)
        row.addStretch()
        row.addWidget(button("Detalles", lambda: self.navigate_to(11)))
        pl.addLayout(row)
        self.simple_time = label("Comprobación pendiente", True)
        self.simple_time.setObjectName("muted")
        pl.addWidget(self.simple_time)
        self.simple_scan_note = label("", True)
        self.simple_scan_note.setObjectName("muted")
        pl.addWidget(self.simple_scan_note)
        main.addWidget(protection)

        lower = QHBoxLayout()
        lower.setSpacing(6)
        privacy = QGroupBox("Privacidad")
        g = QGridLayout(privacy)
        g.setVerticalSpacing(3)
        g.addWidget(label("Cámara"), 0, 0)
        self.simple_camera = readout("No confirmado", True)
        g.addWidget(self.simple_camera, 0, 1)
        g.addWidget(label("Micrófono"), 1, 0)
        self.simple_microphone = readout("No confirmado", True)
        g.addWidget(self.simple_microphone, 1, 1)
        note = label("Las señales de uso no confirman una grabación.", True)
        note.setObjectName("muted")
        g.addWidget(note, 2, 0, 1, 2)
        g.addWidget(button("Ver privacidad", lambda: self.navigate_to(4)), 3, 0, 1, 2)
        g.setColumnStretch(1, 1)
        lower.addWidget(privacy, 1)

        activity = QGroupBox("Actividad")
        g = QGridLayout(activity)
        g.setVerticalSpacing(3)
        self.simple_activity = {}
        for i, (key, name, dest) in enumerate((("process", "Procesos", 1),
                ("terminal", "Terminales", 2), ("network", "Conexiones externas", 5))):
            g.addWidget(label(name), i, 0)
            value = readout()
            self.simple_activity[key] = value
            g.addWidget(value, i, 1)
            g.addWidget(button("Ver", lambda checked=False, index=dest: self.navigate_to(index)), i, 2)
        g.addWidget(button("Historial", lambda: self.navigate_to(8)), 3, 0, 1, 3)
        g.setColumnStretch(1, 1)
        lower.addWidget(activity, 1)
        main.addLayout(lower)
        main.addStretch()
        return page

    def create_tools_menu(self, parent):
        menu = super().create_tools_menu(parent)
        menu.addSeparator()
        menu.addAction("Informe de diagnóstico…", self.show_diagnostic_report)
        menu.addAction("Comparar SHA-256", lambda: self.navigate_to(12))
        menu.addAction("Seguridad de Windows", self.open_windows_security)
        menu.addSeparator()
        menu.addAction("Salir de Aegis", self.exit_application)
        return menu

    def show_diagnostic_report(self):
        report = diagnostic_report(self.health.snapshot(), len(self.alert_groups), self.performance_text)
        dialog = QDialog(self)
        dialog.setWindowTitle("Aegis — Informe de diagnóstico")
        dialog.resize(620, 470)
        layout = QVBoxLayout(dialog)
        layout.addWidget(label("Vista previa. No incluye claves, rutas, IP ni detalles de los avisos.", True))
        preview = QPlainTextEdit()
        preview.setReadOnly(True)
        preview.setPlainText(report)
        layout.addWidget(preview, 1)
        controls = QHBoxLayout()
        controls.addWidget(button("Copiar", lambda: QApplication.clipboard().setText(report)))
        def save_report():
            from pathlib import Path
            path, _ = QFileDialog.getSaveFileName(dialog, "Guardar informe", "Aegis-diagnostico.txt", "Texto (*.txt)")
            if path:
                try:
                    Path(path).write_text(report, encoding="utf-8")
                except OSError as error:
                    QMessageBox.warning(dialog, "No se pudo guardar", str(error))
                else:
                    QMessageBox.information(dialog, "Informe guardado", "El archivo se guardó correctamente.")
        controls.addWidget(button("Guardar TXT", save_report))
        controls.addStretch()
        controls.addWidget(button("Cerrar", dialog.accept))
        layout.addLayout(controls)
        dialog.exec()

    def refresh_simple(self):
        now = monotonic()
        if now - self.performance_at >= 3:
            self.performance_at = now
            try:
                sample = self.performance_sampler.sample()
                self.performance_text = f"CPU: {sample.cpu:.1f}%     |     RAM: {sample.memory_mib:.1f} MiB"
            except Exception:
                self.performance_text = "Consumo no disponible"
        if not self._background_hidden and not self.isMinimized():
            self.status_monitor.setText(self.performance_text)
        if self.page_active(9):
            self.settings_usage.setText(self.performance_text)
            self.settings_notifications.setText(self.alert_notification_status.text())
            self.settings_test.setEnabled(self.alert_test_button.isEnabled())
        if not self.page_active(0):
            return
        groups = self.alert_groups
        count = len(groups)
        if count:
            self.simple_alert.setText(f"{count} aviso{'s' if count != 1 else ''} por revisar")
            self.simple_alert.setStyleSheet(f"color: {AMBER}; font-weight: 600;")
            title = str(groups[0]["title"])
            self.simple_alert_detail.setText(title[:160] + ("…" if len(title) > 160 else ""))
            self.simple_alert_detail.setToolTip(title)
        else:
            self.simple_alert.setText("No hay avisos pendientes")
            self.simple_alert.setStyleSheet(f"color: {GREEN}; font-weight: 600;")
            self.simple_alert_detail.setText("Esto no garantiza que el equipo esté libre de amenazas.")
            self.simple_alert_detail.setToolTip("")
        for key, output in self.simple_protection.items():
            text = self.protection_rows[key].text()
            if text.startswith("Correcto"):
                value = {"updates": "Al día", "threats": "Sin amenazas activas informadas"}.get(key, "Activo")
                color = GREEN
            elif text.startswith("Revisar"):
                value, color = "Revisar", AMBER
            elif not self.protection_button.isEnabled():
                value, color = "Comprobando…", MUTED
            else:
                value, color = "No confirmado", MUTED
            output.setText(value)
            output.setStyleSheet(f"color: {color};")
            output.setToolTip(text)
        self.simple_check.setEnabled(self.protection_button.isEnabled())
        self.simple_scan.setEnabled(self.scan_button.isEnabled())
        self.simple_time.setText(self.protection_time.text())
        scan = self.scan_status.text()
        self.simple_scan_note.setText(scan)
        self.simple_scan_note.setVisible(bool(scan) and not scan.startswith("Listo para"))

        incomplete = self.privacy_status.text().startswith("Datos incompletos")
        for output, source in ((self.simple_camera, self.camera_label),
                               (self.simple_microphone, self.microphone_label)):
            n = numeric(source.text())
            value = "Posible uso" if n else "Datos incompletos" if incomplete else "Sin señales de uso" if n == 0 else "No confirmado"
            output.setText(value)
            output.setStyleSheet(f"color: {AMBER if n else MUTED};")
            output.setToolTip(self.privacy_status.text())
        for key, source in (("process", self.process_label),
                ("terminal", self.terminal_count_label), ("network", self.home_network)):
            self.simple_activity[key].setText(source.text())
        self.simple_activity["network"].setToolTip(self.network_status.text())

    def refresh_current_page(self):
        if self._background_hidden:
            return
        super().refresh_current_page()
        if getattr(self, "_presentation_ready", False):
            self.refresh_simple()
            self.render_diagnostic_summary(self.health.snapshot())
            if self.page_active(9): self.refresh_autostart()
            if self.page_active(28): self.trust_page.render()
            for source,page in self.inventory_pages.items():
                if self.page_active(SOURCES[source][0]): page.render()

    def restore_window(self):
        self._background_hidden = False
        super().restore_window()
        if getattr(self, "_presentation_ready", False):
            self.refresh_current_page()

    def exit_application(self):
        self.restore_window()
        answer = QMessageBox.question(self, "Salir de Aegis",
            "¿Salir por completo? Aegis dejará de supervisar el equipo.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer == QMessageBox.StandardButton.Yes:
            self._exit_requested = True
            try:
                self.close()
            finally:
                self._exit_requested = False

    def closeEvent(self, event):
        action = close_action(self._exit_requested,
            QSystemTrayIcon.isSystemTrayAvailable() and self.alert_tray.isVisible())
        if action == "hide":
            event.ignore()
            self._background_hidden = True
            self.hide()
            if not self._background_notified and self.alert_notifications:
                self._background_notified = True
                self.alert_tray.showMessage("Aegis sigue activo",
                    "Abre Aegis desde el icono junto al reloj. Para detener la supervisión, elige Salir de Aegis.",
                    QSystemTrayIcon.MessageIcon.Information, 5000)
            return
        if action == "confirm_exit":
            if QMessageBox.question(self, "Bandeja no disponible",
                    "No es posible ocultar Aegis en la bandeja. ¿Salir y detener la supervisión?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
        if self.usb_page.scan_busy:
            QMessageBox.information(self, "Análisis USB", "Espera el resultado de Defender antes de cerrar Aegis.")
            event.ignore()
            return
        if self.startup_page.changing:
            QMessageBox.information(self, "Cambio en curso", "Espera a que termine el cambio de inicio.")
            event.ignore()
            return
        if self.files_page.defender_busy:
            QMessageBox.information(self, "Análisis en curso", "Espera el resultado de Defender antes de cerrar Aegis (hasta 3 minutos).")
            event.ignore()
            return
        super().closeEvent(event)
        if event.isAccepted():
            self.inventory_controller.shutdown()
            self.trust_page.shutdown()
            self.remote_page.shutdown()
            self.usb_page.shutdown()
            self.audit_page.shutdown()
            self.startup_page.shutdown()
            self.simple_timer.stop()
            self.health_timer.stop()
            self.assistant_page.shutdown()
            self.reputation_keys.clear()
            self.files_page.shutdown()
