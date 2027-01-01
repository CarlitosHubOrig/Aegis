from datetime import datetime

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog, QFrame, QHBoxLayout, QLabel, QListWidget, QPlainTextEdit,
    QPushButton, QStyle, QSystemTrayIcon, QVBoxLayout
)

from core.alert_rules import explain, group_key, NotificationQueue
from ui.scan_window import ScanWindow
from ui.brand import aegis_icon


class AlertWindow(ScanWindow):
    def __init__(self):
        super().__init__()
        self.alert_dialog = None
        self.alert_groups = []
        self.alert_watermark = self.event_store.latest_event_id()
        self.alert_notification_queue = NotificationQueue()
        self.alert_tray = QSystemTrayIcon(self)
        self.alert_tray.setIcon(aegis_icon())
        self.alert_tray.setToolTip("Aegis")
        self.alert_tray.messageClicked.connect(self.open_alerts)
        self.alert_tray.activated.connect(self.on_alert_tray_activated)
        self.alert_notifications = (
            QSystemTrayIcon.isSystemTrayAvailable()
            and QSystemTrayIcon.supportsMessages()
        )
        if self.alert_notifications:
            self.alert_tray.show()
        self.alert_test_button.setEnabled(self.alert_notifications)
        self.alert_notification_status.setText(
            "Notificaciones de Windows habilitadas mientras Aegis esté abierto."
            if self.alert_notifications else
            "Notificaciones de Windows no disponibles. Los avisos siguen visibles aquí."
        )
        self.alert_timer = QTimer(self)
        self.alert_timer.timeout.connect(self.refresh_alerts)
        self.alert_timer.start(2000)
        self.refresh_alerts()

    def create_home(self):
        scroll = super().create_home()
        layout = scroll.widget().layout()
        panel = QFrame()
        panel.setObjectName("panel")
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(20, 20, 20, 20)

        title = QLabel("Alertas de seguridad")
        title.setStyleSheet("font-size: 19px; font-weight: bold;")
        panel_layout.addWidget(title)
        self.alert_summary = QLabel("Consultando avisos...")
        self.alert_summary.setTextFormat(Qt.TextFormat.PlainText)
        self.alert_summary.setWordWrap(True)
        panel_layout.addWidget(self.alert_summary)

        self.alert_description = QLabel("")
        self.alert_description.setTextFormat(Qt.TextFormat.PlainText)
        self.alert_description.setWordWrap(True)
        panel_layout.addWidget(self.alert_description)

        buttons = QHBoxLayout()
        open_button = QPushButton("Ver alertas")
        open_button.clicked.connect(self.open_alerts)
        buttons.addWidget(open_button)
        self.alert_test_button = QPushButton("Probar notificación")
        self.alert_test_button.clicked.connect(self.test_alert_notification)
        buttons.addWidget(self.alert_test_button)
        panel_layout.addLayout(buttons)

        self.alert_notification_status = QLabel("")
        self.alert_notification_status.setWordWrap(True)
        self.alert_notification_status.setStyleSheet("color: #94a3b8;")
        panel_layout.addWidget(self.alert_notification_status)
        layout.insertWidget(3, panel)
        return scroll

    def refresh_alerts(self):
        latest = self.event_store.latest_event_id()
        new = self.event_store.new_alerts(self.alert_watermark, latest)
        self.alert_watermark = latest
        self.alert_notification_queue.ingest(new)

        groups = self.event_store.alert_groups()
        self.alert_groups = groups
        counts = {"Crítico": 0, "Alto": 0, "Precaución": 0}
        for group in groups:
            counts[group["severity"]] += 1
        pending = len(groups)
        if not pending:
            self.alert_summary.setText("No hay avisos pendientes de revisión")
            self.alert_summary.setStyleSheet("color: #22c55e; font-weight: bold;")
            self.alert_description.setText(
                "Esto no garantiza que el equipo esté libre de amenazas.")
        else:
            self.alert_summary.setText(
                f"{pending} grupos pendientes · {counts['Crítico']} críticos · "
                f"{counts['Alto']} altos · {counts['Precaución']} precaución")
            self.alert_summary.setStyleSheet(
                "color: #f87171; font-weight: bold;" if counts["Crítico"] or counts["Alto"]
                else "color: #f59e0b; font-weight: bold;")
            first = groups[0]
            self.alert_description.setText(
                f"{first['module']}: {first['title']}\n{explain(first)[1]}")

        batch = self.alert_notification_queue.take({group_key(g) for g in groups})
        if batch and self.alert_notifications:
            critical = any(row["severity"] == "Crítico" for row in batch)
            heading = "Aegis: atención prioritaria" if critical else "Aegis: nuevo aviso"
            message = (
                "Defender informa de amenazas activas. Abre Aegis o Seguridad de Windows."
                if critical else
                f"{len(batch)} grupos de avisos nuevos. Abre Aegis para ver las recomendaciones."
            )
            self.alert_tray.showMessage(
                heading, message, QSystemTrayIcon.MessageIcon.Warning, 8000)

    def test_alert_notification(self):
        if self.alert_notifications:
            self.alert_tray.showMessage(
                "Aegis: prueba de notificación",
                "Esta es una prueba. No se detectó ninguna amenaza.",
                QSystemTrayIcon.MessageIcon.Information, 5000)

    def on_alert_tray_activated(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            self.open_alerts()

    def open_alerts(self):
        if self.alert_dialog is not None:
            self.alert_dialog.raise_()
            self.alert_dialog.activateWindow()
            return
        if self.isMinimized():
            self.showNormal()
        else:
            self.show()
        self.raise_()
        self.activateWindow()

        dialog = QDialog(self)
        self.alert_dialog = dialog
        dialog.setWindowTitle("Aegis — Centro de alertas")
        dialog.resize(760, 620)
        layout = QVBoxLayout(dialog)
        label = QLabel(
            "Revisa los avisos y las acciones recomendadas. "
            "Marcar un aviso como revisado no elimina una amenaza.")
        label.setWordWrap(True)
        layout.addWidget(label)

        self.alert_list = QListWidget(dialog)
        layout.addWidget(self.alert_list, 1)

        self.alert_detail = QPlainTextEdit(dialog)
        self.alert_detail.setReadOnly(True)
        layout.addWidget(self.alert_detail, 2)

        actions = QHBoxLayout()
        self.alert_review_button = QPushButton("Marcar seleccionado como revisado")
        self.alert_review_button.clicked.connect(self.review_alert)
        actions.addWidget(self.alert_review_button)
        reload_button = QPushButton("Actualizar")
        reload_button.clicked.connect(self.reload_alert_dialog)
        actions.addWidget(reload_button)
        layout.addLayout(actions)

        windows_button = QPushButton("Abrir Seguridad de Windows")
        windows_button.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl("windowsdefender:")))
        layout.addWidget(windows_button)

        close_button = QPushButton("Cerrar")
        close_button.clicked.connect(dialog.accept)
        layout.addWidget(close_button)
        self.alert_list.currentRowChanged.connect(self.show_alert_details)

        self.reload_alert_dialog()
        try:
            dialog.exec()
        finally:
            self.alert_dialog = None
            dialog.deleteLater()

    def reload_alert_dialog(self):
        current = self.alert_list.currentRow()
        previous = getattr(self, "shown_alert_groups", [])
        key = group_key(previous[current]) if 0 <= current < len(previous) else None
        self.shown_alert_groups = self.event_store.alert_groups()
        self.alert_list.clear()
        selected = 0
        for i, group in enumerate(self.shown_alert_groups):
            self.alert_list.addItem(
                f"{group['severity']} · {group['module']} · "
                f"{group['title']} ({group['occurrences']})")
            if key == group_key(group):
                selected = i
        if self.shown_alert_groups:
            self.alert_list.setCurrentRow(selected)
            self.show_alert_details(selected)
        else:
            self.show_alert_details(-1)

    def show_alert_details(self, row):
        valid = 0 <= row < len(self.shown_alert_groups)
        self.alert_review_button.setEnabled(valid)
        if not valid:
            self.alert_detail.setPlainText("No hay alertas pendientes seleccionadas.")
            return
        group = self.shown_alert_groups[row]
        reason, action = explain(group)
        seen = datetime.fromtimestamp(group["last_seen"]).strftime("%d/%m/%Y %H:%M:%S")
        self.alert_detail.setPlainText(
            f"Prioridad: {group['severity']}\n"
            f"Última detección: {seen}\n"
            f"Eventos agrupados: {group['occurrences']}\n\n"
            f"¿Qué significa?\n{reason}\n\n"
            f"¿Qué puedes hacer?\n{action}\n\n"
            f"Detalles técnicos:\n{group['details']}"
        )

    def review_alert(self):
        row = self.alert_list.currentRow()
        if 0 <= row < len(self.shown_alert_groups):
            self.event_store.mark_alert_group_reviewed(self.shown_alert_groups[row])
            self.reload_alert_dialog()
            self.refresh_alerts()

    def closeEvent(self, event):
        super().closeEvent(event)
        if event.isAccepted():
            self.alert_timer.stop()
            self.alert_tray.hide()
