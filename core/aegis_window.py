"""Identidad Aegis y panel de mando original, basado en datos existentes."""
from datetime import datetime
import math
from PySide6.QtCore import Qt, QTimer, QRectF, QPointF
from PySide6.QtGui import QPainter, QPen, QColor, QFont, QPainterPath
from PySide6.QtWidgets import QFrame, QLabel, QHBoxLayout, QVBoxLayout, QPushButton, QWidget
from ui.alert_window import AlertWindow
from ui.assistant_page import AssistantPage

CYAN = "#56d9f4"
MUTED = "#7895ab"

class TelemetryCore(QWidget):
    """Dos arcos con los porcentajes reales de CPU y memoria; no es un índice de seguridad."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("telemetryCore")
        self.setMinimumSize(220, 205)
        self.setMaximumWidth(285)
        self.cpu = self.ram = None

    def update_values(self, cpu, ram):
        try:
            cpu, ram = (float(x.strip().rstrip("%")) for x in (cpu, ram))
            self.cpu, self.ram = max(0., min(100., cpu)), max(0., min(100., ram))
        except (ValueError, TypeError):
            self.cpu = self.ram = None
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        size = min(self.width(), self.height())
        p.translate(self.width()/2, self.height()/2)
        p.scale(size/218, size/218)
        for radius, length, color in ((102, 5, "#284c61"), (97, 2, "#1b364b")):
            p.setPen(QPen(QColor(color), 1))
            for i in range(60):
                a = 2*math.pi*i/60
                p.drawLine(QPointF(math.cos(a)*radius, math.sin(a)*radius),
                           QPointF(math.cos(a)*(radius-length), math.sin(a)*(radius-length)))
        for radius, value, color in ((86, self.cpu, CYAN), (73, self.ram, "#648cff")):
            rect = QRectF(-radius, -radius, 2*radius, 2*radius)
            p.setPen(QPen(QColor("#203747"), 6))
            p.drawArc(rect, 225*16, -270*16)
            if value is not None:
                p.setPen(QPen(QColor(color), 6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                p.drawArc(rect, 225*16, int(-270*16*value/100))
        p.setPen(QPen(QColor("#264b60"), 1))
        p.drawEllipse(QRectF(-60,-60,120,120))
        p.setPen(QColor(CYAN))
        p.setFont(QFont("Bahnschrift", 23, QFont.Weight.DemiBold))
        p.drawText(QRectF(-65,-42,130,38), Qt.AlignmentFlag.AlignCenter, "AEGIS")
        p.setFont(QFont("Segoe UI", 10))
        p.setPen(QColor("#a9bdcc"))
        p.drawText(QRectF(-70,-5,140,24), Qt.AlignmentFlag.AlignCenter, "RECURSOS")
        p.setFont(QFont("Segoe UI", 10, QFont.Weight.DemiBold))
        p.setPen(QColor(CYAN))
        p.drawText(QRectF(-90,55,85,22), Qt.AlignmentFlag.AlignCenter,
                   f"CPU {self.cpu:.0f}%" if self.cpu is not None else "CPU —")
        p.setPen(QColor("#8ba6ff"))
        p.drawText(QRectF(5,55,85,22), Qt.AlignmentFlag.AlignCenter,
                   f"RAM {self.ram:.0f}%" if self.ram is not None else "RAM —")
        p.end()

class AegisWindow(AlertWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Aegis · Centro de seguridad")
        self.resize(1320, 820)
        self.hud_timer = QTimer(self)
        self.hud_timer.timeout.connect(self.refresh_hud)
        self.hud_timer.start(1000)
        self.refresh_hud()

    def create_placeholder(self, name):
        if name == "Asistente":
            self.assistant_page = AssistantPage(self)
            return self.assistant_page
        return super().create_placeholder(name)

    def create_home(self):
        scroll = super().create_home()
        layout = scroll.widget().layout()
        layout.setContentsMargins(22, 18, 22, 22)
        layout.setSpacing(10)
        # Los dos primeros widgets eran el título y subtítulo de la versión anterior.
        for _ in range(2):
            item = layout.takeAt(0)
            if item and item.widget():
                item.widget().deleteLater()
        # Mantener los widgets vivos, incluidas las métricas que actualizan otros módulos.
        metric_layout = layout.takeAt(3)
        if metric_layout and metric_layout.layout():
            metrics = metric_layout.layout()
            metrics.setParent(None)
            layout.insertLayout(0, metrics)
        elif metric_layout:
            layout.insertItem(3, metric_layout)
        header = QHBoxLayout()
        title = self.create_title("Centro de operaciones")
        header.addWidget(title)
        header.addStretch()
        self.hud_clock = QLabel("—")
        self.hud_clock.setStyleSheet("color: #89a6b9; font-family: Bahnschrift; font-size: 14px;")
        header.addWidget(self.hud_clock)
        layout.insertLayout(0, header)

        hero = QFrame()
        hero.setObjectName("hud")
        row = QHBoxLayout(hero)
        row.setContentsMargins(12, 9, 20, 9)
        row.setSpacing(18)
        self.telemetry_core = TelemetryCore(hero)
        row.addWidget(self.telemetry_core, 0)
        status = QVBoxLayout()
        heading = QLabel("ESTADO DEL EQUIPO")
        heading.setStyleSheet("color: #80a8bd; font-size: 12px; font-weight: bold; letter-spacing: 1px;")
        status.addWidget(heading)
        self.hud_status = QLabel("Comprobando protección…")
        self.hud_status.setWordWrap(True)
        self.hud_status.setStyleSheet("color: #d9ebf8; font-size: 23px; font-weight: bold;")
        status.addWidget(self.hud_status)
        self.hud_alerts = QLabel("Avisos: consultando…")
        self.hud_alerts.setWordWrap(True)
        status.addWidget(self.hud_alerts)
        self.hud_net = QLabel("Red: consultando…")
        self.hud_net.setWordWrap(True)
        status.addWidget(self.hud_net)
        hint = QLabel("La ausencia de avisos no garantiza que el equipo esté libre de amenazas.")
        hint.setWordWrap(True)
        hint.setStyleSheet("color: #7895ab;")
        status.addWidget(hint)
        actions = QHBoxLayout()
        alert = QPushButton("Alertas")
        alert.clicked.connect(self.open_alerts)
        actions.addWidget(alert)
        self.hud_scan = QPushButton("Analizar PC")
        self.hud_scan.setObjectName("primary")
        self.hud_scan.clicked.connect(self.start_quick_scan)
        actions.addWidget(self.hud_scan)
        ask = QPushButton("Asistente")
        ask.clicked.connect(lambda: self.navigate_to(self.menu.index("Asistente")))
        actions.addWidget(ask)
        status.addLayout(actions)
        row.addLayout(status, 1)
        layout.insertWidget(1, hero)
        return scroll

    def refresh_hud(self):
        self.hud_clock.setText(datetime.now().strftime("%d/%m/%Y  %H:%M:%S"))
        self.telemetry_core.update_values(self.cpu_label.text(), self.ram_label.text())
        self.hud_status.setText(self.protection_summary.text())
        state = self.protection_summary.styleSheet()
        color = "#fbbf64" if "#f59e0b" in state else "#72e4b1" if "#22c55e" in state else "#d9ebf8"
        self.hud_status.setStyleSheet(f"color: {color}; font-size: 22px; font-weight: bold;")
        self.hud_alerts.setText(self.alert_summary.text())
        self.hud_net.setText(self.home_download.text() + "    |    " + self.home_upload.text())
        self.hud_scan.setEnabled(self.scan_button.isEnabled())
        self.hud_scan.setToolTip(self.scan_status.text())

    def closeEvent(self, event):
        super().closeEvent(event)
        if event.isAccepted():
            self.hud_timer.stop()
            self.assistant_page.shutdown()
