"""Marca gráfica original de Aegis, sin recursos externos."""
from PySide6.QtCore import Qt, QPointF
from PySide6.QtGui import QIcon, QPixmap, QPainter, QPen, QColor, QPainterPath

def aegis_icon():
    icon = QIcon()
    for size in (16, 32, 48, 64, 128):
        pix = QPixmap(size, size)
        pix.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.scale(size/100, size/100)
        shield = QPainterPath()
        shield.moveTo(50, 4)
        shield.lineTo(91, 25)
        shield.lineTo(82, 68)
        shield.lineTo(50, 96)
        shield.lineTo(18, 68)
        shield.lineTo(9, 25)
        shield.closeSubpath()
        painter.setPen(QPen(QColor("#56d9f4"), 5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.setBrush(QColor("#0e2230"))
        painter.drawPath(shield)
        painter.setPen(QPen(QColor("#a5efff"), 7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawLine(QPointF(29,70), QPointF(50,28))
        painter.drawLine(QPointF(50,28), QPointF(71,70))
        painter.drawLine(QPointF(38,54), QPointF(62,54))
        painter.end()
        icon.addPixmap(pix)
    return icon
