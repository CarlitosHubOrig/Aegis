"""Marca de Aegis proporcionada por CarlitosOrig."""
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon, QPixmap

ASSETS = Path(__file__).resolve().parents[1] / "assets"

def aegis_icon():
    return QIcon(str(ASSETS / "aegis.ico"))

def blank_window_icon():
    """Sin logotipo visible en la barra de título; la bandeja usa su propio icono."""
    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128):
        pixmap = QPixmap(size, size)
        pixmap.fill(Qt.GlobalColor.transparent)
        icon.addPixmap(pixmap)
    return icon
