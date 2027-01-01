import sys
import ctypes
import os
from PySide6.QtWidgets import QApplication, QMessageBox
from PySide6.QtGui import QFont
from core.single_instance import InstanceLock
from core.version import APP_ID, PUBLISHER, VERSION_LABEL
from ui.brand import aegis_icon

def main():
    # Identidad visible en la barra de tareas de Windows, independiente de Python.
    if os.name == "nt":
        try:
            set_id = ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID
            set_id.argtypes = [ctypes.c_wchar_p]
            set_id.restype = ctypes.c_long
            set_id(APP_ID)
        except (AttributeError, OSError):
            pass
    app = QApplication(sys.argv)
    app.setApplicationName("Aegis")
    app.setOrganizationName(PUBLISHER)
    app.setApplicationVersion(VERSION_LABEL)
    app.setWindowIcon(aegis_icon())
    lock = InstanceLock()
    if not lock.acquired:
        QMessageBox.information(None, "Aegis", "Aegis ya está abierto o se está instalando/desinstalando. Revisa la bandeja del sistema.")
        return
    try:
        app.setStyle("Fusion")
        app.setFont(QFont("Segoe UI", 9))
        # Se pide aceptación antes de importar/construir los monitores.
        from ui.terms_dialog import confirm_terms
        app.setQuitOnLastWindowClosed(False)
        if not confirm_terms():
            return
        from ui.aegis_window import AegisWindow
        window = AegisWindow()
        app.setQuitOnLastWindowClosed(True)
        screen = window.screen()
        if screen:
            available = screen.availableGeometry()
            window.resize(min(max(1100, window.tabs.sizeHint().width() + 24), available.width()),
                          min(560, available.height()))
            window.move(available.center() - window.rect().center())
        window.show()
        result = app.exec()
    finally:
        lock.close()
    sys.exit(result)

if __name__ == "__main__":
    main()
