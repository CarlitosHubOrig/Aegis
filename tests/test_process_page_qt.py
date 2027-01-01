"""Regresión visual de construcción de Procesos usando Qt real en Windows."""
import importlib.util
import sys
import unittest

@unittest.skipUnless(sys.platform == "win32" and importlib.util.find_spec("PySide6") is not None,
                     "Requiere Windows con PySide6 y las dependencias de Aegis")
class ProcessPageQtTests(unittest.TestCase):
    def test_build_process_page_and_technical_columns(self):
        from PySide6.QtWidgets import QApplication, QMainWindow, QLabel, QPushButton
        from ui.aegis_window import AegisWindow

        app = QApplication.instance() or QApplication([])
        class PageHarness(AegisWindow):
            def __init__(self):
                # Solo construye la página, sin activar monitores de seguridad.
                QMainWindow.__init__(self)

        harness = PageHarness()
        page = harness.create_process_page()
        harness.setCentralWidget(page)
        try:
            labels = [label.text() for label in page.findChildren(QLabel)]
            buttons = [button.text() for button in page.findChildren(QPushButton)]
            self.assertIn("Verificación automática:", labels)
            self.assertIn("Verificar seleccionado", buttons)
            self.assertIn("Copiar SHA-256", buttons)
            self.assertEqual(harness.verification_mode.count(), 3)
            for column in (4, 5, 7):
                self.assertTrue(harness.table.isColumnHidden(column))
            harness.toggle_process_columns(True)
            for column in (4, 5, 7):
                self.assertFalse(harness.table.isColumnHidden(column))
        finally:
            # No llamar closeEvent: este objeto nunca inició los monitores.
            harness.deleteLater()
            app.processEvents()


    def test_top_tabs_navigate_to_stable_page_indices(self):
        from PySide6.QtWidgets import QApplication, QMainWindow, QStackedWidget, QWidget
        from ui.aegis_window import AegisWindow
        from core.presentation import NAV_TABS, PAGE_TAB

        app = QApplication.instance() or QApplication([])
        class NavigationHarness(AegisWindow):
            def __init__(self):
                QMainWindow.__init__(self)

        harness = NavigationHarness()
        harness.pages = QStackedWidget(harness)
        for _ in NAV_TABS:
            harness.pages.addWidget(QWidget())
        harness.tabs = harness.create_tabs(harness)
        harness.tabs.currentChanged.connect(harness.select_tab)
        harness.pages.currentChanged.connect(harness.sync_navigation)
        harness.sync_navigation(0)
        try:
            self.assertEqual(harness.tabs.count(), 29)
            for position, (page, title) in enumerate(NAV_TABS):
                self.assertEqual(harness.tabs.tabText(position), title)
                harness.tabs.setCurrentIndex(position)
                self.assertEqual(harness.pages.currentIndex(), page)
            for page, _ in NAV_TABS:
                harness.navigate_to(page)
                self.assertEqual(harness.tabs.currentIndex(), PAGE_TAB[page])
                self.assertEqual(harness.tabs.tabData(harness.tabs.currentIndex()), page)
        finally:
            harness.deleteLater()
            app.processEvents()

    def test_diagnostic_page_updates_and_opens_selected_monitor(self):
        from PySide6.QtWidgets import QApplication, QWidget, QLabel
        from core.health import HealthTracker, ERROR, SPECS
        from ui.diagnostic_page import DiagnosticPage
        app = QApplication.instance() or QApplication([])
        class Owner(QWidget):
            def __init__(self):
                super().__init__()
                self.health = HealthTracker()
                self.destination = None
            def create_title(self, text):
                return QLabel(text)
            def navigate_to(self, index):
                self.destination = index

        owner = Owner()
        page = DiagnosticPage(owner)
        owner.health.record("process", ERROR, "Prueba de estado")
        page.update_view()
        self.assertEqual(page.table.rowCount(), len(SPECS))
        self.assertEqual(page.table.item(0, 1).text(), ERROR)
        page.table.setCurrentCell(0, 0)
        self.assertIn("Prueba de estado", page.detail.toPlainText())
        page.open_module.click()
        self.assertEqual(owner.destination, 1)
        owner.deleteLater()
        app.processEvents()
