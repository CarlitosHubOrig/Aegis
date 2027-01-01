"""Tema monocromático original de utilidad compacta: gris neutro, campos y líneas discretas."""
STYLE = """
QMainWindow, QWidget { background-color: #282828; color: #ffffff; font-family: "Segoe UI", "Arial"; font-size: 12px; }
QFrame#panel, QFrame#metric { border: 1px solid #4f4f4f; background: #282828; }
QFrame#panel QLabel, QFrame#metric QLabel { background: transparent; }
QFrame#statusStrip { border-top: 1px solid #545454; background: #282828; }
QStackedWidget#workspace { border: 1px solid #646464; background: #282828; }
QGroupBox { border: 1px solid #555555; margin-top: 9px; padding: 5px 5px 4px; font-weight: 500; }
QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; left: 8px; padding: 0 4px; color: #ffffff; }
QLabel#pageTitle { font-size: 14px; font-weight: 600; }
QLabel#sectionTitle { font-size: 12px; font-weight: 600; }
QLabel#muted { color: #ffffff; }
QLabel#readout { background: #202020; border: 1px solid #464646; padding: 3px 6px; color: #ffffff; }
QPushButton, QToolButton { background: #343434; color: #ffffff; border: 1px solid #686868; border-radius: 1px; padding: 3px 8px; min-height: 17px; }
QPushButton:hover, QToolButton:hover { background: #434343; border-color: #adadad; }
QPushButton:pressed { background: #252525; }
QPushButton:disabled, QToolButton:disabled { background: #2c2c2c; color: #ffffff; border-color: #464646; }
QPushButton#primary { background: #474747; color: #ffffff; border-color: #989898; }
QPushButton#primary:hover { background: #595959; }
QPushButton#primary:disabled { background: #2c2c2c; color: #ffffff; border-color: #464646; }
QPushButton:focus, QToolButton:focus { border-color: #cacaca; }
QTableWidget, QListWidget { background: #212121; alternate-background-color: #2d2d2d; border: 1px solid #555555; gridline-color: #3e3e3e; selection-background-color: #595959; selection-color: #ffffff; }
QTableWidget::item, QListWidget::item { padding: 2px; }
QHeaderView::section { background: #363636; color: #ffffff; border: none; border-right: 1px solid #555555; border-bottom: 1px solid #555555; padding: 4px; }
QLineEdit, QComboBox, QPlainTextEdit, QTextEdit { background: #202020; color: #ffffff; border: 1px solid #5a5a5a; border-radius: 1px; padding: 3px; selection-background-color: #595959; }
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus, QTextEdit:focus { border-color: #acacac; }
QComboBox QAbstractItemView, QMenu { background: #2d2d2d; color: #ffffff; selection-background-color: #595959; border: 1px solid #656565; }
QMenu::item { padding: 5px 24px 5px 12px; }
QMenu::item:selected { background: #595959; }
QMenu::separator { height: 1px; background: #555555; margin: 3px 5px; }
QTabWidget::pane { border: 1px solid #555555; top: -1px; }
QTabBar::tab { background: #343434; color: #ffffff; border: 1px solid #5a5a5a; padding: 4px 9px; margin-right: 2px; border-bottom: none; }
QTabBar::tab:selected { background: #282828; color: #ffffff; border-top: 2px solid #a7a7a7; padding-top: 3px; }
QTabBar::tab:hover { background: #404040; }
QTabBar#mainTabs::tab { padding: 5px 5px; min-height: 17px; }
QTabBar#mainTabs::tab:selected { padding-top: 4px; }
QScrollArea { border: none; background: #282828; }
QScrollBar:vertical { background: #252525; width: 11px; }
QScrollBar::handle:vertical { background: #696969; min-height: 25px; }
QScrollBar:horizontal { background: #252525; height: 11px; }
QScrollBar::handle:horizontal { background: #696969; min-width: 25px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0px; height: 0px; }
QToolTip { background: #343434; color: #ffffff; border: 1px solid #7b7b7b; padding: 4px; }
QCheckBox { spacing: 5px; padding: 2px; }
QProgressBar { background: #252525; border: 1px solid #555555; text-align: center; }
QProgressBar::chunk { background: #a7a7a7; }
QSplitter::handle:vertical { background: #555555; height: 4px; }
"""
