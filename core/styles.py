"""Sistema visual Aegis: fondo grafito, líneas de instrumentación y acentos cian."""
STYLE = """
QMainWindow, QWidget { background-color: #080f19; color: #d5e3ee; font-family: "Segoe UI"; font-size: 13px; }
QFrame#sidebar { background-color: #0b1521; border-right: 1px solid #234355; }
QFrame#sidebar QLabel { background: transparent; }
QFrame#metric, QFrame#panel { background-color: #0e1c29; border: 1px solid #254252; border-radius: 3px; }
QFrame#metric { border-top: 2px solid #35758a; }
QFrame#panel QLabel, QFrame#metric QLabel, QFrame#hud QLabel { background: transparent; }
QFrame#hud { background-color: #0a1927; border: 1px solid #32687c; border-left: 3px solid #56d9f4; border-radius: 4px; }
QWidget#telemetryCore { background: transparent; }
QLabel#pageTitle { font-size: 27px; font-weight: 600; color: #e3f2fa; }
QPushButton { background-color: #122837; color: #cce6f2; border: 1px solid #30576a; border-radius: 3px; padding: 9px 12px; font-weight: 500; }
QPushButton:hover { background-color: #1d4051; border-color: #56d9f4; color: #f5fcff; }
QPushButton:pressed { background-color: #18394a; }
QPushButton:disabled { color: #738a99; background-color: #101d29; border-color: #263b49; }
QPushButton#primary { color: #041722; background: #56d9f4; border-color: #56d9f4; font-weight: 700; }
QPushButton#primary:hover { background: #a2edfc; }
QPushButton#navigation { background: transparent; border: none; color: #a1bacb; padding: 9px 12px; text-align: left; border-radius: 2px; min-height: 16px; }
QPushButton#navigation:hover { background-color: #102738; color: #d8f3ff; }
QPushButton#navigation:checked { background-color: #113345; color: #7de7ff; border-left: 3px solid #56d9f4; font-weight: 600; }
QTableWidget, QListWidget { background-color: #0b1723; alternate-background-color: #10202d; border: 1px solid #284654; border-radius: 3px; gridline-color: #203747; selection-background-color: #1c465c; selection-color: #ffffff; }
QTableWidget::item, QListWidget::item { padding: 6px; }
QHeaderView::section { background-color: #112938; color: #b3d5e3; padding: 9px; border: none; border-bottom: 1px solid #315e70; font-weight: 600; }
QLineEdit, QComboBox, QPlainTextEdit { background-color: #0b1825; border: 1px solid #2d4d5f; border-radius: 3px; padding: 9px; color: #e3edf5; selection-background-color: #25596d; }
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus { border: 1px solid #56d9f4; }
QComboBox QAbstractItemView { background-color: #10202d; color: #d5e3ee; selection-background-color: #204b60; }
QTabWidget::pane { border: 1px solid #274758; top: -1px; }
QTabBar::tab { color: #91b2c5; background: #101e2c; border: 1px solid #274758; border-bottom: none; padding: 10px 19px; margin-right: 3px; }
QTabBar::tab:selected { background: #143041; color: #82e7ff; border-top: 2px solid #56d9f4; }
QTabBar::tab:hover { background: #1c3547; }
QScrollArea { border: none; background: #080f19; }
QScrollBar:vertical { background: #0a1520; width: 9px; }
QScrollBar::handle:vertical { background: #34576b; border-radius: 3px; min-height: 30px; }
QScrollBar:horizontal { background: #0a1520; height: 9px; }
QScrollBar::handle:horizontal { background: #34576b; border-radius: 3px; min-width: 30px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0px; height: 0px; }
QToolTip { background-color: #122838; color: #e9f6ff; border: 1px solid #41738a; padding: 6px; }
QCheckBox { spacing: 8px; padding: 5px; }
QCheckBox::indicator { width: 15px; height: 15px; border: 1px solid #58788b; border-radius: 2px; background: #0a1621; }
QCheckBox::indicator:checked { background: #56d9f4; border: 1px solid #a1f0ff; }
QCheckBox::indicator:disabled { border-color: #2e4554; }
QProgressBar { background: #172c38; border: 1px solid #294d60; border-radius: 2px; text-align: center; }
QProgressBar::chunk { background: #56d9f4; }
"""
