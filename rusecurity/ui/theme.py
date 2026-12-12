"""Тёмная тема и оформление интерфейса."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import (QColor, QFont, QPainter, QPainterPath, QPalette,
                           QPen, QPixmap)
from PySide6.QtWidgets import QApplication

from ..config import APP_DIR

_CHECK_ICON = '__CHECK_ICON__'


def _check_icon_path() -> str:
    """Нарисовать галочку один раз и вернуть путь для QSS."""
    folder = APP_DIR / '.ui'
    path = folder / 'check.png'
    if path.is_file():
        return path.as_posix()
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError:
        return ''
    pixmap = QPixmap(18, 18)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor('#04101F'))
    pen.setWidthF(2.4)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    check = QPainterPath()
    check.moveTo(4.0, 9.3)
    check.lineTo(7.4, 12.7)
    check.lineTo(14.2, 5.4)
    painter.drawPath(check)
    painter.end()
    try:
        pixmap.save(str(path))
        return path.as_posix()
    except RuntimeError:
        return ''

ACCENT = '#4C8DFF'
ACCENT_HOVER = '#6FA6FF'
ACCENT_VIOLET = '#8B5CF6'
OK = '#22C55E'
WARN = '#F59E0B'
MUTED = '#94A2BC'
BG = '#0A0E15'
BG_DEEP = '#070A10'
CARD = '#151C29'
CARD_ALT = '#1E2637'
BORDER = '#2E3A52'
BORDER_SOFT = '#222C3F'
TEXT = '#EDF1F8'

# Оценка находки → (фон, текст). Цвета насыщенные: плашка читается с первого
# взгляда, а подпись остаётся видимой и без цвета.
ASSESSMENT_COLORS = {
    'Угроза': ('#E11D48', '#FFFFFF'),
    'Проблема безопасности': ('#D97706', '#FFFFFF'),
    'Мусор': ('#475569', '#FFFFFF'),
    'Системная проблема': ('#7C3AED', '#FFFFFF'),
    'Требует проверки': ('#0284C7', '#FFFFFF'),
}

STYLE = f"""
QWidget {{
    color: {TEXT};
    font-family: 'Segoe UI', 'Inter', sans-serif;
    font-size: 14px;
}}
QMainWindow, QDialog {{
    background: qradialgradient(cx:0.22, cy:0.0, radius:1.25,
        fx:0.22, fy:0.0,
        stop:0 #17253D, stop:0.42 {BG}, stop:1 {BG_DEEP});
}}
QStackedWidget {{ background: transparent; }}
QFrame#Card {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #1E2940, stop:1 #111725);
    border: 1px solid {BORDER};
    border-top: 1px solid #41537A;
    border-radius: 16px;
}}
QFrame#CardAlt {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #1A2231, stop:1 #141A26);
    border: 1px solid {BORDER_SOFT};
    border-radius: 14px;
}}
QLabel#PageTitle {{ font-size: 26px; font-weight: 600; }}
QLabel#PageSubtitle {{ color: {MUTED}; font-size: 14px; }}
QLabel#SectionTitle {{ font-size: 16px; font-weight: 600; }}
QLabel#Muted {{ color: {MUTED}; }}
QLabel#Metric {{ font-size: 30px; font-weight: 700; color: {ACCENT}; }}
QLabel#MetricCaption {{ color: {MUTED}; font-size: 12px; }}
QLabel#Path {{ color: {MUTED}; font-family: 'Cascadia Mono', 'Consolas', monospace;
              font-size: 12px; }}
QLabel#GroupCaption {{ color: {MUTED}; font-size: 12px; font-weight: 600; }}

QFrame#Sidebar {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 #0C1220, stop:1 #080B12);
    border-right: 1px solid {BORDER};
}}
QLabel#Logo {{ font-size: 19px; font-weight: 700; color: {TEXT}; }}
QLabel#LogoSub {{ color: {MUTED}; font-size: 11px; }}

QPushButton#Nav {{
    background: transparent;
    border: none;
    border-radius: 10px;
    padding: 11px 14px;
    text-align: left;
    color: {MUTED};
    font-size: 14px;
}}
QPushButton#Nav:hover {{ background: {CARD}; color: {TEXT}; }}
QPushButton#Nav:checked {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #263A5C, stop:1 #1B2437);
    border-left: 3px solid {ACCENT};
    color: {TEXT};
    font-weight: 600;
}}

QPushButton#Primary {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 {ACCENT_HOVER}, stop:0.5 {ACCENT}, stop:1 #3B7BEA);
    border: none;
    border-bottom: 2px solid #2A5FC0;
    border-radius: 10px;
    padding: 10px 22px;
    color: #04101F;
    font-weight: 600;
}}
QPushButton#Primary:hover {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #8FBBFF, stop:0.5 {ACCENT_HOVER}, stop:1 {ACCENT});
}}
QPushButton#Primary:pressed {{
    background: #3576E6;
    border-bottom: 1px solid #2A5FC0;
    padding-top: 11px;
}}
QPushButton#Primary:disabled {{ background: {BORDER}; color: {MUTED}; }}

QPushButton#Secondary {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #1E2739, stop:1 #171E2B);
    border: 1px solid {BORDER};
    border-radius: 10px;
    padding: 10px 18px;
    color: {TEXT};
}}
QPushButton#Secondary:hover {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #26334B, stop:1 #1B2434);
    border-color: {ACCENT};
    color: #B9D3FF;
}}
QPushButton#Secondary:pressed {{ background: #141B27; }}
QPushButton#Secondary:disabled {{ color: {MUTED}; border-color: {BORDER}; }}

QPushButton#Link {{
    background: transparent;
    border: none;
    padding: 2px 4px;
    color: #8FB6FF;
    font-size: 12px;
    text-decoration: underline;
}}
QPushButton#Link:hover {{ color: #C3D8FF; }}

QPushButton#Donate {{
    background: transparent;
    border: 1px solid #2A3550;
    border-radius: 10px;
    padding: 8px 12px;
    color: #8FA6D8;
    font-size: 12px;
}}
QPushButton#Donate:hover {{ border-color: {ACCENT}; color: {ACCENT}; }}

QPushButton#Lang {{
    background: transparent;
    border: 1px solid #2A3550;
    border-radius: 8px;
    padding: 5px 0;
    color: #8FA6D8;
    font-size: 12px;
    font-weight: 600;
}}
QPushButton#Lang:hover {{ border-color: {ACCENT}; color: {ACCENT}; }}
QPushButton#Lang:checked {{
    background: {CARD_ALT};
    border-color: {ACCENT};
    color: {TEXT};
}}

QPushButton#Danger {{
    background: #E5484D;
    border: none;
    border-radius: 10px;
    padding: 11px 22px;
    color: #1A0507;
    font-weight: 600;
}}
QPushButton#Danger:hover {{ background: #F2686C; }}
QPushButton#Danger:disabled {{ background: {BORDER}; color: {MUTED}; }}

QCheckBox {{ spacing: 9px; color: {TEXT}; }}
QCheckBox::indicator {{
    width: 18px; height: 18px; border-radius: 5px;
    border: 1px solid {BORDER}; background: {CARD_ALT};
}}
QCheckBox::indicator:hover {{ border-color: {ACCENT}; }}
QCheckBox::indicator:checked {{
    background: {ACCENT}; border-color: {ACCENT};
    image: url({_CHECK_ICON});
}}
QCheckBox#Deep {{ color: #FFFFFF; font-weight: 600; }}
QCheckBox#Deep::indicator {{ border-color: #E5484D; }}
QCheckBox#Deep::indicator:hover {{ border-color: #F87171; }}
QCheckBox#Deep::indicator:checked {{
    background: #E5484D; border-color: #E5484D;
    image: url({_CHECK_ICON});
}}
QTableView::indicator {{
    width: 16px; height: 16px; border-radius: 4px;
    border: 1px solid {BORDER}; background: {CARD_ALT};
}}
QTableView::indicator:checked {{
    background: {ACCENT}; border-color: {ACCENT};
    image: url({_CHECK_ICON});
}}

QProgressBar {{
    background: #0C1220;
    border: 1px solid {BORDER_SOFT};
    border-radius: 7px;
    height: 10px;
    text-align: center;
    color: transparent;
}}
QProgressBar::chunk {{
    border-radius: 6px;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 {ACCENT}, stop:0.6 #6FA6FF, stop:1 {ACCENT_VIOLET});
}}
QProgressBar#Glow {{ background: transparent; border: none; }}

QLabel#LegendChip {{
    border-radius: 9px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 700;
}}
QLabel#LegendTitle {{
    color: {MUTED};
    font-size: 12px;
    font-weight: 600;
}}

QTableWidget {{
    background: #121826;
    alternate-background-color: #161E2E;
    border: 1px solid {BORDER};
    border-radius: 14px;
    gridline-color: transparent;
    selection-background-color: #24395C;
    selection-color: {TEXT};
}}
QHeaderView::section {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #232D42, stop:1 #1A2232);
    color: #A9B7D0;
    border: none;
    border-bottom: 1px solid {BORDER};
    border-right: 1px solid {BORDER_SOFT};
    padding: 9px 12px;
    font-size: 12px;
    font-weight: 600;
}}
QTableWidget::item {{ padding: 8px 12px; border: none; }}
QTableWidget#Results {{ font-size: 12px; }}
QTableWidget#Results::item {{ padding: 1px 6px; border: none; }}
QTableWidget#Results::item:hover {{ background: #1E293D; }}

QPlainTextEdit, QTextEdit {{
    background: #0B0E12;
    border: 1px solid {BORDER};
    border-radius: 12px;
    padding: 12px;
    font-family: 'Cascadia Mono', 'Consolas', monospace;
    font-size: 12px;
    selection-background-color: #23324A;
}}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 4px; }}
QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 5px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: {MUTED}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 4px; }}
QScrollBar::handle:horizontal {{ background: {BORDER}; border-radius: 5px; min-width: 30px; }}

QSplitter::handle {{ background: transparent; }}
QToolTip {{ background: {CARD_ALT}; color: {TEXT}; border: 1px solid {BORDER}; padding: 6px; }}
"""


def apply(app: QApplication) -> None:
    app.setStyle('Fusion')
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(BG))
    palette.setColor(QPalette.ColorRole.Base, QColor(CARD))
    palette.setColor(QPalette.ColorRole.Text, QColor(TEXT))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(TEXT))
    palette.setColor(QPalette.ColorRole.Button, QColor(CARD))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(TEXT))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(ACCENT))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor('#04101F'))
    app.setPalette(palette)
    app.setStyleSheet(STYLE.replace(_CHECK_ICON, _check_icon_path()))
    app.setFont(QFont('Segoe UI', 10))
