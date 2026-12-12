"""Небольшие нарисованные виджеты: прогресс-бар и легенда оценок."""

from __future__ import annotations

import math
from typing import List, Tuple

from PySide6.QtCore import QRectF, QSize, Qt, QTimer
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPen
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QLabel, QProgressBar, QPushButton, QSizePolicy,
    QStyle, QStyledItemDelegate, QStyleOptionViewItem, QVBoxLayout, QWidget,
)

from .. import i18n
from . import theme

# Описание оценок: подпись и пояснение для легенды и окна справки.
ASSESSMENT_HELP: Tuple[Tuple[str, str], ...] = (
    ('Угроза',
     'Признаки вредоносной активности: вредоносное расширение, опасный домен '
     'или подозрительная команда автозапуска. Проверьте элемент и удалите его.'),
    ('Проблема безопасности',
     'Опасная или ослабленная настройка Windows, браузера или брандмауэра. '
     'Система работает, но защита снижена; исправление возвращает '
     'безопасное значение.'),
    ('Мусор',
     'Остаточная запись: ссылается на удалённый файл, задачу или программу. '
     'Сама по себе не вредит, но засоряет систему и мешает диагностике.'),
    ('Системная проблема',
     'Сломанная служба, драйвер, ярлык или ассоциация. Может мешать работе '
     'Windows и установленных программ.'),
    ('Требует проверки',
     'Автоматическая оценка неуверенна или элемент исправляется только '
     'вручную. Решение принимает пользователь.'),
)


def _smooth(value: float) -> float:
    """Плавное ускорение и торможение на краях цикла."""
    return value * value * (3.0 - 2.0 * value)


class GlowProgressBar(QProgressBar):
    """Полоса загрузки со светящимся бегущим градиентом.

    Штатный QProgressBar рисует плоский прямоугольник. Здесь трек, свечение и
    градиент рисуются вручную, а фаза анимации двигается таймером. Работает и
    как «бесконечная» полоса (range 0,0), и как обычная с процентом.
    """

    def __init__(self, height: int = 12, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName('Glow')
        self.setTextVisible(False)
        self.setFixedHeight(height)
        self.setSizePolicy(QSizePolicy.Policy.Expanding,
                           QSizePolicy.Policy.Fixed)
        self._phase = 0.0
        self._timer = QTimer(self)
        self._timer.setInterval(16)
        self._timer.timeout.connect(self._advance)

    def showEvent(self, event) -> None:  # noqa: N802 - имя из Qt
        super().showEvent(event)
        if not self._timer.isActive():
            self._timer.start()

    def hideEvent(self, event) -> None:  # noqa: N802 - имя из Qt
        self._timer.stop()
        super().hideEvent(event)

    def _advance(self) -> None:
        self._phase = (self._phase + 0.011) % 1.0
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802 - имя из Qt
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = QRectF(self.rect()).adjusted(1.0, 1.0, -1.0, -1.0)
        if rect.width() <= 2 or rect.height() <= 2:
            return
        radius = rect.height() / 2.0

        # Трек: глубокая подложка и светлая кромка сверху — полоса «утоплена».
        painter.setPen(QPen(QColor('#1B2434'), 1.0))
        painter.setBrush(QColor('#0A101C'))
        painter.drawRoundedRect(rect, radius, radius)
        painter.setPen(QPen(QColor(255, 255, 255, 16), 1.0))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(rect.adjusted(1.0, 1.0, -1.0, -1.0),
                                radius - 1.0, radius - 1.0)

        span = self.maximum() - self.minimum()
        if span > 0 and self.value() > self.minimum():
            fraction = (self.value() - self.minimum()) / span
            width = max(rect.height(), rect.width() * fraction)
            fill = QRectF(rect.left(), rect.top(), width, rect.height())
        else:
            segment = max(rect.height() * 2.4, rect.width() * 0.42)
            travel = rect.width() + segment
            offset = travel * _smooth(self._phase)
            fill = QRectF(rect.left() - segment + offset, rect.top(),
                          segment, rect.height())

        self._draw_base(painter, rect, radius)
        self._draw_glow(painter, fill, radius)
        self._draw_fill(painter, fill, radius,
                        faded=fill.left() < rect.left() - 0.5)
        self._draw_head(painter, fill, radius)
        self._draw_shine(painter, fill, rect, radius)
        painter.end()

    def _draw_head(self, painter: QPainter, fill: QRectF,
                   radius: float) -> None:
        """Яркая точка на переднем крае — полоса «едет» заметнее."""
        if self.maximum() > self.minimum():
            return
        center = QRectF(fill.right() - radius * 1.6, fill.top(),
                        radius * 2.0, fill.height())
        light = QLinearGradient(center.left(), 0.0, center.right(), 0.0)
        light.setColorAt(0.0, QColor(255, 255, 255, 0))
        light.setColorAt(0.55, QColor(255, 255, 255, 190))
        light.setColorAt(1.0, QColor(255, 255, 255, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(light)
        painter.drawRoundedRect(center, radius, radius)

    def _draw_base(self, painter: QPainter, rect: QRectF,
                   radius: float) -> None:
        """Мягкая цветная подложка: полоса выглядит живой и между пробегами."""
        glow = QLinearGradient(rect.left(), 0.0, rect.right(), 0.0)
        glow.setColorAt(0.0, QColor(76, 141, 255, 58))
        glow.setColorAt(0.5, QColor(139, 92, 246, 64))
        glow.setColorAt(1.0, QColor(76, 141, 255, 46))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(glow)
        painter.drawRoundedRect(rect.adjusted(1.5, 1.5, -1.5, -1.5),
                                radius - 1.0, radius - 1.0)

    def _draw_glow(self, painter: QPainter, fill: QRectF,
                   radius: float) -> None:
        """Мягкий ореол вокруг заливки, пульсирующий по фазе."""
        pulse = 0.55 + 0.45 * math.sin(self._phase * math.tau)
        for spread, alpha in ((5.0, 26), (3.0, 44), (1.5, 70)):
            color = QColor(theme.ACCENT)
            color.setAlpha(int(alpha * (0.6 + 0.4 * pulse)))
            painter.setPen(QPen(color, spread))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(
                fill.adjusted(-0.5, -0.5, 0.5, 0.5),
                radius + spread / 2.0, radius + spread / 2.0)

    def _draw_fill(self, painter: QPainter, fill: QRectF, radius: float,
                   faded: bool = False) -> None:
        gradient = QLinearGradient(fill.left(), 0.0, fill.right(), 0.0)
        gradient.setColorAt(0.0, QColor(61, 123, 234, 40) if faded
                            else QColor('#3D7BEA'))
        gradient.setColorAt(0.45, QColor('#6FA6FF'))
        gradient.setColorAt(0.72, QColor('#A78BFA'))
        gradient.setColorAt(1.0, QColor(139, 92, 246, 40) if faded
                            else QColor(theme.ACCENT_VIOLET))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(gradient)
        painter.drawRoundedRect(fill, radius, radius)

        # Верхний блик придаёт полосе объём.
        gloss = QLinearGradient(0.0, fill.top(), 0.0, fill.center().y())
        gloss.setColorAt(0.0, QColor(255, 255, 255, 90))
        gloss.setColorAt(1.0, QColor(255, 255, 255, 0))
        painter.setBrush(gloss)
        painter.drawRoundedRect(
            QRectF(fill.left() + 1.0, fill.top() + 1.0,
                   max(0.0, fill.width() - 2.0), fill.height() / 2.0),
            radius / 1.6, radius / 1.6)

    def _draw_shine(self, painter: QPainter, fill: QRectF, track: QRectF,
                    radius: float) -> None:
        """Узкий световой блик, пробегающий по заливке."""
        painter.save()
        clip = QRectF(fill)
        painter.setClipRect(clip)
        band = max(18.0, track.width() * 0.06)
        position = (self._phase * 1.6) % 1.0
        left = fill.left() - band + (fill.width() + band * 2) * position
        shine = QLinearGradient(left, 0.0, left + band, 0.0)
        shine.setColorAt(0.0, QColor(255, 255, 255, 0))
        shine.setColorAt(0.5, QColor(255, 255, 255, 120))
        shine.setColorAt(1.0, QColor(255, 255, 255, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(shine)
        painter.drawRect(QRectF(left, fill.top(), band, fill.height()))
        painter.restore()


class AssessmentChip(QLabel):
    """Цветная плашка класса находки."""

    def __init__(self, name: str, tinted: bool = False,
                 parent: QWidget | None = None) -> None:
        super().__init__(i18n.tr(name), parent)
        self._name = name
        background, foreground = theme.ASSESSMENT_COLORS[name]
        if tinted:
            background = self._mix(background, theme.CARD, 0.35)
        self._background = background
        self._foreground = foreground
        self.setObjectName('LegendChip')
        self._apply_style(foreground)
        self.setToolTip(i18n.tr(name))

    def _apply_style(self, foreground: str) -> None:
        background = self._background
        self.setStyleSheet(
            f'QLabel#LegendChip {{ color: {foreground};'
            f' border: 1px solid {self._lighten(background)};'
            f' background: qlineargradient(x1:0, y1:0, x2:0, y2:1,'
            f' stop:0 {self._lighten(background, 130)}, stop:1 {background}); }}')

    @property
    def assessment(self) -> str:
        return self._name

    def set_count(self, count: int) -> None:
        """Показать число находок; нулевой класс остаётся приглушённым."""
        label = i18n.tr(self._name)
        self.setText(f'{label} · {count}' if count else label)
        foreground = self._foreground if count else self._mix(
            self._foreground, self._background, 0.4)
        self._apply_style(foreground)

    @staticmethod
    def _mix(color: str, base: str, amount: float) -> str:
        first, second = QColor(color), QColor(base)
        return QColor(
            int(first.red() * amount + second.red() * (1 - amount)),
            int(first.green() * amount + second.green() * (1 - amount)),
            int(first.blue() * amount + second.blue() * (1 - amount)),
        ).name()

    @staticmethod
    def _lighten(color: str, factor: int = 150) -> str:
        value = QColor(color)
        return value.lighter(factor).name()


class AssessmentDelegate(QStyledItemDelegate):
    """Рисует в колонке «Оценка» объёмную плашку вместо плоской заливки ячейки."""

    ROLE = Qt.ItemDataRole.UserRole

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index) -> None:
        name = index.data(self.ROLE)
        if name not in theme.ASSESSMENT_COLORS:
            super().paint(painter, option, index)
            return
        background, foreground = theme.ASSESSMENT_COLORS[name]
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        cell = QRectF(option.rect)
        height = min(26.0, max(0.0, cell.height() - 8.0))
        rect = QRectF(cell.left() + 7.0, cell.center().y() - height / 2.0,
                      max(0.0, cell.width() - 14.0), height)
        if rect.width() <= 2 or rect.height() <= 4:
            painter.restore()
            return
        radius = min(9.0, rect.height() / 2.0)
        top = QColor(background).lighter(132)
        gradient = QLinearGradient(rect.topLeft(), rect.bottomLeft())
        gradient.setColorAt(0.0, top)
        gradient.setColorAt(1.0, QColor(background))
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        painter.setPen(QPen(QColor(top).lighter(115 if selected else 100), 1.0))
        painter.setBrush(gradient)
        painter.drawRoundedRect(rect, radius, radius)

        # Блик сверху и тень снизу: плашка читается как выпуклая кнопка.
        painter.setPen(Qt.PenStyle.NoPen)
        gloss = QLinearGradient(0.0, rect.top(), 0.0, rect.center().y())
        gloss.setColorAt(0.0, QColor(255, 255, 255, 80))
        gloss.setColorAt(1.0, QColor(255, 255, 255, 0))
        painter.setBrush(gloss)
        painter.drawRoundedRect(
            QRectF(rect.left() + 1.0, rect.top() + 1.0,
                   max(0.0, rect.width() - 2.0), rect.height() / 2.0),
            radius / 1.6, radius / 1.6)

        font = option.font
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(QColor(foreground))
        painter.drawText(option.rect, Qt.AlignmentFlag.AlignCenter,
                         i18n.tr(name))
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index) -> QSize:
        hint = super().sizeHint(option, index)
        hint.setHeight(max(hint.height(), 32))
        name = index.data(self.ROLE)
        if name in theme.ASSESSMENT_COLORS:
            width = option.fontMetrics.horizontalAdvance(i18n.tr(name)) + 30
            hint.setWidth(max(hint.width(), width))
        return hint


class AssessmentHelpDialog(QDialog):
    """Пояснение всех классов находок."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(i18n.tr('Что означают оценки'))
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 20)
        layout.setSpacing(14)

        title = QLabel(i18n.tr('Оценки находок'))
        title.setObjectName('PageTitle')
        title.setWordWrap(True)
        layout.addWidget(title)
        subtitle = QLabel(i18n.tr(
            'Оценка показывает, чем является найденный элемент: угрозой, '
            'небезопасной настройкой, остаточной записью или сбоем системы. '
            'Кнопка «Рекомендовано» отмечает только те элементы, которые '
            'безопасно исправить автоматически.'))
        subtitle.setObjectName('Muted')
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        for name, description in ASSESSMENT_HELP:
            row = QHBoxLayout()
            row.setSpacing(12)
            chip = AssessmentChip(name)
            chip.setAlignment(Qt.AlignmentFlag.AlignCenter)
            chip.setFixedWidth(168)
            row.addWidget(chip, 0, Qt.AlignmentFlag.AlignTop)
            text = QLabel(i18n.tr(description))
            text.setWordWrap(True)
            row.addWidget(text, 1)
            layout.addLayout(row)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        close = QPushButton(i18n.tr('Понятно'))
        close.setObjectName('Primary')
        close.clicked.connect(self.accept)
        buttons.addWidget(close)
        layout.addLayout(buttons)


class AssessmentLegend(QWidget):
    """Строка-легенда над таблицей: плашки классов и ссылка на справку."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(10)
        title = QLabel(i18n.tr('Оценка находок:'))
        title.setObjectName('LegendTitle')
        top.addWidget(title)
        top.addStretch(1)
        self._more = QPushButton(i18n.tr('Что означают оценки?'))
        self._more.setObjectName('Link')
        self._more.setCursor(Qt.CursorShape.PointingHandCursor)
        self._more.clicked.connect(self.show_help)
        top.addWidget(self._more)
        outer.addLayout(top)

        chips: List[QLabel] = []
        row = QHBoxLayout()
        row.setSpacing(6)
        for name, _ in ASSESSMENT_HELP:
            chip = AssessmentChip(name, tinted=True)
            chip.setToolTip(i18n.tr(
                '{name}: {meaning}', name=i18n.tr(name),
                meaning=i18n.tr(dict(ASSESSMENT_HELP)[name])))
            chips.append(chip)
            row.addWidget(chip)
        row.addStretch(1)
        outer.addLayout(row)
        self._chips = chips

    def set_counts(self, counts: dict) -> None:
        """Сводка по классам: пользователь сразу видит распределение."""
        for chip in self._chips:
            chip.set_count(int(counts.get(chip.assessment, 0)))

    def show_help(self) -> None:
        AssessmentHelpDialog(self).exec()
