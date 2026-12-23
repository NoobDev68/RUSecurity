"""Диалог состава архива для поддержки: предупреждение о персональных данных."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox, QDialog, QDialogButtonBox, QLabel, QVBoxLayout,
)

from .. import i18n


class SupportArchiveDialog(QDialog):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(i18n.tr('Архив для поддержки'))
        self.resize(620, 300)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(10)
        title = QLabel(i18n.tr('Что попадёт в архив?'))
        title.setObjectName('SectionTitle')
        layout.addWidget(title)
        warning = QLabel(i18n.tr(
            'Сырые отчёты и журналы содержат имя пользователя, имя компьютера, '
            'пути, список установленных программ и другие данные системы. '
            'Передавайте архив только доверенным лицам.'))
        warning.setWordWrap(True)
        layout.addWidget(warning)
        self._reports = QCheckBox(i18n.tr(
            'Сырые отчёты: основной, дополнительный и deep-находки'))
        self._reports.setChecked(True)
        self._logs = QCheckBox(i18n.tr(
            'Журналы: журнал приложения, исправлений и fixlist'))
        self._logs.setChecked(True)
        layout.addWidget(self._reports)
        layout.addWidget(self._logs)
        note = QLabel(i18n.tr(
            'Сводка проверки включается всегда. Манифест последнего бэкапа '
            'содержит только пути и типы объектов, без содержимого карантина.'))
        note.setObjectName('Muted')
        note.setWordWrap(True)
        layout.addWidget(note)
        buttons = QDialogButtonBox()
        buttons.addButton(i18n.tr('Сохранить архив'),
                          QDialogButtonBox.ButtonRole.AcceptRole)
        buttons.addButton(i18n.tr('Отмена'),
                          QDialogButtonBox.ButtonRole.RejectRole)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def include_reports(self) -> bool:
        return self._reports.isChecked()

    def include_logs(self) -> bool:
        return self._logs.isChecked()
