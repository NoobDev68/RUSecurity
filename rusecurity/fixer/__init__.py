"""Свой фиксер: разбор списка исправлений, бэкапы и выполнение."""

from .actions import Action, parse_fixlist  # noqa: F401
from .execute import (  # noqa: F401
    FixReport, Fixer, Outcome, new_backup_dir, schedule_reboot,
)
