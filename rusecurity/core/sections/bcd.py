"""Раздел BCD: вывод bcdedit (только чтение)."""

from __future__ import annotations

import subprocess
from typing import Dict, List

from .. import winapi

_output: List[str] = []
_loaded = False


def _bcdedit() -> List[str]:
    global _loaded, _output
    if _loaded:
        return _output
    _loaded = True
    try:
        completed = subprocess.run([winapi.system_tool('bcdedit.exe'),
                                    '/enum', 'all'], capture_output=True,
                                   timeout=60, creationflags=0x08000000)
    except (OSError, subprocess.SubprocessError):
        _output = []
        return _output
    if completed.returncode != 0:
        _output = []
        return _output
    text = completed.stdout.decode('cp866', errors='replace')
    _output = [line.rstrip() for line in text.splitlines()]
    return _output


def testsigning_enabled() -> bool:
    for line in _bcdedit():
        stripped = line.strip().lower()
        if stripped.startswith('testsigning') and stripped.endswith('yes'):
            return True
    return False


def settings() -> Dict[str, str]:
    """Параметры bcdedit в виде словаря (ключ в нижнем регистре)."""
    result: Dict[str, str] = {}
    for line in _bcdedit():
        parts = line.strip().split(None, 1)
        if not parts:
            continue
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ''
        result.setdefault(key, value)
    return result


def collect() -> List[str]:
    lines = _bcdedit()
    if not lines:
        return ['(Список BCD недоступен: bcdedit не ответил)']
    return lines
