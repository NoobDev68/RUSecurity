"""Снимок находок между сканированиями: что появилось и что устранено."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, List, Set, Tuple

NAME = 'rusecurity-last-findings.json'


def key(finding) -> str:
    """Устойчивый ключ находки: строка исправления, иначе текст."""
    text = (finding.fix or finding.text or '').strip().lower()
    return ' '.join(text.split())


def available(reports_dir: Path) -> bool:
    """Есть ли снимок прошлого сканирования."""
    return (Path(reports_dir) / NAME).is_file()


def load(reports_dir: Path) -> Set[str]:
    path = Path(reports_dir) / NAME
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return set()
    items = data.get('items') if isinstance(data, dict) else data
    if not isinstance(items, list):
        return set()
    return {item for item in items if isinstance(item, str)}


def save(reports_dir: Path, findings: Iterable) -> None:
    path = Path(reports_dir) / NAME
    items = sorted({key(finding) for finding in findings})
    try:
        path.write_text(json.dumps({'items': items}, ensure_ascii=False,
                                   indent=2), encoding='utf-8')
    except OSError:
        return


def diff(previous: Set[str], findings: Iterable) -> Tuple[List, int]:
    """(новые находки, сколько прежних больше не найдено)."""
    current = list(findings)
    current_keys = {key(finding) for finding in current}
    new_items = [finding for finding in current if key(finding) not in previous]
    vanished = len(previous - current_keys)
    return new_items, vanished
