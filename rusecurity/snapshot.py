"""Снимок находок между сканированиями: что появилось и что устранено."""

from __future__ import annotations

import json
import hashlib
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Set, Tuple

NAME = 'rusecurity-last-findings.json'


def key(finding) -> str:
    """Устойчивый ключ находки: строка исправления, иначе текст."""
    text = (finding.fix or finding.text or '').strip().lower()
    return ' '.join(text.split())


def scope(options) -> str:
    """Отпечаток набора разделов сканирования."""
    if options is None:
        return ''
    data = asdict(options) if is_dataclass(options) else dict(vars(options))
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def load_scope(reports_dir: Path) -> str:
    try:
        data = json.loads((Path(reports_dir) / NAME).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return ''
    return str(data.get('scope') or '') if isinstance(data, dict) else ''


def available(reports_dir: Path, scope_hash: Optional[str] = None) -> bool:
    """Есть ли снимок прошлого сканирования."""
    if not (Path(reports_dir) / NAME).is_file():
        return False
    if scope_hash is None:
        return True
    return load_scope(reports_dir) == scope_hash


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


def save(reports_dir: Path, findings: Iterable, options=None) -> None:
    path = Path(reports_dir) / NAME
    items = sorted({key(finding) for finding in findings})
    try:
        payload = {'items': items}
        if options is not None:
            payload['scope'] = scope(options)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                        encoding='utf-8')
    except OSError:
        return


def diff(previous: Set[str], findings: Iterable) -> Tuple[List, int]:
    """(новые находки, сколько прежних больше не найдено)."""
    current = list(findings)
    current_keys = {key(finding) for finding in current}
    new_items = [finding for finding in current if key(finding) not in previous]
    vanished = len(previous - current_keys)
    return new_items, vanished
