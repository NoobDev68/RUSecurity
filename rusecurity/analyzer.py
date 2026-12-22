"""Анализ отчётов и генерация fixlist поверх движка GenFix."""

from __future__ import annotations

import logging
import re
from contextlib import redirect_stdout
from dataclasses import dataclass, field
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Optional

import GenFix
from report_parser import is_boilerplate_action

from . import deep, names
from .fixer import actions as act

if TYPE_CHECKING:
    from .core.scanner import ScanOptions

# Категории fixlist (комментарии GenFix) → подписи для интерфейса
_SECTION_LABELS: Dict[str, str] = {
    'Group Policy / Policies': 'Политики',
    'Registry (HKLM)': 'Реестр',
    'Registry (HKU)': 'Реестр',
    'Custom CLSID / Shell Extensions': 'Расширения оболочки',
    'Chrome': 'Браузеры',
    'Edge': 'Браузеры',
    'Firefox': 'Браузеры',
    'Opera': 'Браузеры',
    'Security Center': 'Центр безопасности',
    'MSCONFIG': 'Автозагрузка',
    'Scheduled Tasks': 'Задачи',
    'Scheduled Tasks (эвристика)': 'Задачи',
    'Services / Drivers': 'Службы и драйверы',
    'Services / Drivers (эвристика)': 'Службы и драйверы',
    'Alternate Data Streams': 'Потоки NTFS',
    'Firewall Rules': 'Брандмауэр',
    'Shortcuts': 'Ярлыки',
    'Files / Folders': 'Файлы',
    'Files / Folders (эвристика)': 'Файлы',
    'Требуют проверки': 'Требуют проверки',
}

# Эвристические секции: «Рекомендовано» их не отмечает автоматически.
_HEURISTIC_SECTIONS = {
    'Scheduled Tasks (эвристика)',
    'Services / Drivers (эвристика)',
    'Files / Folders (эвристика)',
    'Требуют проверки',
}

_DIRECTIVES = ('restore_point', 'close_processes', 'empty_temp', 'browser_cache',
               'reboot')
_DIRECTIVE_LINES = {
    'restore_point': 'createrestorepoint:',
    'close_processes': 'closeprocesses:',
    'empty_temp': 'emptytemp:',
    'browser_cache': 'clearbrowsercache:',
    'reboot': 'reboot:',
}
_SKIP_KINDS = {act.NOOP, act.CLOSE_PROCESSES, act.RESTORE_POINT, act.REBOOT,
               act.EMPTY_TEMP, act.BROWSER_CACHE, act.EXPORT_KEY}

CLASS_THREAT = 'threat'
CLASS_SECURITY = 'security'
CLASS_JUNK = 'junk'
CLASS_SYSTEM = 'system'


def classify_finding(category: str, text: str, kind: str,
                     manual: bool = False) -> tuple[str, bool]:
    """Консервативно определить класс обычной находки и необходимость проверки."""
    value = f'{category} {text}'.casefold()
    review = manual or any(marker in category.casefold()
                           for marker in ('эвристика', 'требуют проверки'))
    if ((kind in (act.HOSTS, act.EXTENSION)
         and any(marker in value for marker in
                 ('malicious', 'вредонос', 'hijack', 'adware', 'угроз', 'подозр')))
            or any(marker in value for marker in
                   ('downloadstring', 'invoke-expression', 'frombase64',
                    'powershell -enc', 'wmic call create', 'runas /savecred',
                    'certutil -urlcache'))):
        return CLASS_THREAT, review
    if any(marker in value for marker in
           ('нет файла', 'no file', 'отсутствует путь', 'orphan', 'осирот',
            'пустая запись', 'мёртв', 'мертв')):
        return CLASS_JUNK, review
    if kind in (act.SERVICE, act.SECURITY_PROVIDER, act.SHORTCUT,
                act.SHORTCUT_TARGET, act.SHORTCUT_CLEAN, act.FILE):
        return CLASS_SYSTEM, review
    if kind == act.ADS:
        return CLASS_JUNK, review
    return CLASS_SECURITY, review


@dataclass
class Finding:
    """Найденный элемент, который фиксер умеет исправить."""

    category: str
    text: str
    kind: str
    kind_label: str
    manual: bool = False
    note: str = ''
    fix: str = ''
    # Входит в набор «Рекомендовано»: проверка уверенно указывает на проблему.
    # Находки GenFix рекомендуются по умолчанию, тщательный скан решает сам.
    recommended: bool = True
    classification: str = CLASS_SECURITY
    review: bool = False


@dataclass
class AnalysisResult:
    text: str
    fix_count: int
    entries: int
    actions: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    directives: Dict[str, bool] = field(default_factory=dict)
    deep_count: int = 0


class _Collector(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.messages.append(record.getMessage())
        except Exception:  # noqa: BLE001 - сообщение не должно ронять анализ
            self.messages.append(str(record.msg))


def analyze(report_path: Path, addition_path: Optional[Path] = None,
            output_path: Optional[Path] = None,
            options: Optional['ScanOptions'] = None,
            deep_path: Optional[Path] = None) -> AnalysisResult:
    """Разобрать отчёты и вернуть текст fixlist. Пустой текст — автодействий нет."""
    collector = _Collector()
    logger = logging.getLogger('generate_fixlist')
    logger.addHandler(collector)
    try:
        with redirect_stdout(StringIO()):
            text = GenFix.generate_fixlist(
                str(report_path),
                additional_path=str(addition_path) if addition_path else None,
                output_path=str(output_path) if output_path else None,
            )
    finally:
        logger.removeHandler(collector)
    text = text or ''
    deep_items: List[deep.DeepItem] = []
    if options is not None and getattr(options, 'deep', False):
        try:
            report_text = Path(report_path).read_text(encoding='utf-8',
                                                      errors='replace')
        except OSError:
            report_text = ''
        deep_items.extend(deep.analyze_report(report_text))
    if deep_path:
        deep_items.extend(deep.load(Path(deep_path), Path(report_path)))
    items = _filter_findings(findings(text), options)
    covered_clsids = set()
    for item in items:
        fix = item.fix or item.text
        if item.kind == act.REG_KEY and '\\clsid\\' in fix.casefold():
            guid = _clsid(fix)
            if guid:
                covered_clsids.add(guid)
    if covered_clsids:
        deep_items = [
            item for item in deep_items
            if not (item.fix_line.casefold().startswith('regkey:')
                    and _clsid(item.fix_line) in covered_clsids)
        ]
    items = _merge_deep_findings(items, deep_items)
    fix_lines = [item.fix_line for item in deep_items
                 if item.fix_line and item.recommended]
    text = _merge_deep_fixlist(text, fix_lines)
    actions = [line for line in parse_fixlist_text(text)
               if not is_boilerplate_action(line)]
    return AnalysisResult(text=text, fix_count=len(actions), entries=_entry_count(collector),
                          actions=actions, findings=items,
                          directives=directives(text),
                          deep_count=len(deep_items))


def _merge_deep_findings(items: List[Finding],
                         deep_items: List[deep.DeepItem]) -> List[Finding]:
    seen = {_norm(finding.text) for finding in items}
    seen_fixes = {_norm(finding.fix) for finding in items if finding.fix}
    result = list(items)
    for item in deep_items:
        if not item.fix_line and _norm(item.title) in seen:
            continue
        if item.fix_line and _norm(item.fix_line) in seen_fixes:
            continue
        if _norm(item.title) in seen:
            continue
        classification = getattr(item, 'classification', '')
        if classification == getattr(deep, 'CLASS_REVIEW', 'review'):
            classification, review = CLASS_SECURITY, True
        elif classification not in (CLASS_THREAT, CLASS_SECURITY, CLASS_JUNK,
                                    CLASS_SYSTEM):
            classification, review = classify_finding(
                item.category, item.title, item.kind or act.MANUAL,
                manual=not bool(item.fix_line))
        else:
            review = classification == getattr(deep, 'CLASS_REVIEW', 'review')
        result.append(Finding(
            category=item.category,
            text=item.title,
            kind=item.kind or act.MANUAL,
            kind_label=act.KIND_LABELS.get(item.kind, 'только вручную'),
            manual=not bool(item.fix_line),
            note=item.evidence,
            fix=item.fix_line,
            recommended=item.recommended,
            classification=classification,
            review=review,
        ))
        seen.add(_norm(item.title))
        if item.fix_line:
            seen_fixes.add(_norm(item.fix_line))
    return result


def _merge_deep_fixlist(text: str, lines: List[str]) -> str:
    existing = {_norm(line) for line in parse_fixlist_text(text)}
    extra = []
    for line in lines:
        key = _norm(line)
        if key and key not in existing:
            extra.append(line)
            existing.add(key)
    if not extra:
        return text
    if not text.strip():
        header = ['Start::', 'CloseProcesses:', 'SystemRestore: On',
                  'CreateRestorePoint:', '; ---- Тщательная проверка ----']
        return '\n'.join(header + extra + ['End::']) + '\n'
    result = text.rstrip().splitlines()
    index = len(result)
    for position in range(len(result) - 1, -1, -1):
        if result[position].strip() == 'End::':
            index = position
            break
    for position, line in enumerate(result):
        if line.strip().lower() in ('emptytemp:', 'reboot:'):
            index = min(index, position)
    result[index:index] = ['; ---- Тщательная проверка ----'] + extra
    return '\n'.join(result) + '\n'


def _norm(text: str) -> str:
    return ' '.join(str(text).split())


def _clsid(text: str) -> str:
    match = re.search(r'\{[0-9A-Fa-f-]+\}', str(text))
    return match.group(0).casefold() if match else ''


def _filter_findings(items: List[Finding],
                     options: Optional['ScanOptions']) -> List[Finding]:
    """Убрать проверки, которым не хватает отключённых разделов.

    Без списка установленных программ любая запись Центра безопасности выглядит
    «мёртвой», а без списка служб — любая запись MSCONFIG. Такие находки опасны,
    поэтому при отключённых разделах они не показываются.
    """
    if options is None:
        return items
    skip = set()
    if not options.programs:
        skip.add('Центр безопасности')
    if not options.services:
        skip.add('Автозагрузка')
    return [item for item in items if item.category not in skip]


def parse_fixlist_text(text: str) -> List[str]:
    return [line.strip() for line in text.splitlines()
            if line.strip() and not line.strip().startswith(';')]


def findings(text: str) -> List[Finding]:
    """Список найденных элементов с категориями и видом действия."""
    result: List[Finding] = []
    category = 'Прочее'
    recommended = True
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith('; ----') and stripped.endswith('----'):
            title = stripped.strip('; -').strip()
            if 'Проверьте вручную' in title:
                continue
            category = _SECTION_LABELS.get(title, 'Прочее')
            recommended = title not in _HEURISTIC_SECTIONS
            continue
        if stripped.startswith(';'):
            continue
        actions = act.parse_fixlist(stripped)
        if not actions:
            continue
        action = actions[0]
        if action.kind in _SKIP_KINDS:
            continue
        if action.kind == act.HOSTS:
            classification, review = classify_finding('Hosts', stripped,
                                                       action.kind)
            result.append(Finding('Hosts', stripped, action.kind,
                                  act.KIND_LABELS[action.kind],
                                  classification=classification,
                                  review=review))
            continue
        classification, review = classify_finding(
            category, stripped, action.kind, manual=action.kind == act.MANUAL)
        result.append(Finding(
            category=category,
            text=stripped,
            kind=action.kind,
            kind_label=act.KIND_LABELS.get(action.kind, action.kind),
            manual=action.kind == act.MANUAL,
            note=action.manual_reason,
            recommended=recommended,
            classification=classification,
            review=review,
        ))
    return result


def directives(text: str) -> Dict[str, bool]:
    """Какие директивы рекомендует анализ (для галочек Reboot/EmptyTemp/...)."""
    lines = {line.strip().lower() for line in text.splitlines()}
    result = {name: _DIRECTIVE_LINES[name] in lines for name in _DIRECTIVES}
    if result['close_processes']:
        # Закрывать имеет смысл только процессы, держащие удаляемые файлы:
        # для реестра, служб и задач директива — пустая операция.
        actions = act.parse_fixlist(text)
        result['close_processes'] = any(
            action.kind in (act.FILE, act.ADS, act.EXTENSION) for action in actions)
    return result


def compose_fixlist(selected: List[str], restore_point: bool = True,
                    close_processes: bool = True, empty_temp: bool = False,
                    browser_cache: bool = False, reboot: bool = False) -> str:
    """Собрать fixlist из выбранных элементов и директив."""
    lines = ['Start::']
    if close_processes:
        lines.append('CloseProcesses:')
    lines.append('SystemRestore: On')
    if restore_point:
        lines.append('CreateRestorePoint:')
    lines.extend(selected)
    if empty_temp:
        lines.append('EmptyTemp:')
    if browser_cache:
        lines.append('ClearBrowserCache:')
    if reboot:
        lines.append('Reboot:')
    lines.append('End::')
    return '\n'.join(lines) + '\n'


def save_fixlist(text: str, output_path: Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(text, encoding='utf-8', newline='')
    return output_path


def resolve_addition(report_path: Path) -> Optional[Path]:
    """Найти дополнительный отчёт рядом с основным."""
    for candidate in names.addition_candidates(Path(report_path)):
        if candidate.is_file():
            return candidate
    resolved = GenFix._resolve_addition_path(str(report_path))
    if resolved and Path(resolved).is_file():
        return Path(resolved)
    return None


def _entry_count(collector: _Collector) -> int:
    for message in collector.messages:
        if message.startswith('Проанализировано:'):
            try:
                return int(message.split()[1])
            except (IndexError, ValueError):
                return 0
    return 0
