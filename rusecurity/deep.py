"""Тщательное сканирование: дополнительные проверки закрепления и автозапуска."""

from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from .core import winapi
from .core.context import ScanCancelled, ScanContext
from .core.sections import bcd, system
from .core.textfmt import resolve_command_file
from .fixer import actions as act
from .fixer import browsers

log = logging.getLogger('rusecurity.deep')

_SUSPICIOUS = re.compile(
    r'(?i)(?:mshta|wscript|cscript|rundll32|regsvr32|'
    r'certutil|bitsadmin|curl|wget|cmd(?:\.exe)?\s+/c|'
    r'frombase64|-enc(?:odedcommand)?|https?://|'
    r'\biex\b|invoke-expression|downloadstring|downloadfile|'
    r'frombase64string|-w(?:indowstyle)?\s+hidden|-nop\b|'
    r'installutil|msbuild|schtasks(?:\.exe)?\s+/create|'
    r'wmic\s+.*call\s+create|runas\s+/savecred|psexec|diskshadow|'
    r'certutil\s+-urlcache)')
_URL = re.compile(r'(?i)(?:https?://|www\.)\S+')
_ROOT_EXT = {'.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.lnk', '.inf',
             '.vbs', '.js', '.jar'}
_RECENT_EXT = {'.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs', '.js',
               '.hta', '.ps1', '.jse', '.wsf'}
_BROWSERS = {'chrome.exe', 'msedge.exe', 'brave.exe', 'browser.exe',
             'firefox.exe', 'opera.exe', 'vivaldi.exe'}
_POLICY_NAMES = {
    'ExtensionInstallForcelist', 'ExtensionSettings', 'HomepageLocation',
    'HomepageIsNewTabPage', 'RestoreOnStartup', 'RestoreOnStartupURLs',
    'DefaultSearchProviderEnabled', 'DefaultSearchProviderName',
    'DefaultSearchProviderKeyword', 'DefaultSearchProviderSearchURL',
    'URLBlocklist', 'URLAllowlist', 'Extensions', 'WebsiteFilter',
    'SearchEngines',
}
_POLICY_PATHS = (
    (winapi.HKLM, r'SOFTWARE\Policies\Google\Chrome', 'Chrome'),
    (winapi.HKLM, r'SOFTWARE\Policies\Microsoft\Edge', 'Edge'),
    (winapi.HKLM, r'SOFTWARE\Policies\BraveSoftware\Brave', 'Brave'),
    (winapi.HKLM, r'SOFTWARE\Policies\YandexBrowser', 'Yandex'),
    (winapi.HKLM, r'SOFTWARE\Policies\Mozilla\Firefox', 'Firefox'),
    (winapi.HKCU, r'SOFTWARE\Policies\Google\Chrome', 'Chrome'),
    (winapi.HKCU, r'SOFTWARE\Policies\Microsoft\Edge', 'Edge'),
    (winapi.HKCU, r'SOFTWARE\Policies\BraveSoftware\Brave', 'Brave'),
    (winapi.HKCU, r'SOFTWARE\Policies\YandexBrowser', 'Yandex'),
    (winapi.HKCU, r'SOFTWARE\Policies\Mozilla\Firefox', 'Firefox'),
)
_RUN_RE = re.compile(
    r'^((?:HKLM(?:-x32)?|HKCU|HKU\\S-[0-9-]+)\\\.\.\.\\'
    r'(?:RunOnce|RunServicesOnce|RunServices|Run)): \[([^\]]*)\] => (.*)$')
_SERVICE_RE = re.compile(r'^([RSU][0-9])\s+([^;]+);\s*(.*)$')
_TASK_RE = re.compile(r'^Task:\s*(.*?)\s*=>\s*(.*)$')
_SHORTCUT_RE = re.compile(
    r'^(Shortcut(?:WithArgument)?|ShortcutTarget):\s*(.*?)\s*->\s*(.*)$')
_WINLOGON_RE = re.compile(r'^HKLM\\\.\.\.\\Winlogon: \[([^\]]+)\] (.*)$')
_ACTIVE_RE = re.compile(
    r'^HKLM\\Software\\Microsoft\\Active Setup\\Installed Components: '
    r'\[([^\]]+)\] -> (.*)$')
_APPINIT_RE = re.compile(r'^(AppInit_DLLs(?:-x32)?): (.*?) => (.*)$')
_IFEO_RE = re.compile(r'^IFEO\\([^:]+): \[([^\]]+)\] (.*)$')
_SESSION = r'SYSTEM\CurrentControlSet\Control\Session Manager'
_LEGACY_VALUES = (
    (_SESSION, 'BootExecute'),
    (_SESSION, 'SetupExecute'),
    (_SESSION, 'Execute'),
    (_SESSION, 'S0InitialCommand'),
)
_LEGACY_VALUE_LISTS = (
    (_SESSION + r'\AppCertDlls',
     'DLL сертификации процессов; удаление обратимо'),
    (r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
     r'\ShellServiceObjectDelayLoad',
     'Объект оболочки загружается при старте; удаление обратимо'),
    (r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
     r'\SharedTaskScheduler',
     'Планировщик общих задач; удаление обратимо'),
)
_LEGACY_SUBKEYS = (
    (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify',
     'DLLName'),
    (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit',
     'MonitorProcess'),
)
_LSA_PACKAGES = ('Authentication Packages', 'Notification Packages',
                 'Security Packages')
_CREDENTIAL_BASES = (
    r'SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication'
    r'\Credential Providers',
    r'SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication'
    r'\Credential Provider Filters',
)
_ENV_OVERRIDDEN = ('COMSPEC', 'WINDIR', 'SYSTEMROOT', 'SYSTEMDRIVE')

# Стабильные значения, сохраняемые в ``rusecurity-deep.json``. Они не зависят
# от GUI/analyzer, поэтому старые отчёты можно загружать отдельно.
CLASS_THREAT = 'threat'
CLASS_SECURITY = 'security'
CLASS_JUNK = 'junk'
CLASS_SYSTEM = 'system'
CLASS_REVIEW = 'review'
# Короткие имена входят в словарь сохраняемых классификаций.
THREAT = CLASS_THREAT
SECURITY = CLASS_SECURITY
JUNK = CLASS_JUNK
SYSTEM = CLASS_SYSTEM
REVIEW = CLASS_REVIEW
_CLASSIFICATIONS = frozenset({CLASS_THREAT, CLASS_SECURITY, CLASS_JUNK,
                              CLASS_SYSTEM, CLASS_REVIEW})


def classify_deep(category: str, title: str = '', evidence: str = '',
                  kind: str = '', fix_line: str = '') -> str:
    """Консервативно классифицировать находку по уже собранному тексту.

    При слабых доказательствах используется ``review``: тщательная проверка
    часто находит легитимные административные настройки.
    """
    value = ' '.join((str(category), str(title), str(evidence),
                      str(fix_line))).casefold()
    if any(marker in value for marker in (
            'вредонос', 'malicious', 'hijack', 'adware', 'подозрительная команда',
            'downloadstring', 'invoke-expression', 'frombase64',
            'powershell -enc', 'wmic call create', 'runas /savecred',
            'certutil -urlcache', 'mshta', 'wscript', 'rundll32')):
        return CLASS_THREAT
    if any(marker in value for marker in (
            'нет файла', 'no file', 'отсутствует', 'orphan', 'осирот',
            'мёртв', 'мертв', 'битый', 'missing')):
        return CLASS_JUNK
    if kind == act.MANUAL or not fix_line:
        return CLASS_REVIEW
    if kind in (act.SERVICE, act.SERVICE_QUOTE, act.SHORTCUT,
                act.SHORTCUT_TARGET, act.SHORTCUT_CLEAN, act.FILE):
        return CLASS_SYSTEM
    if any(marker in value for marker in ('системн', 'system32', 'драйвер',
                                          'служб', 'process', 'процесс', 'bcd')):
        return CLASS_SYSTEM
    if kind:
        return CLASS_SECURITY
    return CLASS_REVIEW


@dataclass
class DeepItem:
    category: str
    title: str
    evidence: str = ''
    fix_line: str = ''
    kind: str = ''
    recommended: bool = False
    note: str = ''
    classification: str = ''

    def __post_init__(self) -> None:
        # Старые конструкторы не передают класс — вывести его из доказательств.
        # Допустимое значение из JSON при этом сохраняется.
        if self.classification not in _CLASSIFICATIONS:
            self.classification = classify_deep(
                self.category, self.title, self.evidence, self.kind,
                self.fix_line)


def _resolved(path: Path) -> str:
    try:
        return str(Path(path).resolve())
    except OSError:
        return str(path)


def save(path: Path, report_path: Path, items: Sequence[DeepItem]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({
        'created': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'report': _resolved(report_path),
        'items': [asdict(item) for item in items],
    }, ensure_ascii=False, indent=2), encoding='utf-8')
    return target


def load(path: Path, report_path: Path) -> List[DeepItem]:
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, UnicodeError, ValueError):
        return []
    if not isinstance(data, dict) or data.get('report') != _resolved(report_path):
        return []
    items = data.get('items')
    if not isinstance(items, list):
        return []
    result: List[DeepItem] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        category = item.get('category')
        title = item.get('title')
        if not isinstance(category, str) or not isinstance(title, str):
            continue
        def text(name: str) -> str:
            value = item.get(name, '')
            return value if isinstance(value, str) else ''

        recommended = item.get('recommended', False)
        if not isinstance(recommended, (bool, int)):
            recommended = False
        classification = item.get('classification', '')
        if not isinstance(classification, str):
            classification = ''
        result.append(DeepItem(
            category=category, title=title,
            evidence=text('evidence'), fix_line=text('fix_line'),
            kind=text('kind'), recommended=bool(recommended),
            note=text('note'), classification=classification))
    return result


def _expand(path: str) -> str:
    return os.path.expandvars(path.strip().strip('"'))


def _user_path(path: str) -> bool:
    lowered = _expand(path).lower()
    if not lowered:
        return False
    if any(part in lowered for part in ('\\temp\\', '\\tmp\\', '\\appdata\\',
                                        '\\downloads\\', '\\programdata\\')):
        return True
    for variable in ('%TEMP%', '%TMP%', '%APPDATA%', '%LOCALAPPDATA%'):
        root = os.path.expandvars(variable).lower().rstrip('\\') + '\\'
        if root.endswith('\\\\'):
            continue
        if lowered.startswith(root):
            return True
    return False


def _temp_download_path(path: str) -> bool:
    lowered = _expand(path).lower()
    return any(part in lowered for part in ('\\temp\\', '\\tmp\\',
                                            '\\downloads\\'))


def _signed(path: str) -> bool:
    if not path or not os.path.isfile(path):
        return False
    return winapi.publisher_of(path)[1]


def _clip(text: str, limit: int = 400) -> str:
    text = ' '.join(str(text).split())
    return text if len(text) <= limit else text[:limit - 1] + '…'


def _value_text(value) -> str:
    if isinstance(value, list):
        return '; '.join(str(item) for item in value)
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


def _risk(line: str, kind: str, category: str,
          command: str = '') -> Optional[DeepItem]:
    """Оценить строку по подписи, пути и способу запуска."""
    missing = ('Нет файла' in line or 'No File' in line or '=> [X]' in line
               or 'отсутствует ImagePath' in line)
    unsigned = ('Файл не подписан' in line or 'not signed' in line.lower())
    path = ''
    if command:
        path, exists = resolve_command_file(command)
        if not exists and re.match(r'^[A-Za-z]:\\|^%', command.strip('"')):
            missing = True
    user_path = _user_path(path) or (not path and _user_path(command))
    suspicious = bool(command and _SUSPICIOUS.search(command))
    flags = []
    if missing:
        flags.append('файл отсутствует')
    if unsigned:
        flags.append('нет подписи')
    if user_path:
        flags.append('пользовательский путь')
    if suspicious:
        flags.append('подозрительная команда')
    score = (3 if missing else 0) + (2 if user_path else 0) + \
            (1 if unsigned else 0) + (3 if suspicious else 0)
    if score < 3:
        return None
    signed = not unsigned
    if signed and not missing and not user_path and not suspicious:
        return None
    recommended = missing or (score >= 5 and kind != act.SHORTCUT)
    if kind == act.SERVICE:
        recommended = missing or (unsigned and _temp_download_path(path or command))
    if kind in (act.SHORTCUT, act.SHORTCUT_TARGET):
        recommended = missing
    evidence = ', '.join(flags) + f' (риск {score})'
    return DeepItem(category=category, title=_clip(line), evidence=evidence,
                    fix_line=line, kind=kind, recommended=recommended,
                    note=evidence)


def _analyze_line(line: str) -> Optional[DeepItem]:
    stripped = line.strip()
    if not stripped or stripped.startswith((';', '=')):
        return None
    match = _RUN_RE.match(stripped)
    if match:
        return _risk(stripped, act.REG_VALUE, 'Автозагрузка', match.group(3))
    match = _SERVICE_RE.match(stripped)
    if match:
        return _risk(stripped, act.SERVICE, 'Службы и драйверы', match.group(3))
    match = _TASK_RE.match(stripped)
    if match:
        return _risk(stripped, act.TASK, 'Задачи', match.group(2))
    match = _SHORTCUT_RE.match(stripped)
    if match:
        kind = act.SHORTCUT_TARGET if match.group(1) == 'ShortcutTarget' \
            else act.SHORTCUT
        return _risk(stripped, kind, 'Ярлыки', match.group(3))
    match = _WINLOGON_RE.match(stripped)
    if match:
        item = _risk(stripped, act.REG_VALUE, 'Автозагрузка', match.group(2))
        if item is not None:
            item.recommended = False
        return item
    match = _ACTIVE_RE.match(stripped)
    if match:
        item = _risk(stripped, act.REG_KEY, 'Автозагрузка', match.group(2))
        if item is not None:
            key = (r'HKLM\Software\Microsoft\Active Setup\Installed Components'
                   f'\\{match.group(1)}')
            item.fix_line = f'CustomCLSID: {key} -> {match.group(2)}'
            item.recommended = False
        return item
    match = _APPINIT_RE.match(stripped)
    if match:
        item = _risk(stripped, act.MANUAL, 'Автозагрузка', match.group(3))
        if item is not None:
            item.fix_line = ''
            item.kind = act.MANUAL
            item.recommended = False
        return item
    match = _IFEO_RE.match(stripped)
    if match:
        item = _risk(stripped, act.REG_VALUE, 'Автозагрузка', match.group(3))
        if item is not None:
            key = (r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                   f'\\Image File Execution Options\\{match.group(1)}')
            item.fix_line = f'{key}: [{match.group(2)}] {match.group(3)}'
            item.recommended = False
        return item
    return None


def analyze_report(text: str) -> List[DeepItem]:
    """Риск-оценка уже собранных автозагрузки, служб, задач и ярлыков."""
    result: List[DeepItem] = []
    seen = set()
    for line in text.splitlines():
        item = _analyze_line(line)
        if item is None or item.title in seen:
            continue
        seen.add(item.title)
        result.append(item)
    return result


def _com_hijacks(ctx: ScanContext) -> List[DeepItem]:
    result: List[DeepItem] = []
    seen = set()
    bases = [
        (winapi.HKCU, 'Software\\Classes\\CLSID', 'HKCU'),
        (winapi.HKCU, 'Software\\Classes\\Wow6432Node\\CLSID', 'HKCU'),
        (winapi.HKLM, 'Software\\Classes\\CLSID', 'HKLM'),
        (winapi.HKLM, 'Software\\Classes\\Wow6432Node\\CLSID', 'HKLM'),
    ]
    for sid in ctx.users():
        bases.append((winapi.HKU, f'{sid}\\Software\\Classes\\CLSID', 'HKU'))
    for hive, base, display in bases:
        for guid in winapi.enum_keys(hive, base):
            key = f'{base}\\{guid}'
            raw = winapi.read_value(hive, key + r'\InprocServer32', '')
            if not isinstance(raw, str) or not raw:
                raw = winapi.read_value(hive, key + r'\LocalServer32', '')
            if not isinstance(raw, str) or not raw:
                continue
            path, path_exists = resolve_command_file(raw)
            if not path:
                path = _expand(raw)
            exists = path_exists or os.path.isfile(path)
            suspicious = _temp_download_path(path)
            if hive == winapi.HKLM:
                # В HKLM не перебираем все системные CLSID: проверяем только
                # пользовательские/временные пути, иначе это долго и шумно.
                if not (_user_path(path) or suspicious):
                    continue
                signed = _signed(path) if exists else False
                if exists and signed and not suspicious:
                    continue
                twin = False
                company = ''
            else:
                signed = _signed(path)
                twin = (winapi.key_exists(
                            winapi.HKLM, f'Software\\Classes\\CLSID\\{guid}') or
                        winapi.key_exists(
                            winapi.HKLM,
                            f'Software\\Classes\\CLSID\\{guid}', winapi.VIEW_32))
                company = winapi.company_of(path) if exists else ''
                if not (not exists or suspicious
                        or (twin and not signed and not company)
                        or (_user_path(path) and not signed and not company)):
                    continue
                if exists and signed and not suspicious:
                    continue
            combo = (guid.lower(), raw.lower())
            if combo in seen:
                continue
            seen.add(combo)
            flags = []
            if not exists:
                flags.append('файл отсутствует')
            if not signed:
                flags.append('нет подписи')
            if suspicious:
                flags.append('пользовательский путь')
            if twin:
                flags.append('перекрывает HKLM')
            key_display = f'{display}\\{base}\\{guid}'
            if key_display in seen:
                continue
            seen.add(key_display)
            result.append(DeepItem(
                category='COM-перехват', title=key_display,
                evidence=', '.join(flags) + f' → {raw}',
                fix_line=f'RegKey: {key_display}',
                kind=act.REG_KEY,
                recommended=not exists or (twin and not signed),
                note='Пользовательское переопределение COM-объекта'))
    return result


def _policy_prefix(hive, base: str, view: int) -> str:
    if hive == winapi.HKLM:
        if view == winapi.VIEW_32 and base.upper().startswith('SOFTWARE\\'):
            return 'HKLM\\SOFTWARE\\Wow6432Node\\' + base[len('SOFTWARE\\'):]
        return f'HKLM\\{base}'
    return f'HKCU\\{base}'


def _browser_policies(users: Sequence[str] = ()) -> List[DeepItem]:
    result: List[DeepItem] = []
    seen = set()
    sources = []
    for hive, base, browser in _POLICY_PATHS:
        if hive == winapi.HKLM:
            sources.append((hive, base, browser, ''))
        elif users:
            sources.extend((winapi.HKU, f'{sid}\\{base}', browser,
                            f'HKU\\{sid}\\{base}') for sid in users)
        else:
            sources.append((winapi.HKCU, base, browser, f'HKCU\\{base}'))
    for hive, base, browser, hku_prefix in sources:
        for view in ((winapi.VIEW_64,) if hive == winapi.HKU else
                     (winapi.VIEW_64, winapi.VIEW_32)):
            prefix = hku_prefix or _policy_prefix(hive, base, view)
            for name, value in winapi.read_values(hive, base, view).items():
                if name not in _POLICY_NAMES:
                    continue
                text = _value_text(value)
                if not text:
                    continue
                marker = f'{prefix}:{name}'
                if marker in seen:
                    continue
                seen.add(marker)
                result.append(DeepItem(
                    category='Политики браузеров',
                    title=f'{browser}: {prefix}: [{name}] {_clip(text, 200)}',
                    evidence='Политика браузера может быть корпоративной',
                    fix_line=f'{prefix}: [{name}] {text}',
                    kind=act.REG_VALUE, recommended=False,
                    note='Удалите только если политика вам не знакома'))
            settings = f'{base}\\ExtensionSettings'
            for sub in winapi.enum_keys(hive, settings, view):
                key = f'{prefix}\\ExtensionSettings\\{sub}'
                if key in seen:
                    continue
                seen.add(key)
                result.append(DeepItem(
                    category='Политики браузеров',
                    title=f'{browser}: {key}',
                    evidence='Принудительное расширение через политику',
                    fix_line=f'RegKey: {key}', kind=act.REG_KEY,
                    recommended=False,
                    note='Проверьте, не корпоративная ли это политика'))
    return result


def _browser_shortcuts(ctx: ScanContext) -> List[DeepItem]:
    result: List[DeepItem] = []
    folders = []
    for profile in ctx.profiles.values():
        if not profile:
            continue
        folders.extend([
            os.path.join(profile, 'Desktop'),
            os.path.join(profile, 'AppData', 'Roaming', 'Microsoft',
                         'Windows', 'Start Menu'),
            os.path.join(profile, 'AppData', 'Roaming', 'Microsoft',
                         'Internet Explorer', 'Quick Launch'),
            os.path.join(profile, 'AppData', 'Roaming', 'Microsoft',
                         'Internet Explorer', 'Quick Launch', 'User Pinned',
                         'TaskBar'),
        ])
    public = os.environ.get('PUBLIC', r'C:\Users\Public')
    program_data = os.environ.get('ProgramData', r'C:\ProgramData')
    folders.extend([
        os.path.join(public, 'Desktop'),
        os.path.join(program_data, 'Microsoft', 'Windows', 'Start Menu'),
    ])
    seen = set()
    found = 0
    visited = 0
    for folder in folders:
        if not os.path.isdir(folder):
            continue
        ctx.step(f'Тщательно: ярлыки браузеров — {os.path.basename(folder)}')
        for root, _dirs, files in os.walk(folder):
            for name in files:
                visited += 1
                if visited % 250 == 0:
                    ctx.step(f'Тщательно: ярлыки браузеров '
                             f'(просмотрено {visited})')
                if found >= 1500:
                    break
                if not name.lower().endswith('.lnk'):
                    continue
                lnk = os.path.join(root, name)
                if lnk.lower() in seen:
                    continue
                seen.add(lnk.lower())
                info = winapi.resolve_shortcut(lnk)
                if info is None or not info.target:
                    continue
                target = info.target.strip('"')
                if os.path.basename(target).lower() not in _BROWSERS:
                    continue
                arguments = info.arguments or ''
                if '--app=' in arguments.lower():
                    continue
                if not _URL.search(arguments):
                    continue
                cleaned = _URL.sub('', arguments)
                cleaned = ' '.join(cleaned.split()).strip()
                found += 1
                result.append(DeepItem(
                    category='Ярлыки браузеров', title=lnk,
                    evidence=f'аргументы: {_clip(arguments, 200)}',
                    fix_line=f'ShortcutClean: {lnk} -> {target} -> {cleaned}',
                    kind=act.SHORTCUT_CLEAN, recommended=False,
                    note='URL удаляется из аргументов ярлыка'))
    return result


def _svchost_services() -> List[DeepItem]:
    result: List[DeepItem] = []
    base = r'SYSTEM\CurrentControlSet\Services'
    system32 = os.path.expandvars(r'%SystemRoot%\System32').lower().rstrip('\\')
    for name in winapi.enum_keys(winapi.HKLM, base):
        key = f'{base}\\{name}'
        fix_key = f'HKLM\\{key}'
        image = winapi.read_value(winapi.HKLM, key, 'ImagePath')
        if not isinstance(image, str) or 'svchost.exe' not in image.lower():
            continue
        raw = winapi.read_value(winapi.HKLM, key + r'\Parameters', 'ServiceDll')
        if not isinstance(raw, str) or not raw:
            continue
        path = _expand(raw)
        exists = os.path.isfile(path)
        signed = _signed(path)
        suspicious = _user_path(path)
        outside = not path.lower().startswith(system32 + '\\')
        if not (not exists or not signed or suspicious or outside):
            continue
        flags = []
        if not exists:
            flags.append('DLL отсутствует')
        if not signed:
            flags.append('нет подписи')
        if suspicious:
            flags.append('пользовательский путь')
        if outside:
            flags.append('вне System32')
        result.append(DeepItem(
            category='SvcHost/ServiceDll', title=f'{name}: {raw}',
            evidence=', '.join(flags),
            fix_line=f'{fix_key}\\Parameters: [ServiceDll] {raw}',
            kind=act.REG_VALUE, recommended=not exists,
            note='Удаление ServiceDll остановит службу; проверьте вручную'))
    return result


def _disk_roots() -> List[DeepItem]:
    result: List[DeepItem] = []
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel32.GetLogicalDrives.restype = ctypes.c_uint
    kernel32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    kernel32.GetDriveTypeW.restype = ctypes.c_uint
    mask = kernel32.GetLogicalDrives()
    for index in range(26):
        if not mask & (1 << index):
            continue
        root = f'{chr(65 + index)}:\\'
        if kernel32.GetDriveTypeW(root) not in (2, 3, 4):
            continue
        try:
            entries = list(os.scandir(root))
        except OSError:
            continue
        for entry in entries:
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            if os.path.splitext(entry.name)[1].lower() not in _ROOT_EXT:
                continue
            meta = winapi.file_meta(entry.path)
            info = ''
            if meta:
                info = f'{meta[0]} байт, {meta[1]:%Y-%m-%d}'
                publisher, signed = winapi.publisher_of(entry.path)
                info += f', ({publisher})'
                if not signed:
                    info += ', нет подписи'
            result.append(DeepItem(
                category='Корни дисков', title=entry.path, evidence=info,
                fix_line=entry.path, kind=act.FILE, recommended=False,
                note='Исполняемый файл в корне диска — проверьте перед удалением'))
    return result


def _firefox_policy_files() -> List[DeepItem]:
    result: List[DeepItem] = []
    for variable in ('%ProgramFiles%', '%ProgramFiles(x86)%'):
        base = os.path.expandvars(variable)
        if not base or '%' in base:
            continue
        path = Path(base) / 'Mozilla Firefox' / 'distribution' / 'policies.json'
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding='utf-8', errors='replace'))
        except (OSError, ValueError):
            continue
        policies = data.get('policies') if isinstance(data, dict) else None
        if not policies:
            continue
        names = ', '.join(sorted(policies)[:10]) if isinstance(policies, dict) else ''
        result.append(DeepItem(
            category='Политики браузеров', title=str(path),
            evidence=f'Firefox policies.json: {names}',
            kind=act.MANUAL, recommended=False,
            note='Файл политик Firefox; проверьте перед удалением'))
    return result


_SYSTEM_NAMES = {'svchost.exe', 'explorer.exe', 'lsass.exe', 'csrss.exe',
                 'winlogon.exe', 'services.exe', 'spoolsv.exe', 'wininit.exe'}
_PS_UTF8 = '[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; '
_SEARCH_HOSTS = (
    'google.com', 'bing.com', 'yandex.ru', 'duckduckgo.com', 'brave.com',
    'youtube.com', 'github.com', 'microsoft.com', 'megalodon.jp',
    'wikipedia.org', 'mail.ru', 'baidu.com', 'ecosia.org', 'startpage.com',
)
_SERVICE_EXE = re.compile(
    r'^([A-Za-z]:\\.*?\.(?:exe|com|bat|cmd))(?:\s|$)', re.IGNORECASE)
_NM_PATHS = (
    (winapi.HKCU, r'Software\Google\Chrome\NativeMessagingHosts', 'Chrome'),
    (winapi.HKLM, r'Software\Google\Chrome\NativeMessagingHosts', 'Chrome'),
    (winapi.HKCU, r'Software\Microsoft\Edge\NativeMessagingHosts', 'Edge'),
    (winapi.HKLM, r'Software\Microsoft\Edge\NativeMessagingHosts', 'Edge'),
    (winapi.HKCU, r'Software\BraveSoftware\Brave\NativeMessagingHosts', 'Brave'),
    (winapi.HKLM, r'Software\BraveSoftware\Brave\NativeMessagingHosts', 'Brave'),
    (winapi.HKCU, r'Software\YandexBrowser\NativeMessagingHosts', 'Yandex'),
    (winapi.HKLM, r'Software\YandexBrowser\NativeMessagingHosts', 'Yandex'),
    (winapi.HKCU, r'Software\Mozilla\NativeMessagingHosts', 'Firefox'),
    (winapi.HKLM, r'Software\Mozilla\NativeMessagingHosts', 'Firefox'),
)
_CLASS_SUBKEYS = (
    (winapi.HKCU, r'Software\Classes\*\shellex\ContextMenuHandlers'),
    (winapi.HKLM, r'Software\Classes\*\shellex\ContextMenuHandlers'),
    (winapi.HKCU, r'Software\Classes\Directory\shellex\ContextMenuHandlers'),
    (winapi.HKLM, r'Software\Classes\Directory\shellex\ContextMenuHandlers'),
    (winapi.HKCU, r'Software\Classes\Directory\Background\shellex\ContextMenuHandlers'),
    (winapi.HKLM, r'Software\Classes\Directory\Background\shellex\ContextMenuHandlers'),
    (winapi.HKCU, r'Software\Classes\Folder\shellex\ContextMenuHandlers'),
    (winapi.HKLM, r'Software\Classes\Folder\shellex\ContextMenuHandlers'),
    (winapi.HKCU, r'Software\Classes\Drive\shellex\ContextMenuHandlers'),
    (winapi.HKLM, r'Software\Classes\Drive\shellex\ContextMenuHandlers'),
    (winapi.HKCU, r'Software\Classes\Wow6432Node\*\shellex\ContextMenuHandlers'),
    (winapi.HKLM, r'Software\Classes\Wow6432Node\*\shellex\ContextMenuHandlers'),
    (winapi.HKCU, r'Software\Classes\Wow6432Node\Directory\shellex\ContextMenuHandlers'),
    (winapi.HKLM, r'Software\Classes\Wow6432Node\Directory\shellex\ContextMenuHandlers'),
)
_APPROVED_PATHS = (
    (winapi.HKLM, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved'),
    (winapi.HKLM, r'SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved'),
)
_OVERLAY_PATHS = (
    (winapi.HKLM, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers'),
    (winapi.HKLM, r'SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers'),
)
_HOOK_PATHS = (
    (winapi.HKLM, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks'),
    (winapi.HKLM, r'SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks'),
)


def _sha256(path: str) -> str:
    try:
        digest = hashlib.sha256()
        with open(path, 'rb') as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b''):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        return ''


def _system_process_path(name: str, path: str) -> bool:
    root = os.path.expandvars('%SystemRoot%').lower().rstrip('\\')
    lowered = path.lower()
    if name == 'explorer.exe':
        return lowered in (root + '\\explorer.exe',
                           root + '\\syswow64\\explorer.exe')
    return lowered.startswith((root + '\\system32\\',
                               root + '\\syswow64\\'))


def _processes(ctx: Optional[ScanContext] = None) -> List[DeepItem]:
    result: List[DeepItem] = []
    current = os.getpid()
    for process in winapi.list_processes():
        if ctx is not None:
            ctx.check_cancel()
        if process.pid <= 4 or process.pid == current:
            continue
        path = winapi.process_image_path(process.pid)
        if not path:
            continue
        name = os.path.basename(path).lower()
        user_path = _user_path(path)
        mismatch = (name in _SYSTEM_NAMES
                    and not _system_process_path(name, path))
        if not (user_path or mismatch):
            continue
        signed = _signed(path)
        if signed and not mismatch:
            continue
        flags = []
        if mismatch:
            flags.append('системное имя вне System32')
        if user_path:
            flags.append('пользовательский путь')
        if not signed:
            flags.append('нет подписи')
        digest = _sha256(path)
        if digest:
            flags.append(f'sha256: {digest[:16]}…')
        result.append(DeepItem(
            category='Процессы',
            title=f'PID {process.pid}: {name} — {path}',
            evidence=', '.join(flags), fix_line=f'ProcessKill: {process.pid}|{path}',
            kind=act.PROCESS_KILL,
            recommended=(user_path and not signed and not mismatch
                         and _temp_download_path(path)),
            note='Процесс запущен из пользовательской папки'))
    return result


def _recent_files(ctx: Optional[ScanContext] = None) -> List[DeepItem]:
    result: List[DeepItem] = []
    cutoff = time.time() - 7 * 24 * 60 * 60
    seen = set()
    examined = 0
    roots = [os.environ.get(name, '') for name in
             ('TEMP', 'APPDATA', 'LOCALAPPDATA', 'ProgramData')]
    roots.append(str(Path(os.environ.get('USERPROFILE', '')) / 'Downloads'))
    skip_dirs = {'cache', 'cache2', 'node_modules', 'winsxs', 'packages',
                 'site-packages', '.venv', 'venv', '__pycache__',
                 'pytest-of-', 'pytest-current'}
    for root in roots:
        root = os.path.expandvars(root)
        if not root or not os.path.isdir(root):
            continue
        if ctx is not None:
            ctx.step(f'Тщательно: свежие файлы — {os.path.basename(root)}')
        for folder, dirs, files in os.walk(root):
            dirs[:] = [name for name in dirs
                       if name.lower() not in skip_dirs
                       and not name.lower().startswith('pytest-')
                       and not os.path.islink(os.path.join(folder, name))
                       and not os.path.isjunction(os.path.join(folder, name))]
            for name in files:
                if examined >= 20000 or len(result) >= 50:
                    return result
                examined += 1
                if ctx is not None and examined % 250 == 0:
                    ctx.step(f'Тщательно: свежие файлы ({examined}, '
                             f'найдено {len(result)})')
                if os.path.splitext(name)[1].lower() not in _RECENT_EXT:
                    continue
                if name.casefold() == 'prefs.js':
                    continue
                path = os.path.join(folder, name)
                if path.lower() in seen:
                    continue
                seen.add(path.lower())
                try:
                    stat = os.stat(path)
                except OSError:
                    continue
                if stat.st_mtime < cutoff or stat.st_size > 50 * 1024 * 1024:
                    continue
                if _signed(path):
                    continue
                digest = _sha256(path) if stat.st_size <= 20 * 1024 * 1024 else ''
                changed = f'{datetime.fromtimestamp(stat.st_mtime):%d.%m.%Y}'
                size_text = (f'{stat.st_size / 1024:.0f} КБ'
                             if stat.st_size >= 1024
                             else f'{stat.st_size} байт')
                result.append(DeepItem(
                    category='Свежие файлы',
                    title=f'{path} ({changed}, {size_text}, без подписи)',
                    evidence=(f'{changed}, {stat.st_size} байт'
                              + (f', sha256: {digest[:16]}…' if digest else '')),
                    fix_line=path, kind=act.FILE, recommended=False,
                    classification=CLASS_REVIEW,
                    note='Неподписанный файл появился за последние 7 дней '
                         'в пользовательской папке. Проверьте, чем он создан: '
                         'установщик, скрипт или загрузка из интернета'))
    return result


def _unquoted_services() -> List[DeepItem]:
    result: List[DeepItem] = []
    base = r'SYSTEM\CurrentControlSet\Services'
    for name in winapi.enum_keys(winapi.HKLM, base):
        key = f'{base}\\{name}'
        fix_key = f'HKLM\\{key}'
        image = winapi.read_value(winapi.HKLM, key, 'ImagePath')
        if not isinstance(image, str) or image.strip().startswith('"'):
            continue
        match = _SERVICE_EXE.match(image.strip())
        if match is None:
            continue
        path = match.group(1)
        if ' ' not in path:
            continue
        quoted = f'"{path}"{image.strip()[len(path):]}'
        result.append(DeepItem(
            category='Службы и драйверы', title=f'{name}: {image}',
            evidence='ImagePath без кавычек — возможна подмена бинарника',
            fix_line=f'ServiceQuote: {fix_key} -> {quoted}',
            kind=act.SERVICE_QUOTE, recommended=True,
            note='Путь службы будет взят в кавычки, старая ветка — в бэкап'))
    return result


def _clsid_dll(clsid: str) -> str:
    for hive in (winapi.HKLM, winapi.HKCU):
        for view in (winapi.VIEW_64, winapi.VIEW_32):
            for root in ('Software\\Classes\\CLSID',):
                for suffix in ('InprocServer32', 'LocalServer32'):
                    raw = winapi.read_value(
                        hive, f'{root}\\{clsid}\\{suffix}', '',
                        view=view)
                    if isinstance(raw, str) and raw.strip():
                        return raw.strip()
    return ''


def _clsid_registered(clsid: str) -> bool:
    """Есть ли сам ключ CLSID в HKLM/HKCU (любое представление реестра)."""
    for hive, base in ((winapi.HKLM, r'SOFTWARE\Classes\CLSID'),
                       (winapi.HKCU, r'Software\Classes\CLSID')):
        for view in (winapi.VIEW_64, winapi.VIEW_32):
            if winapi.key_exists(hive, f'{base}\\{clsid}', view):
                return True
    return False


def _shell_extension_item(display: str, clsid: str,
                          fix_line: str, kind: str) -> Optional[DeepItem]:
    if not clsid.startswith('{'):
        return None
    raw = _clsid_dll(clsid)
    path = _expand(raw) if raw else ''
    exists = bool(path) and os.path.isfile(path)
    signed = _signed(path)
    user_path = _user_path(path)
    if exists and signed and not user_path:
        return None
    if not (not exists or (user_path and not signed)):
        return None
    flags = []
    if not exists:
        flags.append('файл отсутствует')
    if not signed:
        flags.append('нет подписи')
    if user_path:
        flags.append('пользовательский путь')
    return DeepItem(
        category='Расширения оболочки', title=f'{display} → {clsid}',
        evidence=', '.join(flags) + (f' → {raw}' if raw else ''),
        fix_line=fix_line, kind=kind, recommended=not exists,
        note='Расширение оболочки; удаление обратимо через бэкап реестра')


def _shell_extensions() -> List[DeepItem]:
    result: List[DeepItem] = []
    for hive, base in _CLASS_SUBKEYS:
        display_base = ('HKCU' if hive == winapi.HKCU else 'HKLM') + '\\' + base
        for name in winapi.enum_keys(hive, base):
            clsid = winapi.read_value(hive, f'{base}\\{name}', '')
            if not isinstance(clsid, str):
                continue
            item = _shell_extension_item(
                f'{display_base}\\{name}', clsid,
                f'RegKey: {display_base}\\{name}', act.REG_KEY)
            if item is not None:
                result.append(item)
    bho_paths = (
        r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects',
        r'SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects',
    )
    for bho in bho_paths:
        for name in winapi.enum_keys(winapi.HKLM, bho):
            item = _shell_extension_item(
                f'HKLM\\{bho}\\{name}', name,
                f'RegKey: HKLM\\{bho}\\{name}', act.REG_KEY)
            if item is not None:
                result.append(item)
    for hive, base in _APPROVED_PATHS:
        display_base = 'HKLM\\' + base
        for name, value in winapi.read_values(hive, base).items():
            clsid = str(name)
            item = _shell_extension_item(
                f'{display_base}: [{clsid}] {value}', clsid,
                f'{display_base}: [{clsid}]', act.REG_VALUE)
            if item is not None:
                item.recommended = not _clsid_registered(clsid)
                result.append(item)
    for hive, base in _OVERLAY_PATHS:
        display_base = 'HKLM\\' + base
        for name in winapi.enum_keys(hive, base):
            clsid = winapi.read_value(hive, f'{base}\\{name}', '')
            if not isinstance(clsid, str):
                continue
            item = _shell_extension_item(
                f'{display_base}\\{name}', clsid,
                f'RegKey: {display_base}\\{name}', act.REG_KEY)
            if item is not None:
                result.append(item)
    for hive, base in _HOOK_PATHS:
        display_base = 'HKLM\\' + base
        for name in winapi.read_values(hive, base):
            item = _shell_extension_item(
                f'{display_base}: [{name}]', str(name),
                f'{display_base}: [{name}]', act.REG_VALUE)
            if item is not None:
                item.recommended = not _clsid_registered(str(name))
                result.append(item)
    return result


def _native_hosts() -> List[DeepItem]:
    result: List[DeepItem] = []
    seen = set()
    for hive, base, browser in _NM_PATHS:
        for view in (winapi.VIEW_64, winapi.VIEW_32):
            if hive == winapi.HKLM and view == winapi.VIEW_32:
                prefix = ('HKLM\\SOFTWARE\\Wow6432Node\\'
                          + base[len('Software\\'):])
            else:
                prefix = ('HKCU\\' if hive == winapi.HKCU else 'HKLM\\') + base
            for host in winapi.enum_keys(hive, base, view):
                marker = (hive, view, browser, host.casefold())
                if marker in seen:
                    continue
                seen.add(marker)
                raw = winapi.read_value(hive, f'{base}\\{host}', '', view)
                if not isinstance(raw, str) or not raw:
                    continue
                manifest = Path(_expand(raw))
                manifest_exists = manifest.is_file()
                host_path = ''
                if manifest_exists:
                    try:
                        data = json.loads(manifest.read_text(
                            encoding='utf-8', errors='replace'))
                        if isinstance(data, dict):
                            host_path = str(data.get('path') or '')
                            if host_path and not os.path.isabs(host_path):
                                host_path = str(manifest.parent / host_path)
                    except (OSError, ValueError):
                        data = None
                host_path = os.path.expandvars(host_path)
                host_exists = bool(host_path) and os.path.isfile(host_path)
                signed = _signed(host_path)
                if host_exists and signed:
                    continue
                missing = not manifest_exists or (bool(host_path) and not host_exists)
                evidence = raw
                if not manifest_exists:
                    evidence += ' (манифест отсутствует)'
                if host_path:
                    evidence += f' → {host_path}'
                if host_path and not host_exists:
                    evidence += ' (исполняемый файл отсутствует)'
                result.append(DeepItem(
                    category='Native Messaging',
                    title=f'{browser}: {host}',
                    evidence=evidence,
                    fix_line=f'RegKey: {prefix}\\{host}',
                    kind=act.REG_KEY, recommended=missing,
                    note='Хост обмена с расширением; удаление обратимо'))
    return result


def _bits_jobs() -> List[DeepItem]:
    script = ('Get-BitsTransfer -AllUsers | ForEach-Object {'
              '[pscustomobject]@{DisplayName=$_.DisplayName;'
              'JobId=$_.JobId;State=$_.State;TransferType=$_.TransferType;'
              'Owner=$_.Owner;CreationTime=$_.CreationTime;'
              'Url=($_.FileList | Select-Object -First 1 '
              '-ExpandProperty RemoteName)}} | ConvertTo-Json -Compress')
    result: List[DeepItem] = []
    for item in _json_list(_powershell_json(script)):
        job = str(item.get('DisplayName') or item.get('JobId') or '').strip()
        if not job:
            continue
        url = str(item.get('Url') or '').strip()
        host = urlparse(url).hostname or ''
        parts = [str(item[key]) for key in ('State', 'TransferType', 'Owner')
                 if item.get(key)]
        created = str(item.get('CreationTime') or '').strip()
        if created:
            parts.append(f'создано {created[:16]}')
        if host:
            parts.append(f'домен {host}')
        trusted = any(token in host.casefold() for token in (
            'microsoft.com', 'windowsupdate.com', 'msedge', 'delivery.mp',
            'windows.com'))
        result.append(DeepItem(
            category='BITS-задания',
            title=f'{job} → {host}' if host else job,
            evidence=', '.join(parts),
            fix_line=f'BitsCancel: {job}', kind=act.BITS_CANCEL,
            recommended=False,
            classification=CLASS_REVIEW if trusted else CLASS_SECURITY,
            note=('Похоже на обновление Windows/Edge: отмена прервёт загрузку. '
                  'Проверьте домен и дату создания.'
                  if trusted else
                  'Сторонний источник загрузки через BITS: проверьте, что это '
                  'за задание')))
    return result


def _web_data() -> List[DeepItem]:
    result: List[DeepItem] = []
    for profile, prefix in browsers.chromium_profiles():
        database = profile / 'Web Data'
        if not database.is_file():
            continue
        try:
            connection = sqlite3.connect(
                f'file:{database.as_posix()}?mode=ro', uri=True, timeout=2)
        except sqlite3.Error:
            continue
        try:
            columns = {row[1] for row in connection.execute(
                'PRAGMA table_info(keywords)')}
            if not columns:
                continue
            select = 'id, short_name, keyword, url'
            if 'prepopulate_id' in columns:
                select += ', prepopulate_id'
            rows = connection.execute(f'SELECT {select} FROM keywords').fetchall()
            for row in rows:
                if len(row) >= 5 and row[4]:
                    continue
                engine_id, short_name, keyword, url = row[:4]
                if not url or '{searchTerms}' not in str(url):
                    continue
                parsed = urlparse(str(url))
                host = (parsed.hostname or '').lower()
                if parsed.scheme not in ('http', 'https') or not host:
                    continue
                if any(host == domain or host.endswith('.' + domain)
                       for domain in _SEARCH_HOSTS):
                    continue
                result.append(DeepItem(
                    category='Поисковые движки',
                    title=f'{prefix}: {short_name} — {url}',
                    evidence=f'ключевое слово: {keyword}',
                    fix_line=(f'WebData: {prefix}|{database}|{engine_id}|'
                              f'{str(short_name).replace("|", "/")}'),
                    kind=act.WEB_DATA, recommended=False,
                    classification=CLASS_REVIEW,
                    note='Пользовательский поисковый движок; браузер будет закрыт'))
        except sqlite3.Error:
            continue
        finally:
            connection.close()
    return result


def _defender() -> List[DeepItem]:
    result: List[DeepItem] = []
    exclusions = r'SOFTWARE\Microsoft\Windows Defender\Exclusions'
    for sub in ('Paths', 'Extensions', 'Processes'):
        base = f'{exclusions}\\{sub}'
        display = f'HKLM\\{base}'
        for name in winapi.read_values(winapi.HKLM, base):
            result.append(DeepItem(
                category='Defender', title=f'{display}: [{name}]',
                evidence='Исключение Defender',
                fix_line=f'{display}: [{name}] 0',
                kind=act.REG_VALUE, recommended=False,
                note='Исключение может быть легитимным; удаление обратимо'))
    status = (
        (r'SOFTWARE\Microsoft\Windows Defender\Real-Time Protection',
         'DisableRealtimeMonitoring', 'Отключена защита в реальном времени'),
        (r'SOFTWARE\Microsoft\Windows Defender\Real-Time Protection',
         'DisableBehaviorMonitoring', 'Отключен мониторинг поведения'),
        (r'SOFTWARE\Microsoft\Windows Defender\Real-Time Protection',
         'DisableScriptScanning', 'Отключено сканирование скриптов'),
        (r'SOFTWARE\Microsoft\Windows Defender\Real-Time Protection',
         'DisableIOAVProtection', 'Отключена проверка загружаемых файлов'),
        (r'SOFTWARE\Policies\Microsoft\Windows Defender',
         'DisableAntiSpyware', 'Политика отключает Defender'),
    )
    for base, name, title in status:
        value = winapi.read_value(winapi.HKLM, base, name)
        if value == 1:
            result.append(DeepItem(
                category='Defender', title=title,
                evidence=f'{base}: [{name}] = 1',
                kind=act.MANUAL, recommended=False,
                note='Защиту нужно включать вручную или через политику'))
    return result


def _extension_permissions() -> List[DeepItem]:
    result: List[DeepItem] = []
    high_permissions = {
        '<all_urls>', '*://*/*', 'webRequest', 'webRequestBlocking', 'cookies',
        'proxy', 'management', 'debugger', 'nativeMessaging', 'tabs',
    }
    for profile, prefix in browsers.chromium_profiles():
        if prefix.upper() not in ('CHR', 'EDGE', 'BRAVE', 'YAN'):
            continue
        try:
            data = json.loads((profile / 'Preferences').read_text(
                encoding='utf-8', errors='replace'))
        except (OSError, ValueError):
            continue
        settings = (data.get('extensions') or {}).get('settings') or {}
        for ext_id, item in settings.items():
            if not isinstance(item, dict):
                continue
            if item.get('location') in (1, 5):
                continue
            manifest = item.get('manifest') or {}
            name = manifest.get('name') or item.get('path') or ext_id
            permissions = set(manifest.get('permissions') or []) | \
                set(manifest.get('host_permissions') or [])
            high = sorted(permission for permission in permissions
                          if permission in high_permissions
                          or '<all_urls>' in str(permission)
                          or '*://*/*' in str(permission))
            update_url = item.get('update_url') or manifest.get('update_url')
            if not high and update_url:
                continue
            raw_path = item.get('path')
            if isinstance(raw_path, str) and raw_path:
                path = Path(os.path.expandvars(raw_path))
                if not path.is_absolute():
                    path = profile / path
            else:
                path = profile / 'Extensions' / ext_id
            evidence = []
            if high:
                evidence.append('права: ' + ', '.join(high[:8]))
            if not update_url:
                evidence.append('нет update_url (side-load)')
            result.append(DeepItem(
                category='Расширения браузеров',
                title=f'{prefix}: {name} — {path}',
                evidence='; '.join(evidence),
                fix_line=f'{prefix} Extension: ({name}) - {path}',
                kind=act.EXTENSION, recommended=False,
                note='Расширение с широкими правами или side-load'))
    return result


def _network_connections() -> List[DeepItem]:
    script = (
        "Get-NetTCPConnection -ErrorAction SilentlyContinue | "
        "Where-Object { $_.RemoteAddress -and $_.RemoteAddress -notin "
        "@('0.0.0.0','::','127.0.0.1','::1') } | "
        "Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,"
        "OwningProcess | ConvertTo-Json -Compress")
    result: List[DeepItem] = []
    seen = set()
    for item in _json_list(_powershell_json(script)):
        try:
            pid = int(item.get('OwningProcess') or 0)
        except (TypeError, ValueError):
            continue
        if pid <= 4 or pid in seen:
            continue
        path = winapi.process_image_path(pid)
        if not path or not _user_path(path) or _signed(path):
            continue
        seen.add(pid)
        remote = f'{item.get("RemoteAddress")}:{item.get("RemotePort")}'
        result.append(DeepItem(
            category='Сеть',
            title=f'PID {pid}: {os.path.basename(path)} → {remote}',
            evidence=f'{path}; состояние: {item.get("State")}',
            fix_line=f'ProcessKill: {pid}|{path}',
            kind=act.PROCESS_KILL, recommended=False,
            note='Неподписанный процесс из пользовательской папки'))
    return result


def _public_dns(server: str) -> bool:
    """Публичный DNS: статический частный обычно ставит VPN или роутер."""
    if not server:
        return False
    try:
        return ipaddress.ip_address(server.strip('[]')).is_global
    except ValueError:
        pass
    return not _private_ip(server)


def _static_dns() -> List[DeepItem]:
    """Статически заданные публичные DNS — частая подмена поиска и рекламы."""
    servers = set()
    interfaces = r'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'
    for interface in winapi.enum_keys(winapi.HKLM, interfaces):
        value = winapi.read_value(winapi.HKLM, f'{interfaces}\\{interface}',
                                  'NameServer')
        if not isinstance(value, str):
            continue
        for server in re.split(r'[,\s]+', value.strip()):
            if _public_dns(server):
                servers.add(server)
    if not servers:
        return []
    return [DeepItem(
        category='Сеть', title='DNS: ' + '; '.join(sorted(servers)),
        evidence='Статические публичные DNS-серверы',
        kind=act.MANUAL, recommended=False,
        note='Частные DNS (VPN, роутер) не показываются')]


def _network_settings(users: Sequence[str] = ()) -> List[DeepItem]:
    result: List[DeepItem] = []
    base = r'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    sources = ([(winapi.HKU, f'HKU\\{sid}', f'{sid}\\') for sid in users]
               if users else [(winapi.HKCU, 'HKCU', '')])
    for hive, hive_name, prefix in sources:
        path = prefix + base
        display = f'{hive_name}\\{base}'
        pac = winapi.read_value(hive, path, 'AutoConfigURL')
        if isinstance(pac, str) and pac.strip():
            result.append(DeepItem(
                category='Сеть', title=f'{display}: AutoConfigURL: {pac}',
                evidence='Автонастройка прокси (PAC)',
                fix_line=f'{display}: [AutoConfigURL] {pac}',
                kind=act.REG_VALUE, recommended=False,
                note='PAC может быть корпоративным'))
        enabled = winapi.read_value(hive, path, 'ProxyEnable')
        proxy = winapi.read_value(hive, path, 'ProxyServer')
        if enabled and isinstance(proxy, str) and proxy.strip():
            result.append(DeepItem(
                category='Сеть', title=f'{display}: прокси включён: {proxy}',
                evidence='ProxyEnable=1',
                fix_line=f'Reg: reg add "{display}" /v "ProxyEnable" '
                         '/t REG_DWORD /d "0" /f',
                kind=act.REG_SET, recommended=False,
                note='Прокси может быть корпоративным'))
    result.extend(_static_dns())
    try:
        completed = subprocess.run(
            [winapi.system_tool('netsh.exe'), 'winhttp', 'show', 'proxy'],
            capture_output=True, timeout=30, creationflags=0x08000000)
        raw = completed.stdout or b''
        decoded = [raw.decode(encoding, errors='replace')
                   for encoding in ('utf-8', 'cp866')]
        text = next((value for value in decoded
                     if 'direct access' in value.lower()
                     or 'прямой доступ' in value.lower()),
                    decoded[0]).lower()
    except (OSError, subprocess.SubprocessError):
        text = ''
    if text and 'direct access' not in text and 'прямой доступ' not in text:
        result.append(DeepItem(
            category='Сеть', title='WinHTTP-прокси',
            evidence=text.strip()[:300], kind=act.MANUAL, recommended=False,
            note='Проверьте прокси WinHTTP; сброс — вручную'))
    return result


def _task_metadata() -> List[DeepItem]:
    script = (
        'Get-ScheduledTask | ForEach-Object { $a = @($_.Actions | '
        'Where-Object { $_.Execute })[0]; [pscustomobject]@{ '
        'TaskPath=$_.TaskPath; TaskName=$_.TaskName; Author=$_.Author; '
        'UserId=$_.Principal.UserId; Hidden=[bool]$_.Settings.Hidden; '
        'Execute=if($a){$a.Execute}else{""}; '
        'Arguments=if($a){$a.Arguments}else{""} } } | '
        'ConvertTo-Json -Compress -Depth 4')
    result: List[DeepItem] = []
    for item in _json_list(_powershell_json(script)):
        path = str(item.get('TaskPath') or '\\')
        name = str(item.get('TaskName') or '')
        if not name:
            continue
        execute = str(item.get('Execute') or '')
        arguments = str(item.get('Arguments') or '')
        command = (execute + ' ' + arguments).strip()
        author = str(item.get('Author') or '')
        user = str(item.get('UserId') or '')
        hidden = bool(item.get('Hidden'))
        execute_path, resolve_exists = resolve_command_file(execute)
        if not execute_path:
            execute_path = _expand(execute)
        exists = resolve_exists or (bool(execute_path)
                                    and os.path.isfile(execute_path))
        user_path = _user_path(execute_path)
        temp_path = _temp_download_path(execute_path)
        signed = _signed(execute_path)
        full = (path + name).lstrip('\\')
        is_microsoft = full.lower().startswith('microsoft\\windows\\')
        system_root = os.path.expandvars('%SystemRoot%').lower().rstrip('\\')
        in_system = execute_path.lower().startswith(system_root + '\\')
        suspicious_cmd = bool(command and _SUSPICIOUS.search(command))
        if is_microsoft and in_system:
            suspicious_cmd = False
        masquerade = (is_microsoft and bool(execute_path)
                      and not in_system and not signed)
        hidden_bad = hidden and not is_microsoft and not signed
        metadata_issue = (
            hidden_bad or masquerade or suspicious_cmd
            or (temp_path and not signed)
            or (user_path and not signed and (not exists or suspicious_cmd)))
        if not metadata_issue:
            continue
        line = f'Task: System32\\Tasks\\{full}'
        if command:
            line += f' => {command}'
        evidence = []
        if hidden:
            evidence.append('скрытая задача')
        if masquerade:
            evidence.append('Microsoft-путь, но действие вне System32')
        if author:
            evidence.append(f'автор: {author}')
        if user:
            evidence.append(f'пользователь: {user}')
        if user_path:
            evidence.append('действие в пользовательской папке')
        if not exists:
            evidence.append('файл отсутствует')
        if suspicious_cmd:
            evidence.append('подозрительная команда')
        result.append(DeepItem(
            category='Задачи', title=line, evidence='; '.join(evidence),
            fix_line=line, kind=act.TASK,
            recommended=(masquerade or hidden_bad or suspicious_cmd
                         or (temp_path and (not signed or not exists))
                         or (user_path and not signed and not exists)),
            note='Метаданные задачи; удаление с XML-бэкапом'))
    return result


def _all_tasks(ctx: ScanContext) -> List[DeepItem]:
    result: List[DeepItem] = []
    for line in system.scheduled_tasks(ctx, include_microsoft=True):
        ctx.check_cancel()
        item = _analyze_line(line)
        if item is not None:
            result.append(item)
    return result


def _powershell_json(script: str, timeout: int = 90):
    """Вывод PowerShell-скрипта, разобранный как JSON (None при ошибке)."""
    try:
        completed = subprocess.run(
            [winapi.powershell_exe(), '-NoProfile',
             '-NonInteractive', '-Command', _PS_UTF8 + script],
            capture_output=True, timeout=timeout, creationflags=0x08000000)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning('PowerShell-проверка не выполнена: %s', exc)
        return None
    if completed.returncode != 0:
        detail = completed.stderr.decode('utf-8', errors='replace').strip()
        log.warning('PowerShell-проверка завершилась с кодом %s: %s',
                    completed.returncode, _clip(detail, 300))
        return None
    if not completed.stdout.strip():
        return None
    try:
        return json.loads(completed.stdout.decode('utf-8', errors='replace'))
    except ValueError as exc:
        log.warning('Не удалось разобрать JSON PowerShell-проверки: %s', exc)
        return None


def _json_list(data) -> List[dict]:
    if data is None:
        return []
    items = data if isinstance(data, list) else [data]
    return [item for item in items if isinstance(item, dict)]


def _value_string(value) -> str:
    """Текст значения реестра: строка или список строк через пробел."""
    if isinstance(value, (list, tuple)):
        return ' '.join(str(part).strip() for part in value if str(part).strip())
    if isinstance(value, str):
        return value.strip().strip('\x00').strip()
    return ''


def _string_list(value) -> List[str]:
    parts = value if isinstance(value, (list, tuple)) else [value]
    result: List[str] = []
    for part in parts:
        if not isinstance(part, str):
            continue
        text = part.strip().strip('"').strip()
        if text:
            result.append(text)
    return result


def _in_system_dir(path: str) -> bool:
    root = os.path.expandvars('%SystemRoot%').lower().rstrip('\\')
    lowered = path.lower()
    if lowered == root + '\\explorer.exe':
        return True
    return lowered.startswith((root + '\\system32\\', root + '\\syswow64\\',
                               root + '\\systemapps\\'))


def _in_system_or_program_files(path: str) -> bool:
    if _in_system_dir(path):
        return True
    lowered = path.lower()
    # Короткие имена 8.3 (PROGRA~1) в реестре не разворачиваются без API.
    if re.match(r'^[a-z]:\\progra~[123]\\', lowered):
        return True
    for variable in ('%ProgramFiles%', '%ProgramFiles(x86)%'):
        root = os.path.expandvars(variable).lower().rstrip('\\')
        if not root or '%' in root:
            continue
        if lowered.startswith(root + '\\'):
            return True
    return False


def _payload_flags(raw: str) -> Tuple[str, List[str], bool]:
    """Путь, флаги и «стоит рекомендовать удаление» для ссылки на DLL/EXE."""
    text = _expand(raw)
    if not text:
        return '', [], False
    if text.startswith('{') and text.endswith('}'):
        resolved = _expand(_clsid_dll(text))
        if not resolved:
            return text, ['COM-объект не найден'], False
        text = resolved
    path, exists = resolve_command_file(text)
    if not path:
        path = text
    flags: List[str] = []
    if not exists:
        flags.append('файл отсутствует')
    signed = _signed(path) if exists else False
    if exists and not signed:
        flags.append('нет подписи')
    if _user_path(path):
        flags.append('пользовательский путь')
    recommend = (not exists) or (exists and not signed and _user_path(path))
    return path, flags, recommend


def _private_ip(address: str) -> bool:
    """Частный или служебный IPv4-адрес (не IPv4 считаем нормальным)."""
    parts = address.split('.')
    if len(parts) != 4 or not all(part.isdigit() for part in parts):
        return True
    first, second = int(parts[0]), int(parts[1])
    return (first in (10, 127) or (first == 169 and second == 254)
            or (first == 192 and second == 168)
            or (first == 172 and 16 <= second <= 31)
            or (first == 100 and 64 <= second <= 127))


def _writable_dirs(folders: Sequence[str]) -> set:
    """Папки, куда могут писать обычные пользователи (по ACL)."""
    return {folder for folder in folders if winapi.dir_writable_by_users(folder)}


def _legacy_item(display: str, name: str, raw: str, fix_line: str,
                 kind: str, note: str) -> Optional[DeepItem]:
    path, flags, recommend = _payload_flags(raw)
    if not flags:
        return None
    evidence = ', '.join(flags) + (f' → {path}' if path else '')
    return DeepItem('Устаревшая автозагрузка',
                    f'{display}: [{name}] {_clip(raw, 160)}', evidence,
                    fix_line, kind, recommend, note)


def _legacy_persistence() -> List[DeepItem]:
    """Редко используемые точки автозагрузки: AppCertDlls, Notify и другие."""
    result: List[DeepItem] = []
    for key, name in _LEGACY_VALUES:
        raw = _value_string(winapi.read_value(winapi.HKLM, key, name))
        if not raw:
            continue
        if name == 'BootExecute' and ' '.join(raw.split()).lower() == \
                'autocheck autochk *':
            continue
        display = f'HKLM\\{key}'
        item = _legacy_item(display, name, raw, f'{display}: [{name}] {raw}',
                            act.REG_VALUE, 'Устаревшая точка автозагрузки')
        if item is not None:
            result.append(item)
    for key, note in _LEGACY_VALUE_LISTS:
        display = f'HKLM\\{key}'
        for name, value in winapi.read_values(winapi.HKLM, key).items():
            parts = _string_list(value)
            path = ''
            flags: List[str] = []
            recommend = False
            for part in parts:
                part_path, part_flags, part_recommend = _payload_flags(part)
                if not part_flags:
                    continue
                path = path or part_path
                flags.extend(part_flags)
                recommend = recommend or part_recommend
            if not flags:
                continue
            data = '; '.join(parts)
            result.append(DeepItem(
                category='Устаревшая автозагрузка',
                title=f'{display}: [{name}] {_clip(data, 160)}',
                evidence=', '.join(dict.fromkeys(flags))
                          + (f' → {path}' if path else ''),
                fix_line=f'{display}: [{name}] {data}',
                kind=act.REG_VALUE, recommended=recommend, note=note))
    for key, value_name in _LEGACY_SUBKEYS:
        for sub in winapi.enum_keys(winapi.HKLM, key):
            raw = _value_string(winapi.read_value(
                winapi.HKLM, f'{key}\\{sub}', value_name))
            if not raw:
                continue
            display = f'HKLM\\{key}\\{sub}'
            item = _legacy_item(display, value_name, raw,
                                f'RegKey: {display}', act.REG_KEY,
                                'Устаревшая точка автозагрузки')
            if item is not None:
                result.append(item)
    return result


def _package_dll(name: str) -> str:
    """DLL пакета LSA: явный путь или имя в System32/SysWOW64."""
    text = _expand(name)
    if not text:
        return ''
    root = os.environ.get('SystemRoot', r'C:\Windows')
    if '\\' in text or text.lower().endswith('.dll'):
        if not os.path.isabs(text):
            text = os.path.join(root, text)
        return text if os.path.isfile(text) else ''
    for folder in ('System32', 'SysWOW64', 'System32\\drivers'):
        candidate = os.path.join(root, folder, text + '.dll')
        if os.path.isfile(candidate):
            return candidate
    return ''


def _lsa_extensions() -> List[DeepItem]:
    """Пакеты LSA и поставщики учётных данных."""
    result: List[DeepItem] = []
    key = r'SYSTEM\CurrentControlSet\Control\Lsa'
    for name in _LSA_PACKAGES:
        for entry in _string_list(winapi.read_value(winapi.HKLM, key, name)):
            resolved = _package_dll(entry)
            flags = []
            if not resolved:
                flags.append('DLL не найдена')
            else:
                if not _signed(resolved):
                    flags.append('нет подписи')
                if not _in_system_dir(resolved):
                    flags.append('вне System32')
                if _user_path(resolved):
                    flags.append('пользовательский путь')
            if not flags:
                continue
            result.append(DeepItem(
                category='LSA и учётные данные',
                title=f'LSA {name}: {entry}',
                evidence=', '.join(flags) + (f' → {resolved}' if resolved else ''),
                kind=act.MANUAL, recommended=False,
                note='Пакет LSA участвует во входе в систему; правьте вручную'))
    for base in _CREDENTIAL_BASES:
        for guid in winapi.enum_keys(winapi.HKLM, base):
            raw = _value_string(winapi.read_value(
                winapi.HKLM, f'{base}\\{guid}\\InprocServer32', ''))
            if not raw:
                continue
            path, exists = resolve_command_file(raw)
            flags = []
            if not exists:
                flags.append('файл отсутствует')
            elif not _signed(path):
                flags.append('нет подписи')
            if _user_path(path):
                flags.append('пользовательский путь')
            if not flags:
                continue
            result.append(DeepItem(
                category='LSA и учётные данные',
                title=f'Credential Provider {guid}: {_clip(raw, 160)}',
                evidence=', '.join(flags),
                kind=act.MANUAL, recommended=False,
                note='Поставщик учётных данных; правьте только вручную'))
    return result


def _service_binaries() -> List[DeepItem]:
    """Двоичные файлы служб вне системных каталогов: подпись и ACL папки."""
    base = r'SYSTEM\CurrentControlSet\Services'
    candidates: List[Tuple[str, str, str, bool]] = []
    for name in winapi.enum_keys(winapi.HKLM, base):
        image = winapi.read_value(winapi.HKLM, f'{base}\\{name}', 'ImagePath')
        if not isinstance(image, str) or not image.strip():
            continue
        path, exists = resolve_command_file(image)
        if not path or _in_system_or_program_files(path):
            continue
        candidates.append((name, image, path, exists))
        if len(candidates) >= 200:
            break
    if not candidates:
        return []
    folders = sorted({os.path.dirname(path) for _name, _image, path, exists
                      in candidates
                      if exists and os.path.isdir(os.path.dirname(path))})
    writable = _writable_dirs(folders)
    result: List[DeepItem] = []
    for name, image, path, exists in candidates:
        signed = _signed(path) if exists else False
        writable_dir = os.path.dirname(path) in writable
        if exists and signed and not writable_dir:
            continue
        flags = []
        if not exists:
            flags.append('файл отсутствует')
        else:
            if not signed:
                flags.append('нет подписи')
            if writable_dir:
                flags.append('папка доступна на запись')
        result.append(DeepItem(
            category='Службы и драйверы', title=f'{name}: {_clip(image, 200)}',
            evidence=', '.join(flags), kind=act.MANUAL, recommended=False,
            note='Двоичный файл службы вне системных каталогов'))
    return result


def _process_modules() -> List[DeepItem]:
    """DLL вне системных каталогов, загруженные в процессы."""
    script = (
        "$sys=@($env:SystemRoot,$env:ProgramFiles,${env:ProgramFiles(x86)})"
        "|Where-Object{$_};"
        "Get-Process -ErrorAction SilentlyContinue|ForEach-Object{"
        "$p=$_;try{$img=$p.Path}catch{$img=$null};if(-not $img){return};"
        "try{$mods=@($p.Modules)}catch{return};"
        "foreach($m in $mods){$f=$m.FileName;if(-not $f){continue};"
        "$inSys=$false;"
        "foreach($r in $sys){"
        "if($f.StartsWith($r,[StringComparison]::OrdinalIgnoreCase))"
        "{$inSys=$true}};"
        "if(-not $inSys){[pscustomobject]@{Pid=$p.Id;Process=$p.ProcessName;"
        "Host=$img;Module=$f}}}}|ConvertTo-Json -Compress -Depth 3")
    result: List[DeepItem] = []
    seen = set()
    for entry in _json_list(_powershell_json(script)):
        try:
            pid = int(entry.get('Pid') or 0)
        except (TypeError, ValueError):
            continue
        host = str(entry.get('Host') or '')
        module = str(entry.get('Module') or '')
        process = str(entry.get('Process') or '')
        if pid <= 4 or not host or not module:
            continue
        key = (pid, module.lower())
        if key in seen or len(result) >= 100:
            continue
        seen.add(key)
        system_host = _in_system_dir(host)
        temp_module = _temp_download_path(module)
        if not system_host and \
                os.path.dirname(module).lower() == os.path.dirname(host).lower():
            continue
        signed = _signed(module)
        if not temp_module and (not system_host or signed):
            continue
        flags = []
        if system_host:
            flags.append('загружен в системный процесс')
        if temp_module:
            flags.append('временный путь')
        if not signed:
            flags.append('нет подписи')
        evidence = ', '.join(flags) + f'; хост: {process} — {host}'
        digest = _sha256(module)
        if digest:
            evidence += f'; sha256: {digest[:16]}…'
        result.append(DeepItem(
            category='Модули процессов',
            title=f'PID {pid} ({process}): {module}', evidence=evidence,
            kind=act.MANUAL, recommended=False,
            note='Модуль вне системных каталогов; проверьте перед удалением'))
    return result


def _firewall_rules() -> List[DeepItem]:
    """Входящие разрешающие правила для программ из пользовательских папок."""
    script = (
        "$apps=@{};"
        "Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue|"
        "ForEach-Object{if($_.Program){$apps[$_.InstanceID]=$_.Program}};"
        "Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True "
        "-ErrorAction SilentlyContinue|ForEach-Object{"
        "$p=$apps[$_.InstanceID];if(-not $p){return};"
        "[pscustomobject]@{Name=$_.Name;Display=$_.DisplayName;"
        "Program=$p;Profile=[string]$_.Profile;"
        "Source=[string]$_.PolicyStoreSource}}|"
        "ConvertTo-Json -Compress -Depth 3")
    result: List[DeepItem] = []
    seen = set()
    for entry in _json_list(_powershell_json(script)):
        name = str(entry.get('Name') or '').strip()
        program = _expand(str(entry.get('Program') or ''))
        display = str(entry.get('Display') or '').strip()
        if not name or not program or any(char in name for char in '|[]'):
            continue
        if not re.match(r'^(?:[A-Za-z]:\\|%|\\\\)', program):
            continue
        if _in_system_or_program_files(program):
            continue
        exists = os.path.isfile(program)
        if exists and _signed(program):
            continue
        if name.lower() in seen or len(result) >= 100:
            continue
        seen.add(name.lower())
        flags = ['программа отсутствует'] if not exists else ['нет подписи']
        if _user_path(program):
            flags.append('пользовательский путь')
        profile = str(entry.get('Profile') or '').strip()
        if profile:
            flags.append(f'профиль {profile}')
        source = str(entry.get('Source') or '').strip()
        if source:
            origin = ('локальное правило' if source == 'PersistentStore'
                      else ('групповая политика'
                            if 'group' in source.casefold() else source))
            flags.append(f'источник: {origin}')
        result.append(DeepItem(
            category='Сеть',
            title=f'Входящее правило: {display or name} → {_clip(program, 160)}',
            evidence=', '.join(flags), fix_line=f'FirewallRules: [{name}]',
            kind=act.FIREWALL, recommended=False,
            note='Правило брандмауэра; удаление с бэкапом'))
    return result


def _listening_ports() -> List[DeepItem]:
    """Процессы из пользовательских папок, слушающие внешние интерфейсы."""
    script = (
        "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue|"
        "Where-Object{$_.LocalAddress -in @('0.0.0.0','::')}|"
        "Select-Object LocalPort,OwningProcess|ConvertTo-Json -Compress")
    ports: Dict[int, List[int]] = {}
    for entry in _json_list(_powershell_json(script)):
        try:
            pid = int(entry.get('OwningProcess') or 0)
            port = int(entry.get('LocalPort') or 0)
        except (TypeError, ValueError):
            continue
        if pid <= 4 or port <= 0:
            continue
        ports.setdefault(pid, [])
        if port not in ports[pid]:
            ports[pid].append(port)
    result: List[DeepItem] = []
    for pid in list(ports)[:50]:
        path = winapi.process_image_path(pid)
        if not path or _in_system_or_program_files(path) or _signed(path):
            continue
        if not _user_path(path):
            continue
        listing = ', '.join(str(port) for port in sorted(ports[pid]))
        result.append(DeepItem(
            category='Сеть',
            title=f'PID {pid}: {os.path.basename(path)} слушает порт {listing}',
            evidence=f'{path}; все интерфейсы', kind=act.MANUAL,
            recommended=False,
            note='Неподписанный процесс из пользовательской папки ждёт подключений'))
    return result


def _routes() -> List[DeepItem]:
    """Маршруты по умолчанию через шлюз не из частных диапазонов."""
    script = (
        "Get-NetRoute -DestinationPrefix '0.0.0.0/0' "
        "-ErrorAction SilentlyContinue|"
        "Select-Object NextHop,InterfaceAlias,RouteMetric|"
        "ConvertTo-Json -Compress")
    result: List[DeepItem] = []
    for entry in _json_list(_powershell_json(script)):
        next_hop = str(entry.get('NextHop') or '').strip()
        if not next_hop or next_hop in ('0.0.0.0', '::'):
            continue
        if _private_ip(next_hop):
            continue
        alias = str(entry.get('InterfaceAlias') or '').strip()
        metric = entry.get('RouteMetric')
        evidence = ', '.join(part for part in (
            alias, f'метрика {metric}' if metric is not None else '') if part)
        result.append(DeepItem(
            category='Сеть',
            title=f'Маршрут по умолчанию через внешний шлюз {next_hop}',
            evidence=evidence or 'шлюз не из частных диапазонов',
            kind=act.MANUAL, recommended=False,
            note='Необычный шлюз может означать подмену сети'))
    return result


def _wmi_subscriptions() -> List[DeepItem]:
    """WMI-подписки (персистентность через EventConsumer)."""
    script = (
        "$ns='root\\subscription';$out=@();"
        "Get-CimInstance -Namespace $ns -ClassName CommandLineEventConsumer "
        "-ErrorAction SilentlyContinue|ForEach-Object{"
        "$out+=[pscustomobject]@{Class='CommandLineEventConsumer';"
        "Name=$_.Name;Command=$_.CommandLineTemplate;Working=$_.WorkingDirectory}};"
        "Get-CimInstance -Namespace $ns -ClassName ActiveScriptEventConsumer "
        "-ErrorAction SilentlyContinue|ForEach-Object{"
        "$out+=[pscustomobject]@{Class='ActiveScriptEventConsumer';"
        "Name=$_.Name;Command=$_.ScriptText;Working=''}};"
        "$out|ConvertTo-Json -Compress -Depth 3")
    result: List[DeepItem] = []
    seen = set()
    for entry in _json_list(_powershell_json(script)):
        name = str(entry.get('Name') or '').strip()
        command = str(entry.get('Command') or '').strip()
        klass = str(entry.get('Class') or '')
        if not name or not command:
            continue
        marker = (klass, name.lower())
        if marker in seen:
            continue
        seen.add(marker)
        suspicious = bool(_SUSPICIOUS.search(command))
        path, exists = resolve_command_file(command)
        user_path = bool(path) and _user_path(path)
        missing = bool(path) and not exists and \
            bool(re.match(r'^[A-Za-z]:\\|^%', command.strip('"')))
        if not (suspicious or user_path or missing):
            continue
        flags = []
        if suspicious:
            flags.append('подозрительная команда')
        if user_path:
            flags.append('пользовательский путь')
        if missing:
            flags.append('файл отсутствует')
        result.append(DeepItem(
            category='WMI-подписки',
            title=f'{klass}: {name}',
            evidence=', '.join(flags) + f' → {_clip(command, 200)}',
            kind=act.MANUAL, recommended=False,
            note=('Постоянная WMI-подписка; удаление — вручную: '
                  'Get-CimInstance -Namespace root/subscription -ClassName '
                  f'{klass} -Filter "Name=\'{name}\'" | Remove-CimInstance')))
    return result


def _user_registry_bases(ctx: ScanContext, subkey: str):
    users = ctx.users()
    if users:
        return [(winapi.HKU, f'{sid}\\{subkey}', f'HKU\\{sid}')
                for sid in users]
    return [(winapi.HKCU, subkey, 'HKCU')]


def _environment(ctx: ScanContext) -> List[DeepItem]:
    """Переопределённые пользователем переменные окружения."""
    result: List[DeepItem] = []
    bases = _user_registry_bases(ctx, 'Environment')
    seen = set()
    for hive, key, display in bases:
        for name, value in winapi.read_values(hive, key).items():
            if not isinstance(value, str) or not value.strip():
                continue
            marker = (display, name.upper())
            if marker in seen:
                continue
            seen.add(marker)
            if name.upper() in _ENV_OVERRIDDEN:
                result.append(DeepItem(
                    category='Переменные окружения',
                    title=f'{display}\\{key}: [{name}] {_clip(value, 200)}',
                    evidence='Системная переменная переопределена пользователем',
                    fix_line=f'{display}\\{key}: [{name}] {value}',
                    kind=act.REG_VALUE, recommended=True,
                    note='Удаление вернёт системное значение (бэкап ветки)'))
            elif name.upper() == 'PATHEXT':
                result.append(DeepItem(
                    category='Переменные окружения',
                    title=f'{display}\\{key}: [PATHEXT] {_clip(value, 200)}',
                    evidence='Порядок расширений задан пользователем',
                    kind=act.MANUAL, recommended=False,
                    note='Переопределённый PATHEXT меняет порядок поиска программ'))
            elif name.upper() == 'PATH':
                first = next((part.strip().strip('"') for part in value.split(';')
                              if part.strip()), '')
                if first and _temp_download_path(first):
                    result.append(DeepItem(
                        category='Переменные окружения',
                        title=f'{display}\\{key}: [PATH] {_clip(value, 200)}',
                        evidence=f'Temp/Downloads в начале PATH: {first}',
                        kind=act.MANUAL, recommended=False,
                        note='Каталог в начале PATH перехватывает запуск программ'))
    return result


_PS_PROFILE_NAMES = ('Microsoft.PowerShell_profile.ps1', 'profile.ps1')
_PS_PROFILE_FOLDERS = (('Documents', 'WindowsPowerShell'), ('Documents', 'PowerShell'))
_PS_STRONG = re.compile(
    r'(?i)(?:downloadstring|downloadfile|frombase64string|encodedcommand|'
    r'-enc\b|mshta|certutil|bitsadmin|start-bitstransfer|webclient)')
_PS_IEX = re.compile(r'(?i)(?:\biex\b|invoke-expression)')
_PS_URL = re.compile(r'(?i)(?:https?://|download)')


def _logon_scripts(ctx: ScanContext) -> List[DeepItem]:
    """UserInitMprLogonScript: скрипт входа пользователя."""
    result: List[DeepItem] = []
    bases = _user_registry_bases(ctx, 'Environment')
    for hive, key, display in bases:
        raw = _value_string(winapi.read_value(hive, key,
                                              'UserInitMprLogonScript'))
        if not raw:
            continue
        path, exists = resolve_command_file(raw)
        flags = []
        if not exists:
            flags.append('файл отсутствует')
        if _user_path(path or raw):
            flags.append('пользовательский путь')
        if _SUSPICIOUS.search(raw):
            flags.append('подозрительная команда')
        result.append(DeepItem(
            category='Логон-скрипты',
            title=f'{display}\\{key}: [UserInitMprLogonScript] {_clip(raw, 200)}',
            evidence=', '.join(flags) or 'значение задано',
            fix_line=f'{display}\\{key}: [UserInitMprLogonScript] {raw}',
            kind=act.REG_VALUE, recommended=not exists,
            note='Скрипт выполняется при входе пользователя; удаление обратимо'))
    return result


def _screen_saver(ctx: ScanContext) -> List[DeepItem]:
    """Экранная заставка как точка автозапуска."""
    result: List[DeepItem] = []
    bases = _user_registry_bases(ctx, r'Control Panel\Desktop')
    for hive, key, display in bases:
        raw = _value_string(winapi.read_value(hive, key, 'SCRNSAVE.EXE'))
        if not raw:
            continue
        path, exists = resolve_command_file(raw)
        flags = []
        if not exists:
            flags.append('файл отсутствует')
        if _user_path(path or raw):
            flags.append('пользовательский путь')
        result.append(DeepItem(
            category='Экранная заставка',
            title=f'{display}\\{key}: [SCRNSAVE.EXE] {_clip(raw, 200)}',
            evidence=', '.join(flags) or 'заставка задана вручную',
            fix_line=f'{display}\\{key}: [SCRNSAVE.EXE] {raw}',
            kind=act.REG_VALUE, recommended=not exists,
            note='Файл заставки запускается при блокировке; удаление обратимо'))
    return result


def _pending_renames() -> List[DeepItem]:
    """Отложенные файловые операции на перезагрузку."""
    raw = winapi.read_value(winapi.HKLM, _SESSION, 'PendingFileRenameOperations')
    if not raw:
        return []
    values = raw if isinstance(raw, list) else [str(raw)]
    suspicious = []
    for value in values:
        text = str(value).strip()
        low = text.lower()
        if not text:
            continue
        if any(marker in low for marker in ('\\users\\', '\\temp\\',
                                            '\\appdata\\', '\\downloads\\')):
            suspicious.append(text)
        elif low.endswith(('.exe', '.dll', '.sys', '.bat', '.cmd', '.ps1')):
            suspicious.append(text)
    if not suspicious:
        return []
    return [DeepItem(
        category='Отложенные операции',
        title=(f'HKLM\\{_SESSION}: [PendingFileRenameOperations] '
               f'{_clip("; ".join(suspicious), 200)}'),
        evidence='Файловые операции выполняются при перезагрузке',
        kind=act.MANUAL, recommended=False,
        note='Проверьте вручную: отложенная подмена или удаление файлов')]


def _autologon() -> List[DeepItem]:
    """Автоматический вход и пароль в открытом виде."""
    key = r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    result: List[DeepItem] = []
    auto = _value_string(winapi.read_value(winapi.HKLM, key,
                                           'AutoAdminLogon')).strip()
    if auto.lower() in ('1', 'yes', 'true'):
        result.append(DeepItem(
            category='Автовход',
            title=f'HKLM\\{key}: [AutoAdminLogon] {auto}',
            evidence='Включён автоматический вход в систему',
            fix_line=('Reg: reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT'
                      '\\CurrentVersion\\Winlogon" /v "AutoAdminLogon" '
                      '/t REG_SZ /d "0" /f'),
            kind=act.REG_SET, recommended=False,
            note='Отключит автовход; сохранённый пароль удаляется отдельно'))
    password = _value_string(winapi.read_value(winapi.HKLM, key,
                                               'DefaultPassword')).strip()
    if password:
        result.append(DeepItem(
            category='Автовход',
            title=f'HKLM\\{key}: [DefaultPassword] <скрыт>',
            evidence='Пароль автоматического входа хранится в открытом виде',
            fix_line=f'HKLM\\{key}: [DefaultPassword] ***',
            kind=act.REG_VALUE, recommended=False,
            note='Удаление уберёт сохранённый пароль; значение в отчёт не попадает'))
    return result


def _ps_profiles(ctx: ScanContext) -> List[DeepItem]:
    """Профили PowerShell: скрипт выполняется при каждом запуске."""
    result: List[DeepItem] = []
    seen = set()
    sources = []
    for profile in ctx.profiles.values():
        if not profile:
            continue
        for base in _PS_PROFILE_FOLDERS:
            sources.append((Path(profile).joinpath(*base), _PS_PROFILE_NAMES))
    program_files = Path(os.environ.get('ProgramFiles', r'C:\Program Files'))
    sources.append((program_files / 'PowerShell', ('*/profile.ps1',)))
    system_ps = (Path(os.environ.get('SystemRoot', r'C:\Windows'))
                 / r'System32\WindowsPowerShell\v1.0')
    sources.append((system_ps, ('profile.ps1',)))
    for folder, patterns in sources:
        if not folder.is_dir():
            continue
        for pattern in patterns:
            for path in sorted(folder.glob(pattern)):
                if not path.is_file():
                    continue
                marker = str(path).lower()
                if marker in seen:
                    continue
                seen.add(marker)
                try:
                    text = path.read_text(encoding='utf-8',
                                          errors='replace')[:200_000]
                except OSError:
                    continue
                suspicious = any(
                    _PS_STRONG.search(line)
                    or (_PS_IEX.search(line) and _PS_URL.search(line))
                    for line in text.splitlines())
                if not suspicious:
                    continue
                result.append(DeepItem(
                    category='Профили PowerShell',
                    title=str(path),
                    evidence='Подозрительные команды в профиле PowerShell',
                    fix_line=str(path), kind=act.FILE, recommended=False,
                    classification=CLASS_REVIEW,
                    note='Профиль выполняется при запуске PowerShell; '
                         'удаление в карантин обратимо'))
    return result


def _bcd_flags() -> List[DeepItem]:
    """Загрузочные параметры, ослабляющие защиту."""
    values = bcd.settings()
    result: List[DeepItem] = []
    checks = (
        ('testsigning', 'yes', 'Тестовый режим подписи драйверов включён'),
        ('nointegritychecks', 'yes', 'Проверка целостности драйверов отключена'),
        ('hypervisorlaunchtype', 'off', 'Гипервизор отключён'),
    )
    for key, bad, title in checks:
        value = values.get(key, '')
        if value.strip().lower() != bad:
            continue
        result.append(DeepItem(
            category='BCD', title=f'BCD: {key} {value}',
            evidence=title, kind=act.MANUAL, recommended=False,
            note='Изменение загрузочных параметров — только вручную, bcdedit'))
    return result


# --- перехваты: Winsock, URL-протоколы, SafeBoot, KnownDLLs, кодеки --------

_WINSOCK_CATALOGS = (
    r'SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'
    r'\Protocol_Catalog9\Catalog_Entries',
    r'SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'
    r'\Protocol_Catalog9\Catalog_Entries64',
    r'SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'
    r'\NameSpace_Catalog5\Catalog_Entries',
    r'SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'
    r'\NameSpace_Catalog5\Catalog_Entries64',
)
_WINSOCK_PATH = re.compile(
    rb'(?:[A-Za-z]:\\|%[^%\x00]{1,80}%\\)[^\x00]{2,240}?\.(?:dll|exe)',
                           re.IGNORECASE)
_URL_PROTOCOLS = ('http', 'https', 'ftp', 'mailto', 'ms-settings', 'ms-msdt',
                  'search-ms', 'ms-search', 'ms-windows-store',
                  'ms-appinstaller', 'ms-officecmd')
_SHELL_EXECUTABLES = {'cmd.exe', 'powershell.exe', 'pwsh.exe', 'mshta.exe',
                      'wscript.exe', 'cscript.exe', 'rundll32.exe',
                      'regsvr32.exe'}
_SAFE_BOOT = r'SYSTEM\CurrentControlSet\Control\SafeBoot'
_KNOWN_DLLS = r'SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs'
_DRIVERS32 = r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32'
_UNINSTALL_BASE = r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
_UNINSTALL_X86 = r'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
_PUP_MARKERS = (
    'conduit', 'opencandy', 'searchprotect', 'wajam', 'mywebsearch',
    'babylon', 'relevantknowledge', 'slimware', 'sweetpacks',
    'search engine', 'websearch', 'web search', 'search bar', 'toolbar',
    'browser assistant', 'coupon', 'pc cleaner', 'registry cleaner',
    'driver updater', 'system optimizer', 'clean master',
)
_SYSTEM32_EXT = {'.exe', '.sys', '.scr'}
_RESTRICTION_KEYS = (
    r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
    r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
    r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\WinOldApp',
    r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\ActiveDesktop',
    r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Network',
)
# Значения, которых нет в POLICY_VALUES сканера: те уже ловит GenFix.
_RESTRICTION_VALUES = {
    'NoFolderOptions', 'NoRun', 'NoControlPanel', 'NoDesktop',
    'NoViewContextMenu', 'NoTrayContextMenu', 'NoFileMenu', 'NoWinKeys',
    'NoSecurityTab', 'NoPropertiesMyComputer', 'NoPropertiesRecycleBin',
    'NoDispCPL', 'NoSetTaskbar', 'NoToolbarCustomize', 'NoBandCustomize',
    'NoViewOnDrive', 'DisableMSI',
}
_EOL_MARKERS = (
    ('adobe flash player', 'Flash Player снят с поддержки'),
    ('adobe air', 'Adobe AIR снят с поддержки'),
    ('microsoft silverlight', 'Silverlight снят с поддержки'),
    ('java 7', 'Java 7 снята с поддержки'),
    ('java(tm) 7', 'Java 7 снята с поддержки'),
)
_ASSOCIATION_EXPECTED = {
    '.exe': 'exefile',
    '.com': 'comfile',
    '.bat': 'batfile',
    '.cmd': 'cmdfile',
    '.pif': 'piffile',
    '.scr': 'scrfile',
    '.reg': 'regfile',
}
# Известные уязвимые драйверы (BYOVD): подписаны, но дают ядру произвольный
# доступ. Список по именам файлов, без хешей: имена стабильны.
_VULNERABLE_DRIVERS = {
    'dbutil_2_3.sys', 'gdrv.sys', 'gdrv2.sys', 'rtcore64.sys', 'winio.sys',
    'winio64.sys', 'winio32.sys', 'inpoutx64.sys', 'inpout32.sys',
    'speedfan.sys', 'msio64.sys', 'msio32.sys', 'asio64.sys', 'asio32.sys',
    'atszio.sys', 'phymem.sys', 'hwinfo64.sys', 'hwinfo32.sys',
}


def _command_path(command: str) -> str:
    """Первый файл из командной строки обработчика."""
    text = command.strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        candidate = text[1:end] if end > 0 else text[1:]
    else:
        # Путь без кавычек может содержать пробелы: режем по расширению.
        match = re.search(r'(?i)\.(?:exe|cmd|bat|com)(?=\s|$)', text)
        candidate = text[:match.end()] if match else text.split(' ', 1)[0]
    return _expand(candidate)


def _resolve_tool(path: str) -> str:
    """Найти инструмент без пути: System32, каталог Windows, PATH."""
    if '\\' in path or ':' in path:
        return _expand(path)
    for folder in (os.path.expandvars(r'%SystemRoot%\System32'),
                   os.path.expandvars(r'%SystemRoot%')):
        candidate = os.path.join(folder, path)
        if os.path.isfile(candidate):
            return candidate
    return shutil.which(path) or path


def _suspicious_file(path: str) -> str:
    """Причина внимания к файлу; пустая строка — файл в порядке."""
    if not path:
        return ''
    if not os.path.isfile(path):
        return 'файл отсутствует'
    if _user_path(path) or _temp_download_path(path):
        return 'пользовательский путь'
    if not _in_system_or_program_files(path):
        return 'вне System32 и Program Files'
    return ''


def _winsock() -> List[DeepItem]:
    """Провайдеры Winsock (LSP) вне системных каталогов."""
    result: List[DeepItem] = []
    seen = set()
    for base in _WINSOCK_CATALOGS:
        catalog = base.rsplit('\\', 2)[-2]
        for name in winapi.enum_keys(winapi.HKLM, base):
            key = f'{base}\\{name}'
            raw = winapi.read_value(winapi.HKLM, key, 'LibraryPath')
            if not isinstance(raw, str) or not raw.strip():
                blob = winapi.read_value(winapi.HKLM, key, 'PackedCatalogItem')
                match = (_WINSOCK_PATH.search(blob)
                         if isinstance(blob, bytes) else None)
                raw = match.group(0).decode('latin-1', 'replace') if match else ''
            path = _expand(raw)
            if not path.lower().endswith(('.dll', '.exe')):
                continue
            marker = path.lower()
            if marker in seen:
                continue
            seen.add(marker)
            problem = _suspicious_file(path)
            if not problem and not _signed(path):
                problem = 'файл не подписан'
            if not problem:
                continue
            result.append(DeepItem(
                category='Перехват Winsock',
                title=f'{path}',
                evidence=f'{problem}; каталог {catalog}',
                kind=act.MANUAL, recommended=False,
                note='Провайдер Winsock перехватывает сетевой трафик. Сброс — '
                     'netsh winsock reset: он ломает VPN и LSP антивирусов, '
                     'поэтому только вручную'))
    return result


def _url_protocols(users: Sequence[str] = ()) -> List[DeepItem]:
    """Обработчики URL-протоколов, запускающие неожиданную программу."""
    result: List[DeepItem] = []
    sources = [(winapi.HKLM, 'HKLM', '')]
    if users:
        sources += [(winapi.HKU, f'HKU\\{sid}', f'{sid}\\') for sid in users]
    else:
        sources.append((winapi.HKCU, 'HKCU', ''))
    for hive, hive_name, prefix in sources:
        for protocol in _URL_PROTOCOLS:
            key = f'{prefix}SOFTWARE\\Classes\\{protocol}\\shell\\open\\command'
            command = winapi.read_value(hive, key, '')
            if not isinstance(command, str) or not command.strip():
                continue
            path = _command_path(command)
            executable = os.path.basename(path).casefold()
            problem = _suspicious_file(path)
            signed = _signed(path)
            command_suspicious = bool(_SUSPICIOUS.search(command))
            if (problem and signed and not command_suspicious
                    and executable not in _SHELL_EXECUTABLES):
                problem = ''
            if not problem and executable in _SHELL_EXECUTABLES:
                problem = 'запускает командную оболочку'
            if not problem and command_suspicious:
                problem = 'необычная команда'
            if not problem:
                continue
            fix_line = ''
            note = 'Обработчик протокола изменён; восстановите его вручную'
            kind = act.MANUAL
            recommended = False
            if hive_name != 'HKLM':
                fix_line = (f'RegKey: {hive_name}\\SOFTWARE\\Classes\\'
                            f'{protocol}')
                kind = act.REG_KEY
                note = ('Удаляется пользовательское переопределение протокола; '
                        'системный обработчик остаётся. Проверьте перед '
                        'исправлением: протокол мог зарегистрировать '
                        'установленный вами браузер или клиент')
            result.append(DeepItem(
                category='URL-протоколы',
                title=f'{protocol} ({hive_name}): {_clip(command, 220)}',
                evidence=problem, fix_line=fix_line, kind=kind,
                recommended=recommended, note=note))
    return result


def _safe_boot() -> List[DeepItem]:
    """Разделы и оболочка безопасного режима."""
    result: List[DeepItem] = []
    for mode in ('Minimal', 'Network'):
        entries = winapi.enum_keys(winapi.HKLM, f'{_SAFE_BOOT}\\{mode}')
        if not any(name.casefold() == 'base' for name in entries):
            result.append(DeepItem(
                category='Безопасный режим',
                title=f'SafeBoot\\{mode}: нет ключа Base',
                evidence=f'подключей: {len(entries)}',
                kind=act.MANUAL, recommended=False,
                note='Раздел безопасного режима урезан или удалён; '
                     'восстанавливается вручную'))
    shell = winapi.read_value(winapi.HKLM, _SAFE_BOOT, 'AlternateShell')
    if isinstance(shell, str) and shell.strip() and \
            shell.strip().casefold() != 'cmd.exe':
        result.append(DeepItem(
            category='Безопасный режим',
            title=f'AlternateShell = {_clip(shell, 200)}',
            evidence='оболочка безопасного режима изменена',
            fix_line='Reg: reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control'
                     '\\SafeBoot" /v "AlternateShell" /t REG_SZ '
                     '/d "cmd.exe" /f',
            kind=act.REG_SET, recommended=True,
            note='Стандартная оболочка безопасного режима — cmd.exe'))
    return result


def _known_dlls() -> List[DeepItem]:
    """Значения KnownDLLs с путём или без существующего файла."""
    result: List[DeepItem] = []
    for name, value in winapi.read_values(winapi.HKLM, _KNOWN_DLLS).items():
        if not isinstance(value, str) or not value.strip():
            continue
        text = value.strip()
        # Обычное значение — только имя DLL; путь здесь нетипичен. Отсутствие
        # имени в System32 не признак подмены: часть DLL (ARM-эмуляция)
        # подгружается по требованию.
        if '\\' not in text and ':' not in text:
            continue
        result.append(DeepItem(
            category='Подмена системных DLL',
            title=f'KnownDLLs: {name} = {_clip(text, 200)}',
            evidence='значение содержит путь вместо имени DLL',
            fix_line=f'HKLM\\{_KNOWN_DLLS}: [{name}] {text}',
            kind=act.REG_VALUE, recommended=False,
            note='Удаление значения возвращает стандартную загрузку DLL'))
    return result


def _codecs() -> List[DeepItem]:
    """Кодеки Drivers32 вне системных каталогов."""
    result: List[DeepItem] = []
    system32 = os.path.expandvars(r'%SystemRoot%\System32')
    for view in (winapi.VIEW_64, winapi.VIEW_32):
        for name, value in winapi.read_values(winapi.HKLM, _DRIVERS32,
                                              view).items():
            if not isinstance(value, str) or not value.strip():
                continue
            text = value.strip()
            # Кодек, записанный одним именем, ищется в System32 и является
            # нормой; проверяем только явные пути, которые можно проверить.
            if '\\' not in text and ':' not in text:
                continue
            path = _expand(text)
            if path.lower().startswith(system32.lower() + '\\'):
                continue
            problem = _suspicious_file(path)
            if not problem:
                continue
            result.append(DeepItem(
                category='Кодеки',
                title=f'{name} = {_clip(text, 200)}',
                evidence=problem,
                fix_line=(f'HKLM\\{_DRIVERS32}: [{name}] {text}'
                          if view == winapi.VIEW_64 else ''),
                kind=act.REG_VALUE if view == winapi.VIEW_64 else act.MANUAL,
                recommended=False,
                note=('Удаление значения отключает кодек; 32-битный раздел '
                      'правится только вручную' if view == winapi.VIEW_32 else
                      'Удаление значения обратимо')))
    return result


def _uninstall_sources(users: Sequence[str] = ()) -> List[Tuple[int, str, str, int]]:
    """Ключи Uninstall: HKLM (64/32) и профили пользователей."""
    sources = [
        (winapi.HKLM, _UNINSTALL_BASE,
         r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
         winapi.VIEW_64),
        (winapi.HKLM, _UNINSTALL_BASE,
         r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
         winapi.VIEW_32),
    ]
    if users:
        for sid in users:
            sources.append((
                winapi.HKU,
                rf'{sid}\Software\Microsoft\Windows\CurrentVersion\Uninstall',
                rf'HKU\{sid}\Software\Microsoft\Windows\CurrentVersion'
                r'\Uninstall', winapi.VIEW_64))
    else:
        sources.append((winapi.HKCU, _UNINSTALL_BASE,
                        r'HKCU\Software\Microsoft\Windows\CurrentVersion'
                        r'\Uninstall', winapi.VIEW_64))
    return sources


def _pup_programs(users: Sequence[str] = ()) -> List[DeepItem]:
    """Имена программ, задач и служб, совпадающие с известным adware/PUP."""
    result: List[DeepItem] = []
    seen = set()

    def flag(kind: str, name: str, publisher: str = '') -> None:
        if not name:
            return
        if 'microsoft' in publisher.casefold():
            return
        lowered = name.casefold()
        if not any(marker in lowered for marker in _PUP_MARKERS):
            return
        marker = (kind, lowered)
        if marker in seen:
            return
        seen.add(marker)
        result.append(DeepItem(
            category='PUP-программы', title=f'{kind}: {name}',
            evidence='имя совпадает с известным adware/PUP',
            kind=act.MANUAL, recommended=False,
            note='Удаляйте штатным деинсталлятором: программы и задачи '
                 'автоматически не удаляются'))

    for root, base, _fix, view in _uninstall_sources(users):
        for key in winapi.enum_keys(root, base, view):
            path = f'{base}\\{key}'
            display = winapi.read_value(root, path, 'DisplayName', view)
            publisher = winapi.read_value(root, path, 'Publisher', view) or ''
            if isinstance(display, str):
                flag('Программа', display, publisher)

    tasks = (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
             r'\Schedule\TaskCache\Tree')

    def walk(base: str, depth: int) -> None:
        for name in winapi.enum_keys(winapi.HKLM, base):
            flag('Задача', name)
            if depth < 2:
                walk(f'{base}\\{name}', depth + 1)

    walk(tasks, 0)

    services = r'SYSTEM\CurrentControlSet\Services'
    for name in winapi.enum_keys(winapi.HKLM, services):
        display = winapi.read_value(winapi.HKLM, f'{services}\\{name}',
                                    'DisplayName')
        if isinstance(display, str):
            flag('Служба', display)
    return result


def _broken_uninstall(users: Sequence[str] = ()) -> List[DeepItem]:
    """Записи в списке программ без рабочего деинсталлятора и папки."""
    result: List[DeepItem] = []
    for root, base, fix_base, view in _uninstall_sources(users):
        for key in winapi.enum_keys(root, base, view):
            path = f'{base}\\{key}'
            display = winapi.read_value(root, path, 'DisplayName', view)
            if not isinstance(display, str) or not display.strip():
                continue
            if winapi.read_value(root, path, 'SystemComponent', view) == 1:
                continue
            if winapi.read_value(root, path, 'ParentKeyName', view):
                continue
            uninstall = winapi.read_value(root, path, 'UninstallString', view)
            location = winapi.read_value(root, path, 'InstallLocation', view)
            has_uninstall = isinstance(uninstall, str) and bool(uninstall.strip())
            has_location = isinstance(location, str) and bool(location.strip())
            if not has_uninstall and not has_location:
                # Компоненты драйверов и обновления живут без деинсталлятора:
                # проверять нечего, это не мусор.
                continue
            location_ok = (isinstance(location, str) and bool(location.strip())
                           and os.path.isdir(_expand(location)))
            uninstall_ok = False
            if isinstance(uninstall, str) and uninstall.strip():
                target = _command_path(uninstall)
                if target:
                    target = _resolve_tool(target)
                uninstall_ok = bool(target) and os.path.isfile(target)
            if uninstall_ok or location_ok:
                continue
            result.append(DeepItem(
                category='Битые записи программ',
                title=f'{display} ({fix_base}\\{key})',
                evidence='нет рабочего UninstallString и InstallLocation',
                fix_line=f'RegKey: {fix_base}\\{key}', kind=act.REG_KEY,
                recommended=False,
                note='Удаляется только запись в списке программ; файлы '
                     'программы остаются на диске'))
    return result


def _providers() -> List[DeepItem]:
    """Провайдеры сети, мониторы печати и провайдеры времени."""
    result: List[DeepItem] = []
    system32 = os.path.expandvars(r'%SystemRoot%\System32')

    def check(category: str, title: str, value: str) -> None:
        text = _expand(value)
        path = text if ('\\' in text or ':' in text) else \
            os.path.join(system32, text)
        problem = _suspicious_file(path)
        if not problem:
            return
        result.append(DeepItem(
            category=category, title=title, evidence=problem,
            kind=act.MANUAL, recommended=False,
            note='Отключение провайдера может нарушить сеть или печать; '
                 'правьте вручную'))

    order = winapi.read_value(
        winapi.HKLM, r'SYSTEM\CurrentControlSet\Control\NetworkProvider'
                     r'\Order', 'ProviderOrder')
    if isinstance(order, str):
        # ProviderOrder — имена провайдеров; DLL лежит в их ключе NetworkProvider.
        for name in order.split(','):
            name = name.strip()
            if not name:
                continue
            key = (r'SYSTEM\CurrentControlSet\Services'
                   f'\\{name}\\NetworkProvider')
            path = winapi.read_value(winapi.HKLM, key, 'ProviderPath')
            if isinstance(path, str) and path.strip():
                check('Провайдеры', f'NetworkProvider {name}: {path}', path)

    monitors = (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                r'\Print\Monitors')
    for name in winapi.enum_keys(winapi.HKLM, monitors):
        driver = winapi.read_value(winapi.HKLM, f'{monitors}\\{name}',
                                   'Driver')
        if isinstance(driver, str) and driver.strip():
            check('Провайдеры', f'Монитор печати {name}: {driver}', driver)

    time_providers = (r'SYSTEM\CurrentControlSet\Services\W32Time'
                      r'\TimeProviders')
    for name in winapi.enum_keys(winapi.HKLM, time_providers):
        dll = winapi.read_value(winapi.HKLM, f'{time_providers}\\{name}',
                                'DllName')
        if isinstance(dll, str) and dll.strip():
            check('Провайдеры', f'Провайдер времени {name}: {dll}', dll)
    return result


def _system32_files(root: Optional[Path] = None,
                    ctx: Optional[ScanContext] = None) -> List[DeepItem]:
    """Свежие неподписанные исполняемые файлы в System32."""
    result: List[DeepItem] = []
    root = (Path(root) if root is not None else
            Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32')
    if not root.is_dir():
        return result
    cutoff = time.time() - 30 * 24 * 60 * 60
    examined = 0
    verified = 0
    try:
        entries = list(os.scandir(root))
    except OSError:
        return result
    for entry in entries:
        if examined >= 20000 or verified >= 150 or len(result) >= 50:
            break
        if os.path.splitext(entry.name)[1].lower() not in _SYSTEM32_EXT:
            continue
        try:
            if not entry.is_file():
                continue
            stat = entry.stat()
        except OSError:
            continue
        examined += 1
        if stat.st_mtime < cutoff:
            continue
        verified += 1
        if ctx is not None and (verified == 1 or verified % 10 == 0):
            ctx.step(f'Тщательно: файлы System32 '
                     f'(проверено подписей: {verified})')
        if _signed(entry.path):
            continue
        result.append(DeepItem(
            category='Файлы System32', title=entry.path,
            evidence='недавний файл без цифровой подписи',
            kind=act.MANUAL, recommended=False,
            note='Системные файлы не удаляются автоматически: проверьте '
                 'происхождение файла'))
    return result


def _restrictions(users: Sequence[str] = ()) -> List[DeepItem]:
    """Ограничительные политики, которыми малварь блокирует инструменты."""
    result: List[DeepItem] = []
    sources = [(winapi.HKLM, 'HKLM', '')]
    if users:
        sources += [(winapi.HKU, f'HKU\\{sid}', f'{sid}\\') for sid in users]
    else:
        sources.append((winapi.HKCU, 'HKCU', ''))
    for hive, hive_name, prefix in sources:
        for base in _RESTRICTION_KEYS:
            path = prefix + base
            for name, value in winapi.read_values(hive, path).items():
                if name not in _RESTRICTION_VALUES:
                    continue
                if isinstance(value, int) and value == 0:
                    continue
                result.append(DeepItem(
                    category='Ограничения системы',
                    title=f'{hive_name}\\{base}: [{name}] {value}',
                    evidence='ограничение включено',
                    fix_line=f'{hive_name}\\{base}: [{name}] {value}',
                    kind=act.REG_VALUE, recommended=True,
                    note='Удаление значения возвращает стандартное поведение'))
        explorer = (r'SOFTWARE\Microsoft\Windows\CurrentVersion'
                    r'\Policies\Explorer')
        for list_name in ('RestrictRun', 'DisallowRun'):
            key = f'{prefix}{explorer}\\{list_name}'
            values = winapi.read_values(hive, key)
            if not values:
                continue
            names = ', '.join(str(item) for item in values.values())
            display_key = f'{hive_name}\\{explorer}\\{list_name}'
            result.append(DeepItem(
                category='Ограничения системы',
                title=f'{display_key}: {_clip(names, 200)}',
                evidence='список запрещённых к запуску программ',
                fix_line=f'RegKey: {display_key}',
                kind=act.REG_KEY, recommended=False,
                note='Проверьте список: удаление ключа разрешит запуск этих '
                     'программ'))
    return result


def _empty_uninstall_keys(users: Sequence[str] = ()) -> List[DeepItem]:
    """Ключи Uninstall без значений и подключей — следы удалённых программ."""
    result: List[DeepItem] = []
    for root, base, fix_base, view in _uninstall_sources(users):
        for key in winapi.enum_keys(root, base, view):
            # Пустые ключи с именами вроде AddressBook/IE40 — стандартные
            # разделы Windows; мусор — это записи установленных программ (GUID).
            if not re.fullmatch(r'\{[0-9A-Fa-f-]+\}', key):
                continue
            if winapi.read_values(root, f'{base}\\{key}', view):
                continue
            if winapi.enum_keys(root, f'{base}\\{key}', view):
                continue
            result.append(DeepItem(
                category='Пустые записи программ',
                title=f'{fix_base}\\{key}',
                evidence='ключ без значений и подключей',
                fix_line=f'RegKey: {fix_base}\\{key}', kind=act.REG_KEY,
                recommended=False,
                note='Пустой ключ в списке программ; удаление обратимо'))
    return result


def _hidden_accounts() -> List[DeepItem]:
    """Учётные записи, скрытые из экрана входа."""
    base = (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            r'\SpecialAccounts\UserList')
    result: List[DeepItem] = []
    system_names = {'defaultaccount', 'wdagutilityaccount'}
    for name, value in winapi.read_values(winapi.HKLM, base).items():
        if not isinstance(value, int) or value != 0:
            continue
        if name.casefold() in system_names:
            continue
        result.append(DeepItem(
            category='Учётные записи',
            title=f'Скрыта учётная запись: {name}',
            evidence='SpecialAccounts\\UserList = 0',
            fix_line=f'HKLM\\{base}: [{name}] 0', kind=act.REG_VALUE,
            recommended=False,
            note='Учётная запись скрыта с экрана входа; удаление значения '
                 'вернёт её в список'))
    return result


def _eol_software(users: Sequence[str] = ()) -> List[DeepItem]:
    """Установленные программы, снятые с поддержки."""
    result: List[DeepItem] = []
    seen = set()
    for root, base, _fix, view in _uninstall_sources(users):
        for key in winapi.enum_keys(root, base, view):
            display = winapi.read_value(root, f'{base}\\{key}', 'DisplayName',
                                        view)
            if not isinstance(display, str):
                continue
            lowered = display.casefold()
            for marker, reason in _EOL_MARKERS:
                if marker not in lowered:
                    continue
                if display.casefold() in seen:
                    break
                seen.add(display.casefold())
                result.append(DeepItem(
                    category='Устаревшее ПО', title=display, evidence=reason,
                    kind=act.MANUAL, recommended=False,
                    note='Удалите программу штатным деинсталлятором или '
                         'обновите её'))
                break
    return result


def _security_services() -> List[DeepItem]:
    """Отключённые службы защиты и политика отключения Defender."""
    result: List[DeepItem] = []
    services = r'SYSTEM\CurrentControlSet\Services'
    checks = (
        ('mpssvc', 'Брандмауэр Windows', True),
        ('WinDefend', 'Microsoft Defender', False),
    )
    for name, label, fixable in checks:
        start = winapi.read_value(winapi.HKLM, f'{services}\\{name}', 'Start')
        if start != 4:
            continue
        result.append(DeepItem(
            category='Защита системы',
            title=f'Служба «{label}» отключена ({name})',
            evidence='Start = 4',
            fix_line=(f'Reg: reg add "HKLM\\{services}\\{name}" /v "Start" '
                      '/t REG_DWORD /d "2" /f' if fixable else ''),
            kind=act.REG_SET if fixable else act.MANUAL,
            recommended=fixable,
            note=('Включение службы восстанавливает фильтрацию трафика' if fixable
                  else 'Defender мог быть отключён сторонним антивирусом — '
                       'проверьте, есть ли другая защита')))
    policy = r'SOFTWARE\Policies\Microsoft\Windows Defender'
    value = winapi.read_value(winapi.HKLM, policy, 'DisableAntiSpyware')
    if isinstance(value, int) and value == 1:
        result.append(DeepItem(
            category='Защита системы',
            title='Defender отключён политикой DisableAntiSpyware',
            evidence='HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender',
            fix_line=f'HKLM\\{policy}: [DisableAntiSpyware] 1',
            kind=act.REG_VALUE, recommended=False,
            note='Часто это делает сторонний антивирус; удаление значения '
                 'вернёт Defender, если другого антивируса нет'))
    return result


def _associations() -> List[DeepItem]:
    """Подмена ProgID и обработчика для исполняемых расширений."""
    result: List[DeepItem] = []
    classes = r'SOFTWARE\Classes'
    for ext, expected in _ASSOCIATION_EXPECTED.items():
        key = f'{classes}\\{ext}'
        current = winapi.read_value(winapi.HKLM, key, '')
        problems: List[str] = []
        if not isinstance(current, str) or not current.strip():
            problems.append('ProgID не задан')
            current = ''
        elif current.casefold() != expected.casefold():
            problems.append(f'ProgID «{current}» вместо «{expected}»')
        if current:
            command = winapi.read_value(
                winapi.HKLM,
                f'{classes}\\{current}\\shell\\open\\command', '')
            if isinstance(command, str) and command.strip():
                if '%1' not in command:
                    problems.append('команда не передаёт %1')
                elif not command.lstrip('"').startswith('%1'):
                    path = _command_path(command)
                    if path:
                        path = _resolve_tool(path)
                    if path and (_user_path(path) or _temp_download_path(path)
                                 or not os.path.isfile(path)):
                        problems.append('обработчик вне системы или отсутствует')
        if not problems:
            continue
        fix_line = ''
        kind = act.MANUAL
        recommended = False
        note = 'Проверьте ассоциацию вручную: «Параметры» → «Приложения по ' \
               'умолчанию»'
        if isinstance(current, str) and current.casefold() != expected.casefold():
            fix_line = (f'Reg: reg add "HKLM\\{key}" /v "" /t REG_SZ '
                        f'/d "{expected}" /f')
            kind = act.REG_SET
            recommended = True
            note = 'Возвращается стандартный обработчик расширения'
        result.append(DeepItem(
            category='Ассоциации файлов', title=f'{ext}: {"; ".join(problems)}',
            evidence='ассоциация изменена', fix_line=fix_line, kind=kind,
            recommended=recommended, note=note))
    return result


def _vulnerable_drivers() -> List[DeepItem]:
    """Драйверы из списка известных уязвимых (BYOVD)."""
    result: List[DeepItem] = []
    services = r'SYSTEM\CurrentControlSet\Services'
    for name in winapi.enum_keys(winapi.HKLM, services):
        key = f'{services}\\{name}'
        image = winapi.read_value(winapi.HKLM, key, 'ImagePath')
        if not isinstance(image, str) or not image.strip():
            continue
        base = os.path.basename(_expand(image)).casefold()
        if base not in _VULNERABLE_DRIVERS:
            continue
        start = winapi.read_value(winapi.HKLM, key, 'Start')
        result.append(DeepItem(
            category='Уязвимые драйверы',
            title=f'{name}: {_clip(image, 220)}',
            evidence='известный уязвимый драйвер (BYOVD)',
            kind=act.MANUAL, recommended=False,
            note=('Обновите или удалите программу, которой принадлежит драйвер. '
                  f'Служба: Start={start}')))
    return result


def _pup_leftovers() -> List[DeepItem]:
    """Папки с adware-именами в пользовательских каталогах."""
    result: List[DeepItem] = []
    seen = set()
    roots = [os.environ.get(name, '') for name in
             ('ProgramData', 'LOCALAPPDATA', 'APPDATA', 'TEMP')]
    for root in roots:
        root = os.path.expandvars(root)
        if not root or not os.path.isdir(root):
            continue
        try:
            entries = list(os.scandir(root))
        except OSError:
            continue
        for entry in entries:
            try:
                if not entry.is_dir():
                    continue
            except OSError:
                continue
            lowered = entry.name.casefold()
            if not any(marker in lowered for marker in _PUP_MARKERS):
                continue
            marker = entry.path.casefold()
            if marker in seen:
                continue
            seen.add(marker)
            result.append(DeepItem(
                category='Остатки PUP', title=entry.path,
                evidence='папка с adware-именем',
                kind=act.MANUAL, recommended=False,
                note='Проверьте папку вручную: в ней могут быть данные '
                     'установленной программы'))
    return result


_ACCESSIBILITY_TOOLS = ('sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe',
                        'narrator.exe')
_DOUBLE_EXT = re.compile(
    r'(?i)\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|zip|rar|7z|mp3|mp4)'
    r'\.(?:exe|scr|bat|cmd|com|pif|lnk|js|vbs|hta|ps1)$')


def _accessibility_backdoor() -> List[DeepItem]:
    """Подмена средств доступности: бэкдор с экрана входа."""
    result: List[DeepItem] = []
    ifeo = (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            r'\Image File Execution Options')
    system32 = os.path.expandvars(r'%SystemRoot%\System32')
    for name in _ACCESSIBILITY_TOOLS:
        debugger = winapi.read_value(winapi.HKLM, f'{ifeo}\\{name}', 'Debugger')
        if isinstance(debugger, str) and debugger.strip():
            result.append(DeepItem(
                category='Подмена средств доступности',
                title=f'{name}: Debugger={_clip(debugger, 200)}',
                evidence='средство доступности запускает другую программу',
                fix_line=f'RegKey: HKLM\\{ifeo}\\{name}',
                kind=act.REG_KEY, recommended=True,
                note='Удаление ключа возвращает стандартное средство '
                     'доступности'))
        path = os.path.join(system32, name)
        if os.path.isfile(path) and not _signed(path):
            result.append(DeepItem(
                category='Подмена средств доступности',
                title=f'{path}: файл без цифровой подписи',
                evidence='системный файл заменён',
                kind=act.MANUAL, recommended=False,
                note='Проверьте файл: подмена sethc/utilman даёт вход в систему '
                     'в обход пароля'))
    return result


def _amsi_providers() -> List[DeepItem]:
    """Провайдеры AMSI вне системных каталогов."""
    result: List[DeepItem] = []
    base = r'SOFTWARE\Microsoft\AMSI\Providers'
    for guid in winapi.enum_keys(winapi.HKLM, base):
        key = f'SOFTWARE\\Classes\\CLSID\\{guid}\\InprocServer32'
        dll = winapi.read_value(winapi.HKLM, key, '')
        if not isinstance(dll, str) or not dll.strip():
            continue
        path = _expand(dll)
        if '\\windows defender\\' in path.casefold() or _signed(path):
            # Штатный провайдер Defender подписан и лежит в ProgramData.
            continue
        problem = _suspicious_file(path)
        if not problem:
            continue
        result.append(DeepItem(
            category='Провайдеры AMSI',
            title=f'{guid}: {_clip(dll, 220)}',
            evidence=problem, kind=act.MANUAL, recommended=False,
            note='Провайдер AMSI подключается к сканированию скриптов; '
                 'посторонний провайдер может его отключать'))
    return result


def _netsh_helpers() -> List[DeepItem]:
    """DLL-помощники netsh."""
    result: List[DeepItem] = []
    base = r'SOFTWARE\Microsoft\NetSh'
    for name, value in winapi.read_values(winapi.HKLM, base).items():
        if not isinstance(value, str) or not value.strip():
            continue
        problem = _suspicious_file(_resolve_tool(value))
        if not problem:
            continue
        result.append(DeepItem(
            category='Помощники netsh',
            title=f'{name}: {_clip(value, 220)}',
            evidence=problem, kind=act.MANUAL, recommended=False,
            note='DLL загружается при каждом запуске netsh.exe'))
    return result


def _command_autorun() -> List[DeepItem]:
    """AutoRun командной строки."""
    result: List[DeepItem] = []
    key = r'Software\Microsoft\Command Processor'
    for hive, hive_name in ((winapi.HKLM, 'HKLM'), (winapi.HKCU, 'HKCU')):
        value = winapi.read_value(hive, key, 'AutoRun')
        if not isinstance(value, str) or not value.strip():
            continue
        result.append(DeepItem(
            category='Автозапуск команд',
            title=f'{hive_name}: {_clip(value, 220)}',
            evidence='AutoRun выполняется при каждом запуске cmd.exe',
            fix_line=f'{hive_name}\\{key}: [AutoRun] {value}',
            kind=act.REG_VALUE, recommended=False,
            note='Удаление значения возвращает обычный запуск cmd.exe'))
    return result


def _app_paths() -> List[DeepItem]:
    """Подмена обработчиков в App Paths."""
    result: List[DeepItem] = []
    base = r'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths'
    for name in winapi.enum_keys(winapi.HKLM, base):
        value = winapi.read_value(winapi.HKLM, f'{base}\\{name}', '')
        if not isinstance(value, str) or not value.strip():
            continue
        problem = _suspicious_file(_expand(value))
        if not problem:
            continue
        result.append(DeepItem(
            category='App Paths',
            title=f'{name}: {_clip(value, 220)}',
            evidence=problem, kind=act.MANUAL, recommended=False,
            note='App Paths подменяет программу, которую запускают по имени'))
    return result


def _run_ex_keys() -> List[DeepItem]:
    """RunEx и RunOnceEx — отдельные ключи автозапуска."""
    result: List[DeepItem] = []
    base = r'SOFTWARE\Microsoft\Windows\CurrentVersion'
    for sub in ('RunEx', 'RunOnceEx'):
        key = f'{base}\\{sub}'
        for name, value in winapi.read_values(winapi.HKLM, key).items():
            if not isinstance(value, str) or not value.strip():
                continue
            result.append(DeepItem(
                category='Автозагрузка RunEx',
                title=f'{sub}: [{name}] {_clip(value, 200)}',
                evidence='запись автозапуска в ключе RunEx/RunOnceEx',
                fix_line=f'HKLM\\{key}: [{name}] {value}',
                kind=act.REG_VALUE, recommended=False,
                note='Удаление значения обратимо'))
    return result


def _dotnet_startup_hooks(users: Sequence[str] = ()) -> List[DeepItem]:
    """Переменная DOTNET_STARTUP_HOOKS."""
    result: List[DeepItem] = []
    machine = (r'SYSTEM\CurrentControlSet\Control\Session Manager'
               + r'\Environment')
    sources = [(winapi.HKLM, r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment',
                machine)]
    if users:
        for sid in users:
            sources.append((winapi.HKU, f'HKU\\{sid}\\Environment',
                            f'{sid}\\Environment'))
    else:
        sources.append((winapi.HKCU, 'HKCU\\Environment', 'Environment'))
    for hive, display, path in sources:
        value = winapi.read_value(hive, path, 'DOTNET_STARTUP_HOOKS')
        if not isinstance(value, str) or not value.strip():
            continue
        result.append(DeepItem(
            category='Закрепление в .NET',
            title=f'{display}: {_clip(value, 220)}',
            evidence='DOTNET_STARTUP_HOOKS загружает DLL в .NET-процессы',
            fix_line=f'{display}: [DOTNET_STARTUP_HOOKS] {value}',
            kind=act.REG_VALUE, recommended=False,
            note='Удаление переменной обратимо'))
    return result


def _defender_status() -> List[DeepItem]:
    """Tamper Protection и возраст сигнатур Defender."""
    data = _powershell_json(
        'Get-MpComputerStatus | Select-Object IsTamperProtected,'
        'RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json',
        timeout=30)
    if not isinstance(data, dict):
        return []
    result: List[DeepItem] = []
    if data.get('IsTamperProtected') is False:
        result.append(DeepItem(
            category='Защита системы',
            title='Defender: Tamper Protection выключен',
            evidence='IsTamperProtected = False',
            kind=act.MANUAL, recommended=False,
            note='Без защиты от изменений сторонняя программа может отключить '
                 'Defender'))
    age = data.get('AntivirusSignatureAge')
    if isinstance(age, int) and age > 7:
        result.append(DeepItem(
            category='Защита системы',
            title=f'Defender: сигнатуры старше {age} дн.',
            evidence='AntivirusSignatureAge',
            kind=act.MANUAL, recommended=False,
            note='Обновите определения в Центре обновления Windows'))
    if data.get('RealTimeProtectionEnabled') is False:
        result.append(DeepItem(
            category='Защита системы',
            title='Defender: защита в реальном времени выключена',
            evidence='RealTimeProtectionEnabled = False',
            kind=act.MANUAL, recommended=False,
            note='Если установлен сторонний антивирус, это нормально'))
    return result


_RARE_POINTS = (
    (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'Load',
     'Загрузка оболочки'),
    (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'MPNotify',
     'MPNotify'),
    (r'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services',
     'InitialProgram', 'InitialProgram RDP'),
    (r'SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd',
     'StartupPrograms', 'StartupPrograms RDP'),
    (r'SYSTEM\CurrentControlSet\Control\BootVerificationProgram', 'ImagePath',
     'BootVerificationProgram'),
    (r'SYSTEM\CurrentControlSet\Control\Session Manager', 'PlatformExecute',
     'PlatformExecute'),
    (r'SOFTWARE\Microsoft\Windows\Windows Error Reporting', 'Debugger',
     'WER Debugger'),
    (r'SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs',
     'ReflectDebugger', 'WER ReflectDebugger'),
    (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'Debugger',
     'AeDebug'),
    (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags'
     r'\TelemetryController', 'Command', 'TelemetryController'),
    (r'SYSTEM\CurrentControlSet\Services\DNS\Parameters',
     'ServerLevelPluginDll', 'DNS plugin'),
)


def _rare_persistence() -> List[DeepItem]:
    """Редкие точки закрепления из списка PersistenceSniper."""
    result: List[DeepItem] = []
    for path, name, label in _RARE_POINTS:
        value = winapi.read_value(winapi.HKLM, path, name)
        if not isinstance(value, str) or not value.strip():
            continue
        # Значение может быть списком команд через запятую или точку с запятой.
        parts = re.split(r'[,;]', value) if any(sep in value for sep in ',;') \
            else [value]
        problem = ''
        for part in parts:
            part = part.strip()
            if not part:
                continue
            problem = _suspicious_file(_resolve_tool(_command_path(part)))
            if problem:
                break
        if not problem:
            continue
        result.append(DeepItem(
            category='Редкие точки закрепления',
            title=f'{label}: {_clip(value, 220)}',
            evidence=problem, kind=act.MANUAL, recommended=False,
            note='Проверьте значение вручную: точка используется редко и '
                 'обычно пуста'))
    gpo = (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
           r'\Winlogon\GPExtensions')
    for guid in winapi.enum_keys(winapi.HKLM, gpo):
        dll = winapi.read_value(winapi.HKLM, f'{gpo}\\{guid}', 'DllName')
        if not isinstance(dll, str) or not dll.strip():
            continue
        problem = _suspicious_file(_resolve_tool(_expand(dll)))
        if not problem:
            continue
        result.append(DeepItem(
            category='Редкие точки закрепления',
            title=f'GPO Extensions {guid}: {_clip(dll, 220)}',
            evidence=problem, kind=act.MANUAL, recommended=False,
            note='DLL загружается службой групповых политик'))
    return result


def _motw_url(path: str) -> str:
    """URL из Zone.Identifier, если файл скачан из интернета."""
    try:
        with open(path + ':Zone.Identifier', 'r', encoding='utf-8',
                  errors='replace') as handle:
            text = handle.read(4000)
    except OSError:
        return ''
    if 'ZoneId=3' not in text:
        return ''
    match = re.search(r'HostUrl=(\S+)', text)
    return match.group(1) if match else 'отметка интернета'


def _autorun_traps(ctx: ScanContext) -> List[DeepItem]:
    """Двойные расширения, RTL и отметка интернета в записях автозапуска."""
    result: List[DeepItem] = []
    seen = set()
    sources = [
        ('HKLM', winapi.HKLM,
         r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', winapi.VIEW_64),
        ('HKLM-x32', winapi.HKLM,
         r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', winapi.VIEW_32),
        ('HKCU', winapi.HKCU,
         r'Software\Microsoft\Windows\CurrentVersion\Run', winapi.VIEW_64),
    ]
    for sid in ctx.users():
        sources.append((
            rf'HKU\{sid}', winapi.HKU,
            rf'{sid}\Software\Microsoft\Windows\CurrentVersion\Run',
            winapi.VIEW_64))
    for label, hive, base, view in sources:
        for name, value in winapi.read_values(hive, base, view).items():
            if not isinstance(value, str) or not value.strip():
                continue
            path = _command_path(value)
            if not path:
                continue
            marker = path.casefold()
            if marker in seen:
                continue
            seen.add(marker)
            problems: List[str] = []
            if _DOUBLE_EXT.search(os.path.basename(path)):
                problems.append('двойное расширение')
            if '\u202e' in value:
                problems.append('RTL-переопределение имени')
            url = _motw_url(path)
            if url:
                problems.append(f'скачан из интернета: {url}')
            if not problems:
                continue
            result.append(DeepItem(
                category='Ловушки автозапуска',
                title=f'{label}: [{name}] {_clip(value, 200)}',
                evidence='; '.join(problems),
                kind=act.MANUAL, recommended=False,
                note='Проверьте запись: имя или происхождение файла обманчивы'))
    return result


# Быстрые проверки: только чтение реестра, без обхода файловой системы. Идут в
# стандартном сканировании, отдельной галочкой «Быстрые проверки».
# Третий элемент кортежа: принимает ли проверка список профилей пользователей.
QUICK_CHECKS = (
    ('Быстро: Winsock', _winsock, False),
    ('Быстро: URL-протоколы', _url_protocols, True),
    ('Быстро: безопасный режим', _safe_boot, False),
    ('Быстро: KnownDLLs', _known_dlls, False),
    ('Быстро: кодеки', _codecs, False),
    ('Быстро: PUP-программы', _pup_programs, True),
    ('Быстро: битые записи программ', _broken_uninstall, True),
    ('Быстро: провайдеры', _providers, False),
    ('Быстро: ограничения системы', _restrictions, True),
    ('Быстро: пустые записи программ', _empty_uninstall_keys, True),
    ('Быстро: скрытые учётные записи', _hidden_accounts, False),
    ('Быстро: устаревшее ПО', _eol_software, True),
    ('Быстро: службы защиты', _security_services, False),
    ('Быстро: уязвимые драйверы', _vulnerable_drivers, False),
    ('Быстро: средства доступности', _accessibility_backdoor, False),
    ('Быстро: провайдеры AMSI', _amsi_providers, False),
    ('Быстро: помощники netsh', _netsh_helpers, False),
    ('Быстро: AutoRun командной строки', _command_autorun, False),
    ('Быстро: App Paths', _app_paths, False),
    ('Быстро: RunEx', _run_ex_keys, False),
    ('Быстро: .NET startup hooks', _dotnet_startup_hooks, True),
    ('Быстро: состояние Defender', _defender_status, False),
)


def collect_quick(users: Sequence[str] = (),
                  cancel: Optional[Callable[[], None]] = None) -> List[DeepItem]:
    """Проверки без тщательного сканирования; users — профили для Uninstall."""
    result: List[DeepItem] = []
    for label, check, with_users in QUICK_CHECKS:
        if cancel is not None:
            cancel()
        try:
            result.extend(check(users) if with_users else check())
        except Exception as exc:  # noqa: BLE001 - один раздел не должен рвать скан
            log.warning('Проверка «%s» не выполнена: %s', label, exc)
    return result


def collect(ctx: ScanContext) -> List[DeepItem]:
    """Собрать дополнительные записи для тщательного режима."""
    result: List[DeepItem] = []
    checks = (
        ('Тщательно: COM', _com_hijacks),
        ('Тщательно: политики браузеров',
         lambda _ctx: _browser_policies(_ctx.users())),
        ('Тщательно: политики Firefox', lambda _ctx: _firefox_policy_files()),
        ('Тщательно: ярлыки браузеров', _browser_shortcuts),
        ('Тщательно: SvcHost', lambda _ctx: _svchost_services()),
        ('Тщательно: корни дисков', lambda _ctx: _disk_roots()),
        ('Тщательно: процессы', lambda _ctx: _processes(_ctx)),
        ('Тщательно: BITS', lambda _ctx: _bits_jobs()),
        ('Тщательно: расширения оболочки', lambda _ctx: _shell_extensions()),
        ('Тщательно: свежие файлы', lambda _ctx: _recent_files(_ctx)),
        ('Тщательно: пути служб', lambda _ctx: _unquoted_services()),
        ('Тщательно: поисковые движки', lambda _ctx: _web_data()),
        ('Тщательно: Native Messaging', lambda _ctx: _native_hosts()),
        ('Тщательно: Defender', lambda _ctx: _defender()),
        ('Тщательно: права расширений', lambda _ctx: _extension_permissions()),
        ('Тщательно: сетевые соединения', lambda _ctx: _network_connections()),
        ('Тщательно: сеть', lambda _ctx: _network_settings(_ctx.users())),
        ('Тщательно: метаданные задач', lambda _ctx: _task_metadata()),
        ('Тщательно: все задачи', _all_tasks),
        ('Тщательно: устаревшая автозагрузка',
         lambda _ctx: _legacy_persistence()),
        ('Тщательно: LSA', lambda _ctx: _lsa_extensions()),
        ('Тщательно: двоичные файлы служб', lambda _ctx: _service_binaries()),
        ('Тщательно: модули процессов', lambda _ctx: _process_modules()),
        ('Тщательно: правила брандмауэра', lambda _ctx: _firewall_rules()),
        ('Тщательно: порты', lambda _ctx: _listening_ports()),
        ('Тщательно: маршруты', lambda _ctx: _routes()),
        ('Тщательно: WMI-подписки', lambda _ctx: _wmi_subscriptions()),
        ('Тщательно: переменные окружения', _environment),
        ('Тщательно: логон-скрипты', _logon_scripts),
        ('Тщательно: экранная заставка', _screen_saver),
        ('Тщательно: отложенные операции', lambda _ctx: _pending_renames()),
        ('Тщательно: автовход', lambda _ctx: _autologon()),
        ('Тщательно: профили PowerShell', _ps_profiles),
        ('Тщательно: BCD-флаги', lambda _ctx: _bcd_flags()),
        ('Тщательно: файлы System32', lambda _ctx: _system32_files(ctx=_ctx)),
        ('Тщательно: ассоциации файлов', lambda _ctx: _associations()),
        ('Тщательно: остатки PUP', lambda _ctx: _pup_leftovers()),
        ('Тщательно: редкие точки закрепления',
         lambda _ctx: _rare_persistence()),
        ('Тщательно: ловушки автозапуска', _autorun_traps),
    )
    for label, check in checks:
        ctx.step(label)
        ctx.check_cancel()
        try:
            result.extend(check(ctx))
        except ScanCancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - один раздел не должен рвать скан
            log.warning('Тщательная проверка «%s» не выполнена: %s', label, exc)
    seen = {}
    unique: List[DeepItem] = []
    for item in result:
        if item.kind == act.TASK:
            match = re.match(
                r'Task:\s*(?:\{[0-9A-Fa-f-]+\}\s*-\s*)?(.+?)(?:\s*=>|$)',
                item.title)
            name = (re.sub(r'^.*?System32\\Tasks\\', '', match.group(1).strip(),
                           flags=re.IGNORECASE).strip('\\').casefold()
                    if match else '')
            marker = ('task', name) if name else (
                item.category, item.fix_line or item.title)
        else:
            marker = (item.category, item.fix_line or item.title)
        if marker in seen:
            index = seen[marker]
            if item.recommended and not unique[index].recommended:
                unique[index] = item
            continue
        seen[marker] = len(unique)
        unique.append(item)
    return unique
