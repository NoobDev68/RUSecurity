"""Правка настроек браузеров: поиск, домашняя страница, стартовые вкладки.

Правятся файлы профилей: `Preferences` и `Secure Preferences` у Chromium и
`prefs.js` у Firefox. Копию файла перед изменением делает фиксер, поэтому
изменение обратимо. Браузер перед правкой закрывается: иначе он перезапишет
настройки из памяти при выходе.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import time
from ctypes import wintypes
from pathlib import Path
from typing import Callable, List, Tuple

from ..core import winapi

CHROMIUM_DIRS = {
    'CHR': r'Google\Chrome\User Data',
    'Edge': r'Microsoft\Edge\User Data',
    'Brave': r'BraveSoftware\Brave-Browser\User Data',
    'YAN': r'Yandex\YandexBrowser\User Data',
}

PROCESSES = {
    'CHR': ('chrome.exe',),
    'Edge': ('msedge.exe',),
    'Brave': ('brave.exe',),
    'YAN': ('browser.exe',),
    'FF': ('firefox.exe',),
}

_SEARCH_SETTINGS = {'defaultsearchurl', 'defaultsearchkeyword'}
_SEARCH_KEYS = ('default_search_provider', 'default_search_provider_data')
_HOMEPAGE_KEYS = ('homepage', 'homepage_is_newtabpage')
_CHROMIUM_FILES = ('Preferences', 'Secure Preferences')
_IMAGE_MARKERS = {
    'CHR': (r'\google\chrome\application\chrome.exe',),
    'Edge': (r'\microsoft\edge\application\msedge.exe',),
    'Brave': (r'\bravesoftware\brave-browser\application\brave.exe',),
    'YAN': (r'\yandex\yandexbrowser\application\browser.exe',),
    'FF': (r'\mozilla firefox\firefox.exe',),
}

_PREF_HOMEPAGE = re.compile(
    r'user_pref\(\s*"browser\.startup\.homepage"\s*,\s*'
    r'"(?:[^"\\]|\\.)*"\s*\)\s*;')
_PREF_HOMEPAGE_VALUE = re.compile(
    r'user_pref\(\s*"browser\.startup\.homepage"\s*,\s*'
    r'"((?:[^"\\]|\\.)*)"\s*\)\s*;')


def _browser_dir(prefix: str) -> str:
    for key, value in CHROMIUM_DIRS.items():
        if key.casefold() == prefix.casefold():
            return value
    return ''


def _expected(url: str) -> str:
    """Отчёт хранит URL в defang-виде (hxxp://), сравниваем с настоящим."""
    low = url.lower()
    if low.startswith('hxxp://'):
        return 'http://' + url[7:]
    if low.startswith('hxxps://'):
        return 'https://' + url[8:]
    return url


def _same(current: str, url: str) -> bool:
    return (current.strip().rstrip('/').lower() ==
            _expected(url).strip().rstrip('/').lower())


def _current_values(prefix: str, folder: Path, setting: str) -> List[str]:
    """Что сейчас записано в профиле — чтобы не тронуть уже изменённую настройку."""
    if prefix.upper() == 'FF':
        try:
            text = (folder / 'prefs.js').read_text(encoding='utf-8', errors='replace')
        except OSError:
            return []
        match = _PREF_HOMEPAGE_VALUE.search(text)
        return [match.group(1).replace('\\"', '"')] if match else []
    values: List[str] = []
    for name in _CHROMIUM_FILES:
        path = folder / name
        if not path.is_file():
            continue
        data = _load_json(path)
        if not isinstance(data, dict):
            continue
        if setting.lower() in _SEARCH_SETTINGS:
            field = ('keyword' if setting.lower() == 'defaultsearchkeyword'
                     else 'url')
            provider = data.get('default_search_provider')
            if isinstance(provider, dict) and isinstance(provider.get(field), str):
                values.append(provider[field])
            provider = data.get('default_search_provider_data')
            if isinstance(provider, dict):
                template = provider.get('template_url_data')
                if isinstance(template, dict) and isinstance(template.get(field), str):
                    values.append(template[field])
        elif setting.lower() == 'homepage':
            value = data.get('homepage')
            if isinstance(value, str) and value:
                values.append(value)
        elif setting.lower() == 'startupurls':
            session = data.get('session')
            urls = session.get('startup_urls') if isinstance(session, dict) else None
            if isinstance(urls, list):
                values.extend(url for url in urls if isinstance(url, str))
    return values


def _image_allowed(prefix: str, image: str) -> bool:
    names = {name.lower() for key, processes in PROCESSES.items()
             if key.casefold() == prefix.casefold() for name in processes}
    if not names or not image:
        return False
    lowered = os.path.normcase(os.path.abspath(image))
    if os.path.basename(lowered) not in names:
        return False
    markers = _IMAGE_MARKERS.get(
        next((key for key in PROCESSES if key.casefold() == prefix.casefold()), ''), ())
    return any(marker.casefold() in lowered for marker in markers)


def _request_close(pids: set) -> None:
    """Штатно попросить окна процессов закрыться (WM_CLOSE)."""
    if not pids:
        return
    try:
        user32 = ctypes.WinDLL('user32', use_last_error=True)
        callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND,
                                           wintypes.LPARAM)
        user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
        user32.EnumWindows.restype = wintypes.BOOL
        user32.GetWindowThreadProcessId.argtypes = [
            wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.PostMessageW.argtypes = [
            wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]

        def callback(hwnd, _lparam):
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value in pids:
                user32.PostMessageW(hwnd, 0x0010, 0, 0)
            return True

        user32.EnumWindows(callback_type(callback), 0)
    except (AttributeError, OSError):
        return


def close(prefix: str) -> List[str]:
    """Закрыть только процессы браузера из известных каталогов установки."""
    targets = []
    current = os.getpid()
    for process in winapi.list_processes():
        if process.pid <= 4 or process.pid == current:
            continue
        image = winapi.process_image_path(process.pid)
        if not _image_allowed(prefix, image):
            continue
        targets.append((process, image))
    if not targets:
        return []
    pids = {process.pid for process, _image in targets}
    _request_close(pids)
    time.sleep(2.0)
    alive = {process.pid for process in winapi.list_processes()
             if process.pid in pids}
    closed: List[str] = []
    for process, image in targets:
        if process.pid not in alive:
            closed.append(process.name or os.path.basename(image))
            continue
        image_now = winapi.process_image_path(process.pid)
        if not image_now or not _image_allowed(prefix, image_now):
            continue
        if winapi.terminate_process_checked(process.pid, image_now) == '':
            closed.append(process.name or os.path.basename(image_now))
    return closed


def _profile_roots(env_name: str, registry_suffix: str) -> List[Path]:
    """Каталоги профилей всех пользователей; при подмене env в тестах — только он."""
    current = os.environ.get(env_name, '')
    registry: List[str] = []
    base = r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    try:
        for sid in winapi.enum_keys(winapi.HKLM, base):
            if not sid.startswith('S-1-5-21-'):
                continue
            profile = winapi.read_value(winapi.HKLM, f'{base}\\{sid}',
                                        'ProfileImagePath')
            if isinstance(profile, str) and profile.strip():
                registry.append(os.path.join(os.path.expandvars(profile),
                                             registry_suffix))
    except OSError:
        pass
    norm_current = os.path.normcase(os.path.abspath(current)) if current else ''
    norm_registry = {os.path.normcase(os.path.abspath(item))
                     for item in registry}
    if current and norm_current not in norm_registry:
        return [Path(current)]
    roots: List[Path] = []
    if current:
        roots.append(Path(current))
    for item in registry:
        path = Path(item)
        if os.path.normcase(str(path)) not in {
                os.path.normcase(str(existing)) for existing in roots}:
            roots.append(path)
    existing: List[Path] = []
    for root in roots:
        try:
            if root.is_dir():
                existing.append(root)
        except OSError:
            continue
    return existing


def chromium_profiles() -> List[Tuple[Path, str]]:
    """Все профили Chromium-браузеров: (каталог профиля, префикс из отчёта)."""
    found: List[Tuple[Path, str]] = []
    for prefix, relative in CHROMIUM_DIRS.items():
        seen = set()
        for local in _profile_roots('LOCALAPPDATA', r'AppData\Local'):
            user_data = local / relative
            try:
                is_dir = user_data.is_dir()
            except OSError:
                continue
            if not is_dir:
                continue
            try:
                entries = list(user_data.iterdir())
            except OSError:
                continue
            for entry in entries:
                marker = os.path.normcase(str(entry))
                if marker in seen:
                    continue
                seen.add(marker)
                try:
                    if entry.is_dir() and (entry / 'Preferences').is_file():
                        found.append((entry, prefix))
                except OSError:
                    continue
    return found


def _profiles(prefix: str, target: str) -> List[Path]:
    if prefix.upper() == 'FF':
        found = []
        for appdata in _profile_roots('APPDATA', r'AppData\Roaming'):
            root = appdata / target.replace('/', '\\')
            try:
                if (root / 'prefs.js').is_file():
                    found.append(root)
            except OSError:
                continue
        return found
    relative = _browser_dir(prefix)
    if not relative:
        return []
    found: List[Path] = []
    for local in _profile_roots('LOCALAPPDATA', r'AppData\Local'):
        user_data = local / relative
        try:
            is_dir = user_data.is_dir()
        except OSError:
            continue
        if not is_dir:
            continue
        try:
            entries = list(user_data.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if not entry.is_dir() or entry.name.lower() != target.lower():
                    continue
                if (entry / 'Preferences').is_file():
                    found.append(entry)
            except OSError:
                continue
    return found


def apply(prefix: str, setting: str, target: str, url: str,
          on_backup: Callable[[Path], bool]) -> Tuple[str, str]:
    """Применить исправление. Возвращает статус и пояснение для журнала."""
    folders = _profiles(prefix, target)
    if not folders:
        return 'not_found', f'профиль не найден: {target}'
    closed = close(prefix)
    changed = 0
    mismatched = 0
    for folder in folders:
        current = _current_values(prefix, folder, setting)
        if not any(_same(value, url) for value in current):
            mismatched += 1
            continue
        names = (('prefs.js',) if prefix.upper() == 'FF' else _CHROMIUM_FILES)
        for name in names:
            path = folder / name
            if not path.is_file():
                continue
            if not on_backup(path):
                return 'failed', f'копия профиля не сохранена: {path.name}'
            if _fix_file(prefix, path, setting, url):
                changed += 1
    if not changed:
        if mismatched:
            return 'skipped', 'значение в профиле не совпадает с отчётом'
        return 'skipped', 'настройка уже в исходном состоянии'
    detail = f'изменено файлов: {changed}'
    if closed:
        detail += f'; закрыт браузер: {", ".join(sorted(set(closed)))}'
    return 'done', detail


def _fix_file(prefix: str, path: Path, setting: str, url: str = '') -> bool:
    if prefix.upper() == 'FF':
        return _fix_firefox(path, setting)
    return _fix_chromium(path, setting, url)


def _load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def _write_json(path: Path, data: dict) -> None:
    temp = path.with_name(path.name + '.rusecurity')
    temp.write_text(json.dumps(data, ensure_ascii=False, separators=(',', ':')),
                    encoding='utf-8')
    os.replace(temp, path)


def _fix_chromium(path: Path, setting: str, url: str = '') -> bool:
    data = _load_json(path)
    if not isinstance(data, dict):
        return False
    if not _mutate_chromium(data, setting, url):
        return False
    _write_json(path, data)
    return True


def _mutate_chromium(data: dict, setting: str, url: str = '') -> bool:
    key = setting.lower()
    if key == 'startupurls':
        session = data.get('session')
        if not isinstance(session, dict) or 'startup_urls' not in session:
            return False
        urls = session.get('startup_urls')
        if not isinstance(urls, list):
            return False
        kept = [item for item in urls
                if not (isinstance(item, str) and _same(item, url))]
        if len(kept) == len(urls):
            return False
        if kept:
            session['startup_urls'] = kept
        else:
            session.pop('startup_urls', None)
        return True
    names = _SEARCH_KEYS if key in _SEARCH_SETTINGS else _HOMEPAGE_KEYS
    changed = False
    for name in names:
        if name in data:
            data.pop(name)
            changed = True
    protection = data.get('protection')
    macs = protection.get('macs') if isinstance(protection, dict) else None
    if isinstance(macs, dict):
        for mac in list(macs):
            if any(mac == name or mac.startswith(name + '.') for name in names):
                macs.pop(mac)
                changed = True
    return changed


def _fix_firefox(path: Path, setting: str) -> bool:
    if setting.lower() != 'homepage':
        return False
    try:
        text = path.read_text(encoding='utf-8', errors='surrogateescape')
    except OSError:
        return False
    if not _PREF_HOMEPAGE.search(text):
        return False
    updated = _PREF_HOMEPAGE.sub(
        'user_pref("browser.startup.homepage", "about:home");', text)
    try:
        path.write_text(updated, encoding='utf-8', errors='surrogateescape',
                        newline='')
    except OSError:
        return False
    return True


_CACHE_ENTRIES = ('Cache', 'Code Cache', 'GPUCache')


def _close_all() -> List[str]:
    """Закрыть все известные браузеры, чтобы файлы не были заняты."""
    closed: List[str] = []
    for prefix in PROCESSES:
        closed.extend(close(prefix))
    return closed


def _delete(path: Path) -> bool:
    try:
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        elif path.exists():
            path.unlink()
        return True
    except OSError:
        return False


def clear_cache_and_cookies() -> int:
    """Очистить кэш и куки Chromium-браузеров и Firefox. Возвращает число объектов."""
    _close_all()
    removed = 0
    for profile, _prefix in chromium_profiles():
        for name in _CACHE_ENTRIES:
            if _delete(profile / name):
                removed += 1
        for name in ('Cookies', 'Cookies-journal'):
            if _delete(profile / name):
                removed += 1
        network = profile / 'Network'
        for name in ('Cookies', 'Cookies-journal'):
            if _delete(network / name):
                removed += 1
    appdata = os.environ.get('APPDATA', '')
    firefox = Path(appdata) / 'Mozilla' / 'Firefox' / 'Profiles'
    if firefox.is_dir():
        for profile in firefox.iterdir():
            if not profile.is_dir():
                continue
            if _delete(profile / 'cache2'):
                removed += 1
            for name in ('cookies.sqlite', 'cookies.sqlite-wal', 'cookies.sqlite-shm'):
                if _delete(profile / name):
                    removed += 1
    return removed
