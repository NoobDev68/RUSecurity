"""Выполнение fixlist: бэкапы, удаление, журнал."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import time
import winreg
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, List, Optional

from .. import names
from ..core import winapi
from . import actions as act
from . import registry

_TEMP_DIRS = ('%TEMP%', '%TMP%', r'%SystemRoot%\Temp', '%LOCALAPPDATA%\\Temp')

_DEFAULT_HOSTS = (
    '# hosts — сброшено RUSecurity {date}\n'
    '127.0.0.1 localhost\n'
    '::1 localhost\n'
)

_NOOP_KINDS = {act.NOOP, act.CLOSE_PROCESSES}
_MUTATING_KINDS = {
    act.REG_VALUE, act.REG_KEY, act.REG_SET, act.SERVICE, act.TASK, act.FIREWALL,
    act.SECURITY_PROVIDER, act.SHORTCUT, act.SHORTCUT_TARGET, act.SHORTCUT_CLEAN,
    act.PROCESS_KILL, act.BITS_CANCEL, act.WEB_DATA, act.SERVICE_QUOTE,
    act.FILE, act.ADS, act.HOSTS, act.EMPTY_TEMP, act.BROWSER_CACHE, act.EXPORT_KEY,
    act.BROWSER, act.EXTENSION,
}


@dataclass
class Outcome:
    action: act.Action
    status: str
    detail: str = ''


@dataclass
class FixReport:
    outcomes: List[Outcome] = field(default_factory=list)
    reboot_required: bool = False
    restore_point: str = ''
    backup_dir: Optional[Path] = None
    log_path: Optional[Path] = None
    dry_run: bool = False

    @property
    def changed(self) -> int:
        return sum(1 for item in self.outcomes if item.status == 'done')

    @property
    def failed(self) -> int:
        return sum(1 for item in self.outcomes if item.status == 'failed')

    @property
    def manual(self) -> int:
        return sum(1 for item in self.outcomes if item.status == 'manual')


def _run(command: List[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(command, capture_output=True, timeout=timeout,
                          creationflags=0x08000000)


def schedule_reboot(delay: int = 30) -> bool:
    """Запланировать перезагрузку Windows с предупреждением за delay секунд."""
    try:
        completed = _run([winapi.system_tool('shutdown.exe'), '/r', '/t',
                          str(delay), '/c', 'RUSecurity'], timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def new_backup_dir(reports_dir: Path, moment: Optional[datetime] = None) -> Path:
    """Уникальный каталог бэкапа: не переиспользует существующий."""
    stamp = (moment or datetime.now()).strftime('%Y%m%d_%H%M%S')
    parent = Path(reports_dir) / names.BACKUPS
    parent.mkdir(parents=True, exist_ok=True)
    index = 0
    while True:
        suffix = '' if index == 0 else f'_{index}'
        candidate = parent / f'{stamp}{suffix}'
        try:
            candidate.mkdir()
            return candidate
        except FileExistsError:
            index += 1


def _delete_ads(path: str, stream: str) -> bool:
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel32.DeleteFileW.restype = wintypes.BOOL
    return bool(kernel32.DeleteFileW(f'{path}:{stream}'))


class Fixer:
    """Исполнитель fixlist. Все изменения — только после бэкапа."""

    def __init__(self, backup_dir: Path, log_path: Path, dry_run: bool = False,
                 allow_reboot: bool = False, hosts_path: Optional[Path] = None,
                 progress: Optional[Callable[[str, str, str], None]] = None,
                 create_restore_point: bool = True) -> None:
        self.backup_dir = Path(backup_dir)
        self.log_path = Path(log_path)
        self.dry_run = dry_run
        self.allow_reboot = allow_reboot
        self.hosts_path = Path(hosts_path) if hosts_path else Path(
            os.path.join(os.environ.get('SystemRoot', r'C:\Windows'),
                         r'System32\drivers\etc\hosts'))
        self.progress = progress
        self.create_restore_point = create_restore_point
        self._firewall_backed_up = False
        self._firewall_reloaded = False
        self._restore_point_done = False
        self._restore_message = ''
        self._manifest: List[dict] = []
        self._edited_files: set = set()
        self._log_lines: List[str] = []

    # --- публичный запуск --------------------------------------------------
    def run(self, text: str) -> FixReport:
        parsed = act.parse_fixlist(text)
        report = FixReport(dry_run=self.dry_run)
        if not parsed:
            return report
        if not self.dry_run:
            if (self.log_path.resolve()
                    == (self.backup_dir / 'manifest.json').resolve()):
                raise ValueError('журнал исправления не может быть файлом '
                                 'manifest.json — откат будет потерян')
            self.backup_dir.mkdir(parents=True, exist_ok=True)
            report.backup_dir = self.backup_dir
            if self.create_restore_point and any(a.kind in _MUTATING_KINDS for a in parsed):
                report.restore_point = self._create_restore_point()
        if any(a.kind == act.CLOSE_PROCESSES for a in parsed):
            self._close_processes(parsed)
        manifest_failed = False
        for action in parsed:
            outcome = self._execute(action)
            report.outcomes.append(outcome)
            self._log(outcome)
            if self.progress:
                self.progress(action.raw, outcome.status, outcome.detail)
            if self._manifest and not self.dry_run:
                try:
                    self._write_manifest()
                except OSError as exc:
                    manifest_failed = True
                    failure = Outcome(
                        act.Action(act.MANUAL, 'manifest'), 'failed',
                        f'не удалось сохранить манифест отката: {exc}')
                    report.outcomes.append(failure)
                    self._log(failure)
                    break
        report.reboot_required = any(
            a.kind in (act.SERVICE, act.REBOOT) for a in parsed)
        if self.dry_run:
            return report
        if report.reboot_required and self.allow_reboot and not manifest_failed:
            self._log_line('[reboot] перезагрузка через 30 секунд')
            _run([winapi.system_tool('shutdown.exe'), '/r', '/t', '30',
                  '/c', 'RUSecurity'], timeout=20)
        report.log_path = self._write_log(report)
        return report

    # --- выполнение --------------------------------------------------------
    def _execute(self, action: act.Action) -> Outcome:
        try:
            handler = getattr(self, f'_do_{action.kind}', None)
            if handler is None:
                return Outcome(action, 'manual', action.manual_reason or 'нет обработчика')
            return handler(action)
        except Exception as exc:  # noqa: BLE001 - любая ошибка не должна рвать прогон
            return Outcome(action, 'failed', str(exc))

    def _do_noop(self, action: act.Action) -> Outcome:
        return Outcome(action, 'skipped', 'служебная строка')

    _do_close_processes = _do_noop

    def _do_manual(self, action: act.Action) -> Outcome:
        return Outcome(action, 'manual', action.manual_reason)

    def _do_reg_value(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'planned', 'удалить значение')
        if not self._backup_registry_value(action.path) and not registry.missing(action.path):
            return Outcome(action, 'failed',
                           'копия ветки не сохранена — значение не удалено')
        status = registry.delete_value(action.path, action.name)
        return Outcome(action, status, f'значение [{action.name}]')

    def _do_reg_key(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'planned', 'удалить ключ')
        if registry.missing(action.path):
            return Outcome(action, 'not_found', action.path)
        status, detail = self._delete_registry_key(action.path)
        return Outcome(action, status, detail or action.path)

    def _do_reg_set(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'planned', 'восстановить значение')
        key_missing = registry.missing(action.path)
        if not key_missing:
            existed = registry.value_info(action.path, action.name)
            if existed is not None:
                if not self._backup_registry_value(action.path):
                    return Outcome(action, 'failed',
                                   'копия ветки не сохранена — значение не изменено')
        else:
            existed = None
        status = registry.set_value(action.path, action.name,
                                    action.reg_type, action.value)
        if status != 'done':
            return Outcome(action, status, f'{action.name}={action.value}')
        if existed is None:
            self._manifest.append({
                'kind': 'reg_new',
                'original': f'{action.path}\\{action.name}',
                'stored': '',
            })
        return Outcome(action, status, f'{action.name}={action.value}')

    def _do_service(self, action: act.Action) -> Outcome:
        name = action.name
        if self.dry_run:
            return Outcome(action, 'planned', 'удалить службу')
        service_key = f'HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}'
        _run([winapi.system_tool('sc.exe'), 'stop', name], timeout=30)
        time.sleep(1.5)
        status, detail = self._delete_registry_key(service_key)
        if status == 'failed':
            return Outcome(action, 'failed',
                           f'служба занята: {detail} (перезагрузите и повторите)')
        if status == 'not_found':
            return Outcome(action, 'not_found', name)
        return Outcome(action, 'done', f'служба {name}')

    def _do_task(self, action: act.Action) -> Outcome:
        name = action.name.strip('\\')
        if self.dry_run:
            return Outcome(action, 'planned', 'удалить задачу')
        if not self._backup_task(name):
            return Outcome(action, 'failed',
                           'не удалось сохранить XML задачи для отката')
        completed = _run([winapi.system_tool('schtasks.exe'), '/Delete',
                          '/TN', '\\' + name, '/F'])
        if completed.returncode != 0:
            text = completed.stderr.decode('cp866', errors='replace').strip()
            return Outcome(action, 'failed', text or 'schtasks не удалил задачу')
        return Outcome(action, 'done', f'задача {name}')

    def _do_firewall(self, action: act.Action) -> Outcome:
        key = ('HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters'
               '\\FirewallPolicy\\FirewallRules')
        if self.dry_run:
            return Outcome(action, 'planned', 'удалить правило брандмауэра')
        if not self._firewall_backed_up:
            if not self._backup_registry(key):
                return Outcome(action, 'failed',
                               'копия правил брандмауэра не сохранена')
            self._firewall_backed_up = True
        status = registry.delete_value(key, action.name)
        detail = f'правило [{action.name}]'
        if status == 'done':
            if self._reload_firewall():
                detail += '; служба брандмауэра перезапущена'
            else:
                detail += '; правило удалено, но служба брандмауэра не перезапущена'
        return Outcome(action, status, detail)

    def _reload_firewall(self) -> bool:
        """Применить удаление правил сразу — перезапустить службу брандмауэра."""
        try:
            completed = _run([winapi.powershell_exe(), '-NoProfile',
                  '-NonInteractive', '-Command',
                  'Restart-Service mpssvc -Force -ErrorAction SilentlyContinue'],
                 timeout=90)
        except (OSError, subprocess.SubprocessError):
            return False
        return completed.returncode == 0

    def _do_security_provider(self, action: act.Action) -> Outcome:
        path = (f'HKLM\\SOFTWARE\\Microsoft\\Security Center\\Provider'
                f'\\{action.name}\\{action.guid}')
        if self.dry_run:
            return Outcome(action, 'planned', 'удалить мёртвую запись AV/FW')
        if registry.missing(path):
            return Outcome(action, 'not_found', path)
        status, detail = self._delete_registry_key(path)
        return Outcome(action, status, detail or path)

    def _do_shortcut(self, action: act.Action) -> Outcome:
        return self._delete_path(action, action.path)

    def _do_shortcut_target(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'planned', 'удалить ярлык из автозагрузки')
        for folder in self._startup_folders():
            candidate = Path(folder) / action.name
            if candidate.is_file() and self._shortcut_matches(candidate, action.target):
                return self._delete_path(action, str(candidate))
        return Outcome(action, 'not_found', action.name)

    @staticmethod
    def _shortcut_matches(candidate: Path, target: str) -> bool:
        if not target:
            return False
        info = winapi.resolve_shortcut(str(candidate))
        if not info or not info.target:
            return False
        actual = os.path.normcase(os.path.normpath(os.path.expandvars(info.target)))
        raw = os.path.normcase(os.path.expandvars(target))
        return (raw == actual or raw.startswith(actual + ' (')
                or raw.startswith(actual + ' ['))

    def _do_shortcut_clean(self, action: act.Action) -> Outcome:
        if not action.target:
            return Outcome(action, 'failed', 'в ярлыке нет цели')
        source = Path(action.path)
        if not source.is_file():
            return Outcome(action, 'not_found', str(source))
        if self.dry_run:
            return Outcome(action, 'planned', 'исправить ярлык')
        if not self._backup_edit(source):
            return Outcome(action, 'failed', 'копия ярлыка не сохранена')
        if winapi.create_shortcut(str(source), action.target, action.value):
            return Outcome(action, 'done', f'{source} -> {action.target}')
        return Outcome(action, 'failed', 'ярлык не перезаписан')

    def _do_process_kill(self, action: act.Action) -> Outcome:
        try:
            pid = int(action.name)
        except (TypeError, ValueError):
            return Outcome(action, 'failed', 'некорректный PID')
        target = Path(os.path.expandvars(action.path))
        if self.dry_run:
            return Outcome(action, 'planned', 'завершить процесс и убрать файл')
        reason = winapi.terminate_process_checked(pid, str(target))
        if reason == 'процесс уже завершён':
            return Outcome(action, 'not_found', f'PID {pid} уже завершён')
        if reason:
            return Outcome(action, 'failed', reason)
        if target.exists():
            if self._quarantine(target):
                return Outcome(action, 'done', f'PID {pid}, файл в карантине')
            return Outcome(action, 'failed', 'процесс закрыт, файл убрать не удалось')
        return Outcome(action, 'done', f'PID {pid}, файла уже нет')

    def _do_bits_cancel(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'planned', 'отменить BITS-задание')
        try:
            completed = _run([winapi.system_tool('bitsadmin.exe'), '/cancel',
                              action.name], timeout=60)
        except (OSError, subprocess.SubprocessError) as exc:
            return Outcome(action, 'failed', str(exc))
        if completed.returncode != 0:
            text = completed.stderr.decode('cp866', errors='replace').strip()
            return Outcome(action, 'failed', text or 'bitsadmin /cancel')
        return Outcome(action, 'done', f'BITS: {action.name}')

    def _do_web_data(self, action: act.Action) -> Outcome:
        from . import browsers

        database = Path(action.path)
        if not database.is_file():
            return Outcome(action, 'not_found', str(database))
        try:
            row_id = int(action.name)
        except (TypeError, ValueError):
            return Outcome(action, 'failed', 'некорректный id движка')
        if self.dry_run:
            return Outcome(action, 'planned', 'удалить поисковый движок')
        browsers.close(action.browser)
        try:
            checkpoint = sqlite3.connect(database)
            try:
                checkpoint.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                checkpoint.commit()
            finally:
                checkpoint.close()
            if not self._backup_edit(database):
                return Outcome(action, 'failed',
                               'копия базы не сохранена — движок не удалён')
            connection = sqlite3.connect(database)
            try:
                cursor = connection.execute(
                    'DELETE FROM keywords WHERE id = ?', (row_id,))
                connection.commit()
                if cursor.rowcount <= 0:
                    return Outcome(action, 'not_found', f'id {row_id}')
            finally:
                connection.close()
        except sqlite3.Error as exc:
            return Outcome(action, 'failed', str(exc))
        return Outcome(action, 'done', f'{database.name}: id {row_id}')

    def _do_service_quote(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'planned', 'взять ImagePath в кавычки')
        info = registry.value_info(action.path, 'ImagePath')
        if info is None:
            return Outcome(action, 'not_found', action.path)
        if not self._backup_registry_value(action.path):
            return Outcome(action, 'failed',
                           'копия ветки не сохранена — ImagePath не изменён')
        status = registry.set_value(action.path, 'ImagePath',
                                    registry.type_name(info[1]), action.value)
        return Outcome(action, status, action.value)

    def _do_file(self, action: act.Action) -> Outcome:
        return self._delete_path(action, action.path)

    def _do_ads(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'planned', 'удалить поток')
        if not self._backup_ads(action.path, action.name):
            return Outcome(action, 'failed',
                           'копия потока не сохранена — поток не удалён')
        if _delete_ads(action.path, action.name):
            return Outcome(action, 'done', f'{action.path}:{action.name}')
        return Outcome(action, 'failed', 'поток не удалён (нет прав или файла)')

    def _backup_ads(self, path: str, stream: str) -> bool:
        """Сохранить содержимое потока NTFS: удаление тоже обратимо."""
        try:
            data = Path(f'{path}:{stream}').read_bytes()
        except OSError:
            return False
        digest = hashlib.sha1(
            f'{path}:{stream}'.lower().encode('utf-8', 'surrogatepass')
        ).hexdigest()[:16]
        target = self.backup_dir / 'files' / 'ads' / f'{digest}.bin'
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        except OSError:
            return False
        self._manifest.append({
            'kind': 'ads',
            'original': f'{path}:{stream}',
            'stored': str(target.relative_to(self.backup_dir)),
        })
        return True

    def _do_browser(self, action: act.Action) -> Outcome:
        from . import browsers

        if self.dry_run:
            return Outcome(action, 'planned', 'исправить настройку браузера')
        status, detail = browsers.apply(
            action.browser, action.setting, action.target, action.url,
            self._backup_edit)
        return Outcome(action, status, detail)

    def _do_extension(self, action: act.Action) -> Outcome:
        from . import extensions

        if self.dry_run:
            return Outcome(action, 'planned', 'удалить расширение')
        status, detail = extensions.apply(action.browser, action.path,
                                          self._backup_edit)
        folder = extensions.folder(action.path)
        if status == 'done' and folder.exists():
            if self._quarantine(folder):
                status = 'done'
                detail += '; папка расширения в карантине'
            else:
                detail += '; папка расширения не удалена (нет прав)'
        return Outcome(action, status, detail)

    def _do_hosts(self, action: act.Action) -> Outcome:
        from GenFix import is_suspicious_hosts_line

        if self.dry_run:
            return Outcome(action, 'planned', 'удалить подозрительные записи hosts')
        path = self.hosts_path
        created = not path.is_file()
        if not created:
            try:
                text = path.read_bytes().decode('utf-8', errors='surrogateescape')
            except OSError as exc:
                return Outcome(action, 'failed', str(exc))
            kept: List[str] = []
            suspicious: List[str] = []
            for line in text.splitlines(keepends=True):
                target = suspicious if is_suspicious_hosts_line(line) else kept
                target.append(line)
            if not suspicious:
                return Outcome(action, 'skipped',
                               'подозрительных записей не найдено')
            if not self._backup_hosts(path):
                return Outcome(action, 'failed', 'копия hosts не сохранена')
            content = ''.join(kept)
            if content and not content.endswith('\n'):
                content += '\n'
            for line in suspicious[:5]:
                self._log_line(f'[hosts] удалено: {line.strip()[:160]}')
            if len(suspicious) > 5:
                self._log_line(f'[hosts] удалено ещё: {len(suspicious) - 5}')
            detail = f'удалено записей: {len(suspicious)}'
        else:
            content = _DEFAULT_HOSTS.format(date=datetime.now().strftime('%Y-%m-%d'))
            detail = 'файл создан заново'
        try:
            self._make_writable(path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode('utf-8', errors='surrogateescape'))
        except OSError as exc:
            return Outcome(action, 'failed', str(exc))
        if created:
            self._manifest.append({
                'kind': 'hosts_new',
                'original': str(path),
                'stored': '',
            })
        return Outcome(action, 'done', detail)

    def _backup_hosts(self, source: Path) -> bool:
        target = self._unique_path(
            self.backup_dir / 'files' / 'hosts'
            / f'hosts_{datetime.now():%Y%m%d_%H%M%S}.txt')
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        except (OSError, shutil.Error):
            return False
        self._manifest.append({
            'kind': 'hosts',
            'original': str(source),
            'stored': str(target.relative_to(self.backup_dir)),
        })
        return True

    @staticmethod
    def _make_writable(path: Path) -> None:
        try:
            if path.exists():
                path.chmod(path.stat().st_mode | 0o200)
        except OSError:
            pass

    def _do_empty_temp(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'planned', 'очистить Temp')
        removed = 0
        for pattern in _TEMP_DIRS:
            folder = os.path.expandvars(pattern)
            if not os.path.isdir(folder):
                continue
            for entry in os.scandir(folder):
                try:
                    if entry.is_dir(follow_symlinks=False):
                        shutil.rmtree(entry.path, ignore_errors=True)
                    else:
                        os.unlink(entry.path)
                    removed += 1
                except OSError:
                    continue
        return Outcome(action, 'done', f'удалено объектов: {removed}')

    def _do_browser_cache(self, action: act.Action) -> Outcome:
        from . import browsers

        if self.dry_run:
            return Outcome(action, 'planned', 'очистить кэш и куки браузеров')
        removed = browsers.clear_cache_and_cookies()
        return Outcome(action, 'done', f'очищено кэша/куки: {removed}')

    def _do_export_key(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'planned', 'экспорт ветки')
        target = self._unique_path(
            self.backup_dir / 'reg_export' / f'{registry.safe_name(action.path)}.reg')
        ok, message = registry.export_key(action.path, str(target))
        return Outcome(action, 'done' if ok else 'failed', message)

    def _do_restore_point(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'skipped', 'точка восстановления не создаётся в dry-run')
        return Outcome(action, 'skipped', self._restore_message or 'точка восстановления создана')

    def _do_reboot(self, action: act.Action) -> Outcome:
        if self.dry_run:
            return Outcome(action, 'planned', 'требуется перезагрузка')
        if not self.allow_reboot:
            return Outcome(action, 'skipped', 'перезагрузка не запрошена')
        return Outcome(action, 'done', 'перезагрузка запланирована')

    # --- бэкапы ------------------------------------------------------------
    def _backup_task(self, name: str) -> bool:
        """Сохранить XML задачи перед удалением (для отката)."""
        try:
            completed = _run([winapi.system_tool('schtasks.exe'), '/Query',
                              '/TN', '\\' + name, '/XML'],
                             timeout=60)
        except (OSError, subprocess.SubprocessError):
            return False
        if completed.returncode != 0 or not completed.stdout:
            return False
        digest = hashlib.sha1(name.encode('utf-8')).hexdigest()[:8]
        filename = f'{registry.safe_name(name)[:80]}_{digest}.xml'
        target = self.backup_dir / 'tasks' / filename
        target = self._unique_path(target)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(completed.stdout)
        except OSError:
            return False
        self._manifest.append({
            'kind': 'task',
            'original': '\\' + name,
            'stored': str(target.relative_to(self.backup_dir)),
        })
        return True

    def _backup_registry(self, notation: str) -> bool:
        target = self._unique_path(
            self.backup_dir / 'reg' / f'{registry.safe_name(notation)}.reg')
        ok, _message = registry.export_key(notation, str(target))
        if not ok:
            return False
        self._manifest.append({
            'kind': 'reg',
            'original': notation,
            'stored': str(target.relative_to(self.backup_dir)),
        })
        return True

    def _backup_registry_value(self, notation: str) -> bool:
        hive_name, subkey = registry.split_notation(notation)
        parent = f'{hive_name}\\{subkey}'
        return self._backup_registry(parent)

    def _backup_registry_dacl(self, notation: str) -> str:
        """Сохранить владельца и DACL перед снятием защиты; '' — не удалось."""
        try:
            root = registry.hive(notation)
        except ValueError:
            return ''
        _hive_name, subkey = registry.split_notation(notation)
        sddl = winapi.registry_dacl(root, subkey)
        if not sddl:
            return ''
        target = self._unique_path(
            self.backup_dir / 'reg_sd' / f'{registry.safe_name(notation)}.sddl')
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(sddl, encoding='utf-8')
        except OSError:
            return ''
        self._manifest.append({
            'kind': 'reg_sd',
            'original': notation,
            'stored': str(target.relative_to(self.backup_dir)),
        })
        return sddl

    def _delete_registry_key(self, notation: str) -> tuple:
        """Удалить ключ, обеспечив бэкап; при защите — снять её обратимо."""
        if self._backup_registry(notation):
            try:
                return registry.delete_key(notation), ''
            except PermissionError:
                return self._force_delete_registry_key(notation,
                                                       backup_done=True)
            except OSError as exc:
                return 'failed', str(exc)
        return self._force_delete_registry_key(notation)

    def _force_delete_registry_key(self, notation: str,
                                   backup_done: bool = False) -> tuple:
        """Снять защиту, сделать бэкап и удалить; DACL возвращается при сбое.

        Сначала сохраняется DACL (если до смены владельца он не читается,
        меняется только владелец), затем права расширяются, затем делается
        копия ветки. Любая ошибка возвращает исходный DACL.
        """
        try:
            root = registry.hive(notation)
        except ValueError as exc:
            return 'failed', str(exc)
        _hive_name, subkey = registry.split_notation(notation)
        sddl = self._backup_registry_dacl(notation)
        if not sddl:
            if not winapi.take_registry_owner(root, subkey):
                return 'failed', 'нет доступа к ключу'
            sddl = self._backup_registry_dacl(notation)
        if not winapi.grant_registry_access(root, subkey):
            if sddl:
                winapi.apply_registry_dacl(root, subkey, sddl)
            return 'failed', 'нет доступа к ключу'
        if not backup_done and not self._backup_registry(notation):
            if sddl:
                winapi.apply_registry_dacl(root, subkey, sddl)
            return 'failed', 'копия ветки не сохранена — ключ не удалён'
        try:
            return registry.delete_key(notation), ''
        except OSError as exc:
            if sddl:
                winapi.apply_registry_dacl(root, subkey, sddl)
            return 'failed', str(exc)

    def _backup_edit(self, source: Path) -> bool:
        """Сохранить копию файла, который будет изменён (для отката)."""
        if source in self._edited_files:
            return True
        target = self._backup_target(source)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        except (OSError, shutil.Error):
            return False
        self._edited_files.add(source)
        self._manifest.append({
            'kind': 'file_edit',
            'original': str(source),
            'stored': str(target.relative_to(self.backup_dir)),
        })
        return True

    def _backup_target(self, source: Path) -> Path:
        """Свободный путь в бэкапе: существующий файл не перезаписывается."""
        return self._unique_path(
            self.backup_dir / 'files' / self._backup_relative(source))

    @staticmethod
    def _unique_path(target: Path) -> Path:
        """Не дать новому бэкапу затереть уже существующий файл."""
        if not target.exists():
            return target
        index = 1
        while True:
            candidate = target.with_name(f'{target.stem}_{index}{target.suffix}')
            if not candidate.exists():
                return candidate
            index += 1

    @staticmethod
    def _backup_relative(source: Path) -> Path:
        try:
            return Path(source.drive.rstrip(':\\')) / source.relative_to(source.anchor)
        except ValueError:
            return Path(source.name)

    def _delete_path(self, action: act.Action, path: str) -> Outcome:
        expanded = os.path.expandvars(path)
        source = Path(expanded)
        if not source.exists():
            return Outcome(action, 'not_found', expanded)
        if self.dry_run:
            kind = 'папка' if source.is_dir() else 'файл'
            return Outcome(action, 'planned', f'удалить {kind}')
        if not self._quarantine(source):
            return Outcome(action, 'failed',
                           f'{expanded} — не удалось перенести в карантин, '
                           f'файл не тронут')
        return Outcome(action, 'done', f'{expanded} (в карантин)')

    def _quarantine(self, source: Path) -> bool:
        """Перенести объект в папку бэкапа; True — источник уже перемещён."""
        target = self._backup_target(source)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(source), str(target))
        except (OSError, shutil.Error):
            return False
        self._manifest.append({
            'kind': 'file',
            'original': str(source),
            'stored': str(target.relative_to(self.backup_dir)),
        })
        return True

    # --- служебное ---------------------------------------------------------
    def _close_processes(self, actions: List[act.Action]) -> None:
        """Закрыть процессы, чьи файлы выбраны к удалению (директива CloseProcesses)."""
        if self.dry_run:
            return
        targets = [os.path.normcase(os.path.abspath(os.path.expandvars(action.path)))
                   for action in actions
                   if action.kind in (act.FILE, act.SHORTCUT, act.ADS) and action.path]
        if not targets:
            return
        closed: List[str] = []
        current_pid = os.getpid()
        for process in winapi.list_processes():
            if process.pid <= 4 or process.pid == current_pid:
                continue
            image = winapi.process_image_path(process.pid)
            if not image:
                continue
            image_path = os.path.normcase(os.path.abspath(image))
            if not any(image_path == target or image_path.startswith(target + os.sep)
                       for target in targets):
                continue
            if winapi.terminate_process_checked(process.pid, image) == '':
                closed.append(process.name or image)
        if closed:
            self._log_line(f'[close] закрыто процессов: {len(closed)} — '
                           f'{", ".join(closed[:10])}')

    def _startup_folders(self) -> List[str]:
        folders = [os.path.join(os.environ.get('ProgramData', r'C:\ProgramData'),
                                r'Microsoft\Windows\Start Menu\Programs\Startup')]
        base = r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        hive = winreg.HKEY_LOCAL_MACHINE
        for sid in registry.enum_subkeys(hive, base):
            profile = registry.read_value(hive, f'{base}\\{sid}', 'ProfileImagePath')
            if isinstance(profile, str) and profile:
                folders.append(os.path.join(
                    os.path.expandvars(profile),
                    r'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'))
        return folders

    def _create_restore_point(self) -> str:
        script = ("Checkpoint-Computer -Description 'RUSecurity' "
                  "-RestorePointType 'MODIFY_SETTINGS'")
        try:
            completed = _run([winapi.powershell_exe(), '-NoProfile',
                              '-NonInteractive', '-Command', script], timeout=180)
        except (OSError, subprocess.SubprocessError) as exc:
            self._restore_message = f'точка восстановления не создана: {exc}'
            return self._restore_message
        if completed.returncode != 0:
            self._restore_message = ('точка восстановления не создана '
                                     '(восстановление системы выключено?)')
            return self._restore_message
        self._restore_point_done = True
        self._restore_message = 'точка восстановления создана'
        return self._restore_message

    def _log(self, outcome: Outcome) -> None:
        text = f'[{outcome.status}] {outcome.action.raw}'
        if outcome.detail:
            text += f' — {outcome.detail}'
        self._log_line(text)

    def _log_line(self, text: str) -> None:
        self._log_lines.append(f'[{datetime.now():%H:%M:%S}] {text}')

    def _write_manifest(self) -> None:
        if not self._manifest or self.dry_run:
            return
        # Права ключа (reg_sd) применяются после восстановления самой ветки:
        # при обратном порядке ключа ещё нет и запись «missing».
        items = sorted(self._manifest,
                       key=lambda item: 1 if item.get('kind') == 'reg_sd' else 0)
        payload = {
            'created': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'items': [dict(item, id=index + 1)
                      for index, item in enumerate(items)],
        }
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        target = self.backup_dir / 'manifest.json'
        temp = target.with_name(target.name + '.tmp')
        try:
            temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                            encoding='utf-8')
            os.replace(temp, target)
        except OSError:
            try:
                temp.unlink()
            except OSError:
                pass
            raise

    def _write_log(self, report: FixReport) -> Path:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        header = [
            f'RUSecurity — журнал исправления {datetime.now():%Y-%m-%d %H:%M:%S}',
            f'Бэкапы: {self.backup_dir}',
            f'Точка восстановления: {report.restore_point or "нет"}',
            '',
        ]
        summary = [
            '',
            f'Итог: изменено {report.changed}, ошибок {report.failed}, '
            f'вручную {report.manual}',
        ]
        if report.reboot_required:
            summary.append('Требуется перезагрузка.')
        temp = self.log_path.with_name(self.log_path.name + '.tmp')
        try:
            temp.write_text('\n'.join(header + self._log_lines + summary) + '\n',
                            encoding='utf-8', newline='\r\n')
            os.replace(temp, self.log_path)
        except OSError:
            try:
                temp.unlink()
            except OSError:
                pass
            raise
        return self.log_path
