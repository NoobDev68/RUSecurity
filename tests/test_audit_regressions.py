"""Регрессии по аудиту 1.4.1: обратимость, UAC, детекторы и UI."""

from __future__ import annotations

import json
import os
import sys
import winreg
from pathlib import Path
from types import SimpleNamespace

import pytest

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from rusecurity import analyzer, cli, deep, names, report_export  # noqa: E402
from rusecurity.core import winapi  # noqa: E402
from rusecurity.fixer import Fixer, actions, browsers, registry  # noqa: E402
from rusecurity.fixer import restore as quarantine  # noqa: E402


def _cleanup_key(subkey: str, value: str | None = None) -> None:
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0,
                             winreg.KEY_SET_VALUE | winreg.KEY_READ)
    except OSError:
        return
    try:
        if value is not None:
            try:
                winreg.DeleteValue(key, value)
            except OSError:
                pass
    finally:
        winreg.CloseKey(key)
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, subkey)
    except OSError:
        pass


# --- фиксер и откат -------------------------------------------------------

def test_registry_backups_are_unique(tmp_path, monkeypatch):
    from rusecurity.fixer import execute

    def fake_export(notation, target):
        Path(target).parent.mkdir(parents=True, exist_ok=True)
        Path(target).write_text(notation, encoding='utf-8')
        return True, target

    monkeypatch.setattr(registry, 'export_key', fake_export)
    fixer = execute.Fixer(tmp_path / 'backup', tmp_path / 'fix.log',
                          create_restore_point=False)
    assert fixer._backup_registry(r'HKCU\Software\SameKey')
    assert fixer._backup_registry(r'HKCU\Software\SameKey')
    stored = [item['stored'] for item in fixer._manifest]
    assert len(stored) == 2
    assert len(set(stored)) == 2
    assert all((tmp_path / 'backup' / path).is_file() for path in stored)


def test_reg_set_existing_value_rolls_back_original(tmp_path):
    subkey = r'Software\RusecurityAuditRegressions'
    try:
        key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, subkey, 0,
                                 winreg.KEY_WRITE)
        winreg.SetValueEx(key, 'OriginalValue', 0, winreg.REG_SZ, 'orig')
        winreg.CloseKey(key)

        reports = tmp_path / 'Reports'
        backup = reports / 'Backups' / 'run'
        fixer = Fixer(backup, tmp_path / 'fix.log',
                      create_restore_point=False)
        report = fixer.run(
            f'Reg: reg add "HKCU\\{subkey}" /v "OriginalValue" /t REG_SZ '
            f'/d "new" /f')
        assert report.changed == 1, report.outcomes
        entries = quarantine.load_entries(reports)
        kinds = [entry.kind for entry in entries]
        assert 'reg' in kinds
        assert 'reg_new' not in kinds
        results = quarantine.restore_many(entries, backup / 'restore-log.txt')
        assert all(status == 'done' for _entry, status in results), results
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey)
        try:
            assert winreg.QueryValueEx(key, 'OriginalValue')[0] == 'orig'
        finally:
            winreg.CloseKey(key)
    finally:
        _cleanup_key(subkey, 'OriginalValue')


def test_failed_reg_set_does_not_leave_reg_new(tmp_path):
    subkey = r'Software\RusecurityAuditRegressionsFailed'
    try:
        key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, subkey, 0,
                                 winreg.KEY_WRITE)
        winreg.SetValueEx(key, 'OriginalValue', 0, winreg.REG_SZ, 'orig')
        winreg.CloseKey(key)
        backup = tmp_path / 'Reports' / 'Backups' / 'run'
        fixer = Fixer(backup, tmp_path / 'fix.log',
                      create_restore_point=False)
        report = fixer.run(
            f'Reg: reg add "HKCU\\{subkey}" /v "NewValue" /t REG_DWORD '
            f'/d "not-a-number" /f')
        assert report.failed == 1
        assert not (backup / 'manifest.json').exists()
    finally:
        _cleanup_key(subkey, 'OriginalValue')


def test_created_hosts_is_removed_on_restore(tmp_path):
    backup = tmp_path / 'Reports' / 'Backups' / 'run'
    hosts = tmp_path / 'hosts'
    fixer = Fixer(backup, tmp_path / 'fix.log',
                  create_restore_point=False, hosts_path=hosts)
    report = fixer.run('Hosts:')
    assert report.changed == 1
    assert hosts.is_file()
    entries = quarantine.load_entries(tmp_path / 'Reports')
    assert [entry.kind for entry in entries] == ['hosts_new']
    results = quarantine.restore_many(entries, backup / 'restore-log.txt')
    assert results[0][1] == 'done'
    assert not hosts.exists()


def test_restore_keeps_both_displaced_files(tmp_path):
    reports = tmp_path / 'Reports'
    backup = reports / 'Backups' / 'run'
    first = tmp_path / 'a' / 'app.conf'
    second = tmp_path / 'b' / 'app.conf'
    for path, text in ((first, 'old-a'), (second, 'old-b')):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
    fixer = Fixer(backup, tmp_path / 'fix.log', create_restore_point=False)
    assert fixer._quarantine(first)
    assert fixer._quarantine(second)
    fixer._write_manifest()
    first.write_text('new-a', encoding='utf-8')
    second.write_text('new-b', encoding='utf-8')
    entries = quarantine.load_entries(reports)
    quarantine.restore_many(entries, backup / 'restore-log.txt')
    assert first.read_text(encoding='utf-8') == 'old-a'
    assert second.read_text(encoding='utf-8') == 'old-b'
    replaced = backup / 'replaced'
    names_on_disk = sorted(path.name for path in replaced.iterdir())
    assert len(names_on_disk) == 2
    assert sorted(path.read_text(encoding='utf-8')
                  for path in replaced.iterdir()) == ['new-a', 'new-b']
    left = quarantine.load_entries(reports)
    assert len(left) == 2
    assert all(entry.kind == 'file' and entry.stored.parent.name == 'replaced'
               for entry in left)


def test_cli_restore_missing_returns_error(tmp_path, monkeypatch):
    from rusecurity.fixer import elevate

    backup = tmp_path / 'Backups' / 'run'
    backup.mkdir(parents=True)
    (backup / 'manifest.json').write_text(json.dumps({
        'created': '2026-01-01',
        'items': [{'id': 1, 'kind': 'file',
                   'original': str(tmp_path / 'target.txt'),
                   'stored': 'files/missing.bin'}],
    }), encoding='utf-8')
    monkeypatch.setattr(elevate, 'is_admin', lambda: True)
    args = cli.build_parser().parse_args(['restore', str(backup), '--yes'])
    assert args.func(args) == 1


def test_shortcut_target_matches_destination(tmp_path, monkeypatch):
    good_folder = tmp_path / 'ProgramData' / 'Startup'
    bad_folder = tmp_path / 'User' / 'Startup'
    for folder in (good_folder, bad_folder):
        folder.mkdir(parents=True)
        (folder / 'tool.lnk').write_text('lnk', encoding='utf-8')
    targets = {
        str(good_folder / 'tool.lnk'): r'C:\good.exe',
        str(bad_folder / 'tool.lnk'): r'C:\bad.exe',
    }
    monkeypatch.setattr(
        winapi, 'resolve_shortcut',
        lambda path: SimpleNamespace(target=targets[path]))
    fixer = Fixer(tmp_path / 'backup', tmp_path / 'fix.log',
                  create_restore_point=False)
    monkeypatch.setattr(fixer, '_startup_folders',
                        lambda: [str(good_folder), str(bad_folder)])
    action = actions.parse_fixlist(
        r'ShortcutTarget: tool.lnk -> C:\bad.exe (Нет файла)')[0]
    assert action.target == r'C:\bad.exe (Нет файла)'
    outcome = fixer._execute(action)
    assert outcome.status == 'done'
    assert (good_folder / 'tool.lnk').is_file()
    assert not (bad_folder / 'tool.lnk').exists()


# --- разбор fixlist -------------------------------------------------------

def test_parser_reg_add_variants_and_cyrillic():
    line = (r'Reg: reg add "HKCU\Software\Фирма (тест)" /v "A+B" '
            r'/t REG_DWORD /d 1 /f')
    action = actions.parse_fixlist(line)[0]
    assert action.kind == actions.REG_SET
    assert action.path == r'HKCU\Software\Фирма (тест)'
    assert action.name == 'A+B'
    assert action.reg_type == 'REG_DWORD'
    assert action.value == '1'

    line = (r'Reg: reg add "HKLM\SOFTWARE\X" /v ProxyEnable '
            r'/t REG_DWORD /d 0 /f')
    action = actions.parse_fixlist(line)[0]
    assert action.kind == actions.REG_SET
    assert action.name == 'ProxyEnable'
    assert action.value == '0'

    line = r'HKCU\Software\Фирма\Run: [Значение] C:\x.exe'
    action = actions.parse_fixlist(line)[0]
    assert action.kind == actions.REG_VALUE
    assert action.path == r'HKCU\Software\Фирма\Run'
    assert action.name == 'Значение'


def test_parser_active_setup_guid_is_key():
    line = (r'HKLM\Software\Microsoft\Active Setup\Installed Components: '
            r'[{12345678-1234-1234-1234-123456789012}] -> C:\x.exe')
    action = actions.parse_fixlist(line)[0]
    assert action.kind == actions.REG_KEY
    assert action.path.endswith('\\{12345678-1234-1234-1234-123456789012}')


# --- браузеры -------------------------------------------------------------

def test_startup_urls_removes_only_target():
    data = {'session': {'startup_urls': ['https://good.example/',
                                         'https://evil.example/']}}
    assert browsers._mutate_chromium(data, 'StartupUrls',
                                     'https://evil.example/')
    assert data['session']['startup_urls'] == ['https://good.example/']
    assert not browsers._mutate_chromium(data, 'StartupUrls',
                                         'https://other.example/')


def test_search_keyword_is_read(tmp_path):
    profile = tmp_path / 'Default'
    profile.mkdir()
    (profile / 'Preferences').write_text(json.dumps({
        'default_search_provider': {
            'url': 'https://evil.example/?q={searchTerms}',
            'keyword': 'evil'}}), encoding='utf-8')
    assert browsers._current_values('CHR', profile,
                                    'DefaultSearchKeyword') == ['evil']
    assert browsers._current_values('CHR', profile,
                                    'DefaultSearchURL') == [
        'https://evil.example/?q={searchTerms}']


def test_edge_extension_is_fixed(tmp_path, monkeypatch):
    local = tmp_path / 'Local'
    profile = local / r'Microsoft\Edge\User Data\Default'
    profile.mkdir(parents=True)
    folder = tmp_path / 'AppData' / 'Local' / 'Programs' / 'GiftyBox'
    folder.mkdir(parents=True)
    (folder / 'manifest.json').write_text('{"name": "Gifty Box"}',
                                          encoding='utf-8')
    ext_id = 'deadbeefdeadbeefdeadbeefdeadbeef'
    prefs = profile / 'Preferences'
    prefs.write_text(json.dumps({'extensions': {'settings': {
        ext_id: {'path': str(folder), 'manifest': {'name': 'Gifty Box'}}}}}),
        encoding='utf-8')
    monkeypatch.setenv('LOCALAPPDATA', str(local))
    monkeypatch.setattr(browsers, 'close', lambda prefix: [])
    fixer = Fixer(tmp_path / 'backup', tmp_path / 'fix.log',
                  create_restore_point=False)
    report = fixer.run(f'Edge Extension: (Gifty Box) - {folder}')
    assert [outcome.status for outcome in report.outcomes] == ['done']
    data = json.loads(prefs.read_text(encoding='utf-8'))
    assert data['extensions']['settings'] == {}
    assert not folder.exists()


def test_edge_browser_process_is_closed(monkeypatch):
    monkeypatch.setattr(browsers.winapi, 'list_processes',
                        lambda: [SimpleNamespace(pid=1234, name='msedge.exe')])
    monkeypatch.setattr(browsers.winapi, 'process_image_path',
                        lambda pid: r'C:\Program Files\Microsoft\Edge\Application\msedge.exe')
    terminated = []
    monkeypatch.setattr(
        browsers.winapi, 'terminate_process_checked',
        lambda pid, image: terminated.append(pid) or '')
    monkeypatch.setattr(browsers.time, 'sleep', lambda _seconds: None)
    assert browsers.close('Edge') == ['msedge.exe']
    assert terminated == [1234]


# --- детекторы ------------------------------------------------------------

def test_detect_encoding_probe_boundary(tmp_path):
    from report_parser import detect_encoding

    report = tmp_path / 'report.txt'
    report.write_bytes(b'#' * 65535 + 'Я'.encode('utf-8'))
    assert detect_encoding(report) == 'utf-8'


def test_packed_winsock_with_environment_path(tmp_path, monkeypatch):
    blob = b'%SystemRoot%\\system32\\evil-lsp.dll\x00'
    monkeypatch.setattr(deep.winapi, 'enum_keys',
                        lambda hive, base, view=None: (
                            ['00000001']
                            if base.endswith('Catalog_Entries') else []))
    monkeypatch.setattr(deep.winapi, 'read_value',
                        lambda hive, key, name, view=None: (
                            blob if name == 'PackedCatalogItem' else None))
    monkeypatch.setattr(deep, '_signed', lambda path: False)
    items = deep._winsock()
    assert items
    assert items[0].title.lower().endswith('evil-lsp.dll')


def test_dotnet_machine_variable_path(monkeypatch):
    def read_value(hive, path, name, view=None):
        if (hive == deep.winapi.HKLM and name == 'DOTNET_STARTUP_HOOKS'
                and path == r'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'):
            return r'C:\hooks\evil.dll'
        return None

    monkeypatch.setattr(deep.winapi, 'read_value', read_value)
    items = deep._dotnet_startup_hooks()
    assert items
    assert items[0].fix_line.startswith(
        r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment:')


def test_signed_user_url_protocol_not_flagged(tmp_path, monkeypatch):
    exe = tmp_path / 'AppData' / 'Local' / 'Programs' / 'app.exe'
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b'MZ')
    monkeypatch.setattr(
        deep.winapi, 'read_value',
        lambda hive, path, name, view=None: (
            f'"{exe}" "%1"'
            if hive == deep.winapi.HKCU and '\\http\\shell\\open\\command' in path
            else None))
    monkeypatch.setattr(deep, '_signed', lambda path: True)
    assert deep._url_protocols() == []

    monkeypatch.setattr(deep, '_signed', lambda path: False)
    items = deep._url_protocols()
    assert items and all(not item.recommended for item in items)


# --- CLI, экспорт, анализатор --------------------------------------------

def test_export_refuses_to_overwrite_included_file(tmp_path):
    reports = tmp_path / 'Reports'
    reports.mkdir()
    report = reports / names.REPORT
    report.write_text('original report', encoding='utf-8')
    with pytest.raises(ValueError):
        report_export.export_zip(report, reports, 'summary')
    assert report.read_text(encoding='utf-8') == 'original report'
    with pytest.raises(ValueError):
        report_export.export_markdown(report, 'summary', protected=[report])
    assert report.read_text(encoding='utf-8') == 'original report'


def test_cli_elevation_forwards_flags_and_absolute_paths(tmp_path, monkeypatch):
    from rusecurity.fixer import elevate

    work = tmp_path / 'work'
    work.mkdir()
    (work / 'fix.txt').write_text('Start::\nEnd::\n', encoding='utf-8')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(elevate, 'is_admin', lambda: False)
    captured = {}

    def fake_run(args, timeout=900):
        captured['args'] = args
        return True, 0, ''

    monkeypatch.setattr(elevate, 'run_elevated', fake_run)
    code = cli.main(['apply', 'work/fix.txt', '--yes', '--reboot',
                     '--hosts', 'hosts-test', '--log', 'work/fix.log',
                     '--backup-dir', 'work/backups'])
    assert code == 0
    args = captured['args']
    assert '--reboot' in args
    assert str((tmp_path / 'hosts-test').resolve()) in args
    assert str((work / 'fix.txt').resolve()) in args
    assert str((work / 'fix.log').resolve()) in args
    assert str((work / 'backups').resolve()) in args


def test_cli_apply_rejects_log_equal_to_manifest(tmp_path, monkeypatch):
    work = tmp_path / 'work'
    work.mkdir()
    fix = work / 'fix.txt'
    fix.write_text('Start::\nEnd::\n', encoding='utf-8')
    monkeypatch.chdir(tmp_path)
    code = cli.main(['apply', str(fix), '--yes', '--log',
                     'backups/manifest.json', '--backup-dir', 'backups'])
    assert code == 1
    assert not (work / 'backups' / 'manifest.json').exists()


def test_hardening_dry_run_preserves_existing_fixlist(tmp_path, monkeypatch):
    from rusecurity.core import hardening

    monkeypatch.setattr(cli.config, 'reports_dir', lambda settings: tmp_path)
    marker = tmp_path / names.FIXLIST
    marker.write_text('keep me', encoding='utf-8')
    issue = hardening.Issue(
        rule_id='x', section=hardening.SECTIONS[0], title='x',
        severity=hardening.ISSUE_HIGH, current='0', expected='1',
        fix_line='Reg: reg add "HKCU\\Software\\X" /v "A" /t REG_DWORD /d "1" /f')
    monkeypatch.setattr(hardening, 'evaluate', lambda: [issue])
    assert cli.main(['hardening', '--dry-run', '--yes']) == 0
    assert marker.read_text(encoding='utf-8') == 'keep me'


def test_analyzer_deep_fixlist_is_recommended_only_and_silent(tmp_path, monkeypatch,
                                                           capsys):
    report = tmp_path / 'report.txt'
    report.write_text('', encoding='utf-8')
    fixed = (
        'Start::\n'
        'CustomCLSID: HKU\\S-1-5-21-1_Classes\\CLSID\\'
        '{11111111-1111-1111-1111-111111111111}\\InprocServer32 -> '
        'C:\\missing.dll => Нет файла\n'
        'End::\n')
    monkeypatch.setattr(analyzer.GenFix, 'generate_fixlist',
                        lambda *args, **kwargs: fixed)
    items = [
        deep.DeepItem(category='Свежие файлы',
                      title=r'C:\temp\unreviewed.exe',
                      fix_line=r'C:\temp\unreviewed.exe', kind='file',
                      recommended=False, classification=deep.CLASS_REVIEW),
        deep.DeepItem(
            category='COM-перехват',
            title=r'HKCU\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}',
            fix_line=r'RegKey: HKCU\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}',
            kind='reg_key', recommended=True),
    ]
    deep.save(tmp_path / 'deep.json', report, items)
    result = analyzer.analyze(report, deep_path=tmp_path / 'deep.json')
    assert capsys.readouterr().out == ''
    assert 'unreviewed.exe' not in result.text
    assert r'RegKey: HKCU\Software\Classes\CLSID' not in result.text
    assert any('unreviewed.exe' in finding.text for finding in result.findings)


def test_scan_worker_stages_output_until_success(tmp_path, monkeypatch):
    try:
        from rusecurity.runtime import ensure_gui_runtime
        ensure_gui_runtime()
    except RuntimeError as exc:
        pytest.skip(str(exc))
    from rusecurity.core.scanner import ScanOptions, ScanResult
    from rusecurity.ui import workers

    output = tmp_path / 'Reports'

    def fake_scan(out, options=None, progress=None, cancel=None):
        out = Path(out)
        out.mkdir(parents=True, exist_ok=True)
        report = out / names.REPORT
        report.write_text('report', encoding='utf-8')
        addition_path = out / names.ADDITION
        addition_path.write_text('addition', encoding='utf-8')
        item = deep.DeepItem(category='Тест', title='t', fix_line='RegKey: HKCU\\X')
        deep_path = deep.save(out / names.DEEP, report, [item])
        return ScanResult(report=report, addition=addition_path, entries=1,
                          addition_entries=1, deep=deep_path, deep_count=1)

    monkeypatch.setattr(workers.scanner, 'scan', fake_scan)
    monkeypatch.setattr(analyzer, 'analyze',
                        lambda *args, **kwargs: analyzer.AnalysisResult('', 0, 0))
    bundles = []
    worker = workers.ScanWorker(output, ScanOptions())
    worker.finished_ok.connect(bundles.append)
    worker.run()
    assert bundles
    result = bundles[0].result
    assert result.report == output / names.REPORT
    assert result.report.read_text(encoding='utf-8') == 'report'
    assert result.addition == output / names.ADDITION
    assert result.deep == output / names.DEEP
    assert deep.load(result.deep, result.report)
    assert not list(output.glob('.rusecurity-scan-*'))


# --- интерфейс (если установлен PySide6) ---------------------------------

def _qt_app():
    os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
    try:
        from rusecurity.runtime import ensure_gui_runtime
        ensure_gui_runtime()
        from PySide6.QtWidgets import QApplication
    except RuntimeError as exc:
        pytest.skip(str(exc))
    return QApplication.instance() or QApplication([])


def test_exclusions_dialog_keeps_added_mask_and_enables_buttons():
    app = _qt_app()  # noqa: F841
    from rusecurity.ui.exclusions_dialog import ExclusionsDialog

    dialog = ExclusionsDialog([])
    assert not dialog._remove.isEnabled()
    dialog._add.setText('*adware*')
    dialog._accept_add()
    assert dialog.added == ['*adware*']
    assert dialog._remove.isEnabled()
    assert dialog._clear.isEnabled()


def test_refresh_preserves_other_selected_findings(tmp_path, monkeypatch):
    app = _qt_app()  # noqa: F841
    from rusecurity.ui import pages

    monkeypatch.setattr(pages.config, 'reports_dir', lambda settings: tmp_path)
    findings = [
        analyzer.Finding('Реестр', r'HKCU\Software\Test: [A] 1',
                         actions.REG_VALUE, 'значения реестра'),
        analyzer.Finding('Реестр', r'HKCU\Software\Test: [B] 2',
                         actions.REG_VALUE, 'значения реестра'),
    ]
    page = pages.ScanPage(lambda _message: None)
    page._all_findings = list(findings)
    page._fill_results(findings)
    for row in range(2):
        page._table.item(row, 0).setCheckState(pages.Qt.CheckState.Checked)
    page._exclude_one(findings[0])
    assert [finding.text for finding in page._selected()] == [findings[1].text]


def test_language_switch_keeps_scan_results(tmp_path, monkeypatch):
    app = _qt_app()  # noqa: F841
    from rusecurity import config, i18n
    from rusecurity.ui import theme
    from rusecurity.ui.main_window import MainWindow
    from PySide6.QtCore import Qt

    monkeypatch.setattr(config, 'CONFIG_PATH', tmp_path / 'rusecurity.json')
    monkeypatch.setattr(config, 'reports_dir', lambda settings: tmp_path / 'Reports')
    i18n.set_language('ru', save=False)
    theme.apply(app)
    window = MainWindow()
    finding = analyzer.Finding('Реестр', r'HKCU\Software\Test: [A] 1',
                               actions.REG_VALUE, 'значения реестра')
    window.scan_page._all_findings = [finding]
    window.scan_page._fill_results([finding])
    window.scan_page._table.item(0, 0).setCheckState(
        Qt.CheckState.Checked)
    try:
        window._switch_language('en')
        assert [item.text for item in window.scan_page._rows] == [finding.text]
        assert window.scan_page._selected()
    finally:
        i18n.set_language('ru', save=False)
        window.deleteLater()


def test_backup_directory_is_unique(tmp_path):
    from datetime import datetime
    from rusecurity.fixer import new_backup_dir

    moment = datetime(2026, 12, 23, 15, 0, 0)
    first = new_backup_dir(tmp_path, moment)
    (first / 'marker.txt').write_text('keep', encoding='utf-8')
    second = new_backup_dir(tmp_path, moment)
    assert first != second
    assert (first / 'marker.txt').read_text(encoding='utf-8') == 'keep'
    assert second.name == first.name + '_1'


def test_restore_includes_linked_registry_dacl(tmp_path):
    backup = tmp_path / 'Backups' / 'run'
    backup.mkdir(parents=True)
    (backup / 'manifest.json').write_text(json.dumps({
        'items': [
            {'id': 1, 'kind': 'reg', 'original': r'HKCU\Software\X',
             'stored': 'reg/x.reg'},
            {'id': 2, 'kind': 'reg_sd', 'original': r'HKCU\Software\X',
             'stored': 'reg_sd/x.sddl'},
            {'id': 3, 'kind': 'reg', 'original': r'HKCU\Software\Y',
             'stored': 'reg/y.reg'},
        ],
    }), encoding='utf-8')
    entries = quarantine.load_entries(tmp_path)
    selected = [entry for entry in entries if entry.kind == 'reg'
                and entry.original.endswith(r'\X')]
    expanded = quarantine.with_reg_sd(selected)
    assert {entry.kind for entry in expanded} == {'reg', 'reg_sd'}
    assert len(expanded) == 2


def test_export_zip_can_exclude_raw_data(tmp_path):
    reports = tmp_path / 'Reports'
    reports.mkdir()
    for name in (names.REPORT, names.ADDITION, names.JOURNAL, names.FIXLOG):
        (reports / name).write_text('sensitive', encoding='utf-8')
    target = report_export.export_zip(
        tmp_path / 'support.zip', reports, 'summary',
        include_reports=False, include_logs=False)
    import zipfile
    with zipfile.ZipFile(target) as archive:
        assert archive.namelist() == ['summary.md']


def test_snapshot_scope_requires_same_options(tmp_path):
    from rusecurity import snapshot
    from rusecurity.core.scanner import ScanOptions

    finding = analyzer.Finding('Реестр', 'x', actions.REG_KEY, 'ключи реестра')
    deep = ScanOptions(deep=True)
    shallow = ScanOptions(deep=False)
    assert snapshot.available(tmp_path) is False
    snapshot.save(tmp_path, [finding], deep)
    assert snapshot.available(tmp_path, snapshot.scope(deep)) is True
    assert snapshot.available(tmp_path, snapshot.scope(shallow)) is False


def test_review_flag_wins_over_path_substrings():
    app = _qt_app()  # noqa: F841
    from rusecurity.ui.pages import _finding_assessment

    finding = analyzer.Finding(
        'Свежие файлы', r'C:\Users\u\AppData\Local\Temp\acl\probe.ps1',
        actions.FILE, 'файлы', classification=analyzer.CLASS_SECURITY,
        review=True)
    assert _finding_assessment(finding)[0] == 'Требует проверки'


def test_orphan_approved_recommended_only_without_clsid(tmp_path, monkeypatch):
    def read_values(hive, path, view=None):
        if path.endswith('Shell Extensions\\Approved'):
            return {'{11111111-1111-1111-1111-111111111111}': 'Legacy extension'}
        return {}

    monkeypatch.setattr(deep.winapi, 'read_values', read_values)
    monkeypatch.setattr(deep.winapi, 'enum_keys',
                        lambda *args, **kwargs: [])
    monkeypatch.setattr(deep, '_clsid_dll', lambda clsid: '')
    monkeypatch.setattr(deep.winapi, 'key_exists',
                        lambda *args, **kwargs: False)
    items = deep._shell_extensions()
    assert items and items[0].recommended is True
    monkeypatch.setattr(deep.winapi, 'key_exists',
                        lambda *args, **kwargs: True)
    items = deep._shell_extensions()
    assert items
    assert all(not item.recommended for item in items)


def test_scan_options_are_remembered(tmp_path, monkeypatch):
    app = _qt_app()  # noqa: F841
    from rusecurity import config
    from rusecurity.core.scanner import ScanOptions
    from rusecurity.ui.pages import ScanPage

    monkeypatch.setattr(config, 'CONFIG_PATH', tmp_path / 'rusecurity.json')
    page = ScanPage(lambda _message: None)
    page._remember_options(ScanOptions(processes=False, deep=True))
    restored = ScanPage(lambda _message: None)
    assert restored._option_boxes['processes'].isChecked() is False
    assert restored._deep.isChecked() is True


def test_hardening_english_explanations_exist():
    from rusecurity import i18n
    from rusecurity.core import hardening

    previous = i18n.current()
    try:
        i18n.set_language('en', save=False)
        for rule in hardening.RULES:
            assert i18n.hardening_text(rule.id, 'note', rule.note) != rule.note
            assert i18n.hardening_text(rule.id, 'risk', rule.risk) != rule.risk
    finally:
        i18n.set_language(previous, save=False)


def test_browser_profile_roots_skip_system_profiles(tmp_path, monkeypatch):
    profile = tmp_path / 'Users' / 'Tester'
    local = profile / 'AppData' / 'Local'
    local.mkdir(parents=True)
    monkeypatch.setenv('LOCALAPPDATA', str(local))
    monkeypatch.setattr(
        browsers.winapi, 'enum_keys',
        lambda hive, path: ['S-1-5-18', 'S-1-5-21-1-2-3-1001'])
    monkeypatch.setattr(
        browsers.winapi, 'read_value',
        lambda hive, path, name, view=None: (
            r'C:\Windows\system32\config\systemprofile'
            if path.endswith('S-1-5-18') else str(profile)))
    assert browsers._profile_roots('LOCALAPPDATA', r'AppData\Local') == [local]


def test_english_progress_and_journal_messages():
    from rusecurity import i18n, deep

    previous = i18n.current()
    try:
        i18n.set_language('en', save=False)
        for _label, _check, _users in deep.QUICK_CHECKS:
            assert i18n.log_text(_label) != _label
        assert i18n.log_text('Тщательно: COM') == 'Deep: COM'
        assert i18n.log_text('Тщательно: свежие файлы (250, найдено 3)') == \
            'Deep: recent files (250, found 3)'
        assert i18n.log_text('Тщательно: файлы System32 (проверено подписей: 10)') == \
            'Deep: System32 files (signatures checked: 10)'
        assert i18n.log_text(
            'Сканирование завершено за 4,2 с: записей — 100 '
            'в основном отчёте, 50 в дополнительном') == \
            'Scan completed in 4,2 s: main report entries — 100; additional — 50'
        assert i18n.log_text(
            'С прошлого скана: новых — 2, устранено — 1') == \
            'Since the previous scan: new — 2, resolved — 1'
        assert i18n.log_text(
            '  • Расширения оболочки: 8') == '  • Shell extensions: 8'
    finally:
        i18n.set_language(previous, save=False)
