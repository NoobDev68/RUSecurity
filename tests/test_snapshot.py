"""Тесты снимка находок между сканированиями."""

import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from rusecurity import snapshot  # noqa: E402
from rusecurity.analyzer import Finding  # noqa: E402


def _finding(fix: str, text: str = '') -> Finding:
    return Finding(category='Реестр', text=text or fix, kind='reg_key',
                   kind_label='ключи реестра', fix=fix)


def test_save_and_load(tmp_path):
    snapshot.save(tmp_path, [_finding('RegKey: HKCU\\A'),
                             _finding('RegKey: HKCU\\B')])
    assert snapshot.load(tmp_path) == {'regkey: hkcu\\a', 'regkey: hkcu\\b'}


def test_diff_new_and_vanished(tmp_path):
    snapshot.save(tmp_path, [_finding('RegKey: HKCU\\A'),
                             _finding('RegKey: HKCU\\B')])
    previous = snapshot.load(tmp_path)
    current = [_finding('RegKey: HKCU\\B'), _finding('RegKey: HKCU\\C')]
    new_items, vanished = snapshot.diff(previous, current)
    assert [item.fix for item in new_items] == ['RegKey: HKCU\\C']
    assert vanished == 1


def test_missing_snapshot_is_empty(tmp_path):
    assert snapshot.load(tmp_path) == set()

def test_available_flag(tmp_path):
    assert snapshot.available(tmp_path) is False
    snapshot.save(tmp_path, [])
    assert snapshot.available(tmp_path) is True
