"""Корпусная оценка детекции: метрики GenFix на парах FRST/fixlist.

Тест пропускается, если корпуса `Parse_FRST_SafeZone/pairs` нет рядом
с проектом (в публичном репозитории он не хранится).
"""

import sys
from pathlib import Path

import pytest

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

import compare_all  # noqa: E402

PAIRS = PROJECT_DIR / 'Parse_FRST_SafeZone' / 'pairs'


@pytest.mark.skipif(not PAIRS.is_dir(), reason='корпус Parse_FRST отсутствует')
def test_corpus_recall_and_noise(tmp_path):
    results = [compare_all.evaluate_pair(PAIRS, index, tmp_path)
               for index in range(1, 6)]
    valid = [item for item in results if not item.error]
    assert valid, 'ни одна пара не обработана'
    expert = sum(item.expert for item in valid)
    ours = sum(item.ours for item in valid)
    matched = sum(item.matched for item in valid)
    assert expert > 0 and ours > 0
    recall = matched / expert
    extra = (ours - matched) / ours
    # Порог занижен намеренно: метрика служит для отслеживания регрессий.
    assert recall >= 0.30, f'полнота упала: {recall:.1%}'
    assert extra <= 0.85, f'доля лишних выросла: {extra:.1%}'
