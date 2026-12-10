"""Сравнение fixlist GenFix с экспертными fixlist корпуса Parse_FRST_SafeZone.

Для каждой пары ``FRST_N.txt`` + ``fixlist_N.txt`` (и ``Additional_N.txt``,
если есть) скрипт прогоняет ``GenFix.generate_fixlist`` и сравнивает наборы
действий: сколько экспертных действий воспроизведено и сколько лишних добавлено.
Служебные строки, ремонт (``sfc``, ``ipconfig``, ``netsh``, ``del``) и
контекстная чистка из сравнения исключаются.

Запуск:
    python compare_all.py --limit 50
    python compare_all.py --limit 200 --json corpus-report.json
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import GenFix  # noqa: E402
from report_parser import (  # noqa: E402
    is_boilerplate_action,
    normalize_action_for_matching,
    parse_fixlist,
)
from rusecurity.fixer import actions as act  # noqa: E402

_TRAILING_COUNTER = re.compile(r'\s*\[\d+\]\s*$')

# «Ядро»: действия, которые фиксер умеет выполнять, без удаления файлов
# (ручная чистка payload) и без ремонта/директив.
_CORE_KINDS = {
    act.REG_VALUE, act.REG_KEY, act.REG_SET, act.SERVICE, act.TASK,
    act.FIREWALL, act.SECURITY_PROVIDER, act.SHORTCUT, act.SHORTCUT_TARGET,
    act.SHORTCUT_CLEAN, act.BROWSER, act.EXTENSION, act.ADS, act.WEB_DATA,
    act.SERVICE_QUOTE, act.PROCESS_KILL, act.BITS_CANCEL,
}


@dataclass
class PairResult:
    pair: int
    expert: int = 0
    ours: int = 0
    matched: int = 0
    missing: List[str] = field(default_factory=list)
    extra: List[str] = field(default_factory=list)
    error: str = ''

    @property
    def recall(self) -> float:
        return self.matched / self.expert if self.expert else 1.0

    @property
    def extra_ratio(self) -> float:
        return len(self.extra) / self.ours if self.ours else 0.0


def _action_key(line: str) -> str:
    """Ключ для сравнения действий: без хвостового счётчика, без регистра."""
    text = normalize_action_for_matching(line)
    text = _TRAILING_COUNTER.sub('', text)
    return re.sub(r'\s+', ' ', text).strip().lower()


def _is_core(line: str) -> bool:
    """Действие относится к «ядру»: фиксер умеет его выполнить."""
    stripped = line.strip()
    if not stripped or is_boilerplate_action(stripped):
        return False
    parsed = act.parse_fixlist(stripped)
    if not parsed:
        return False
    return parsed[0].kind in _CORE_KINDS


def _actions(lines: List[str]) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for line in lines:
        if not _is_core(line):
            continue
        result.setdefault(_action_key(line), normalize_action_for_matching(line))
    return result


def _pair_paths(pairs: Path, index: int) -> Tuple[Path, Path, Path | None]:
    report = pairs / f'FRST_{index}.txt'
    expert = pairs / f'fixlist_{index}.txt'
    addition = pairs / f'Additional_{index}.txt'
    return report, expert, addition if addition.is_file() else None


def evaluate_pair(pairs: Path, index: int, output_dir: Path) -> PairResult:
    result = PairResult(pair=index)
    report, expert, addition = _pair_paths(pairs, index)
    if not report.is_file() or not expert.is_file():
        result.error = 'нет пары FRST/fixlist'
        return result
    output = output_dir / f'fixlist_{index}.txt'
    try:
        GenFix.generate_fixlist(
            str(report), output_path=str(output),
            additional_path=str(addition) if addition else None)
    except Exception as exc:  # noqa: BLE001 - отчёт не должен ронять прогон
        result.error = str(exc)
        return result
    expert_actions = _actions(parse_fixlist(str(expert)))
    ours_actions = {}
    if output.is_file():
        ours_actions = _actions(parse_fixlist(str(output)))
    result.expert = len(expert_actions)
    result.ours = len(ours_actions)
    result.matched = len(set(expert_actions) & set(ours_actions))
    result.missing = [expert_actions[key]
                      for key in set(expert_actions) - set(ours_actions)]
    result.extra = [ours_actions[key]
                    for key in set(ours_actions) - set(expert_actions)]
    return result


def _print_summary(results: List[PairResult], verbose: bool) -> None:
    valid = [item for item in results if not item.error]
    errors = [item for item in results if item.error]
    expert_total = sum(item.expert for item in valid)
    ours_total = sum(item.ours for item in valid)
    matched_total = sum(item.matched for item in valid)
    recall = matched_total / expert_total if expert_total else 1.0
    extra_ratio = (ours_total - matched_total) / ours_total if ours_total else 0.0
    print(f'Пар обработано: {len(valid)} (ошибок: {len(errors)})')
    print(f'Экспертных действий: {expert_total}; наших: {ours_total}; '
          f'совпало: {matched_total}')
    print(f'Полнота (recall): {recall:.1%}')
    print(f'Доля лишних действий: {extra_ratio:.1%}')
    if errors:
        print('Ошибки:')
        for item in errors[:10]:
            print(f'  {item.pair}: {item.error}')
    if verbose and valid:
        print('Худшие пары по полноте:')
        for item in sorted(valid, key=lambda pair: pair.recall)[:10]:
            print(f'  {item.pair}: recall={item.recall:.0%} '
                  f'эксперт={item.expert} наших={item.ours} '
                  f'лишних={len(item.extra)}')


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pairs', default='Parse_FRST_SafeZone/pairs',
                        help='каталог с парами FRST/fixlist')
    parser.add_argument('--limit', type=int, default=50,
                        help='сколько пар обработать')
    parser.add_argument('--offset', type=int, default=1,
                        help='номер первой пары')
    parser.add_argument('--json', default='', help='сохранить отчёт в JSON')
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args(argv)

    logging.getLogger('generate_fixlist').setLevel(logging.ERROR)
    pairs = Path(args.pairs)
    if not pairs.is_dir():
        print(f'Каталог корпуса не найден: {pairs}', file=sys.stderr)
        return 2
    results: List[PairResult] = []
    with tempfile.TemporaryDirectory() as tmp:
        output_dir = Path(tmp)
        for index in range(args.offset, args.offset + args.limit):
            results.append(evaluate_pair(pairs, index, output_dir))
    _print_summary(results, args.verbose)
    if args.json:
        Path(args.json).write_text(json.dumps([
            {'pair': item.pair, 'expert': item.expert, 'ours': item.ours,
             'matched': item.matched, 'missing': item.missing,
             'extra': item.extra, 'error': item.error}
            for item in results], ensure_ascii=False, indent=2),
            encoding='utf-8')
        print(f'Отчёт: {args.json}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
