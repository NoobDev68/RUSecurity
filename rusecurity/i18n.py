"""Локализация интерфейса: русский и английский.

Ключ перевода — русская строка, как она написана в интерфейсе. Так проще
поддерживать: непереведённые строки остаются на русском, а не превращаются
в технические ключи. Язык хранится в rusecurity.json и применяется при старте.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict

from . import config
from .hardening_en import TRANSLATIONS as _HARDENING_EN

LANGUAGES = {'ru': 'Русский', 'en': 'English'}

_current = 'ru'

_TRANSLATIONS: Dict[str, str] = {
    # --- оболочка ---------------------------------------------------------
    'Сканирование': 'Scanning',
    'Карантин': 'Quarantine',
    'Журнал': 'Log',
    'Отблагодарить автора': 'Support the author',
    'Создатели: ThreeR и DeepSeek.': 'Creators: ThreeR and DeepSeek.',
    'портативная': 'portable',
    'Сменить язык интерфейса': 'Switch interface language',
    'Язык': 'Language',
    'Язык интерфейса: {name}': 'Interface language: {name}',
    'Дождитесь завершения текущей операции.':
        'Wait for the current operation to finish.',

    # --- экран сканирования ----------------------------------------------
    'Отметьте разделы и нажмите «Сканировать». Найденные элементы можно '
    'исправить выборочно или отметить всё кнопкой «Рекомендовано».':
        'Select the sections and click “Scan”. Found items can be fixed '
        'selectively or all at once with “Recommended”.',
    'Виды сканирования': 'Scan sections',
    'включены все — снимите галочки у ненужных':
        'all enabled — clear the ones you don’t need',
    'Основной отчёт': 'Main report',
    'Дополнительный отчёт': 'Additional report',
    'Сканировать': 'Scan',
    'Готово к сканированию.': 'Ready to scan.',
    'Права: администратор — доступны все разделы (BCD, службы, журналы).':
        'Privileges: administrator — all sections are available (BCD, services, logs).',
    'Права: пользователь — BCD, часть служб и журналы будут недоступны. '
    'Запустите программу от имени администратора.':
        'Privileges: standard user — BCD, some services and logs will be '
        'unavailable. Run the program as administrator.',

    # --- варианты сканирования -------------------------------------------
    'Процессы': 'Processes',
    'Реестр': 'Registry',
    'Задачи': 'Tasks',
    'Службы': 'Services',
    'Драйверы': 'Drivers',
    'Перехваты': 'Hijacks',
    'Быстрые проверки': 'Quick checks',
    'Быстрые проверки: перехваты Winsock и URL-протоколов, '
    'безопасный режим, KnownDLLs, кодеки, PUP-программы, битые '
    'записи в списке программ и сетевые провайдеры. '
    'Читают только реестр.':
        'Quick checks: Winsock and URL protocol hijacks, safe mode, KnownDLLs, '
        'codecs, PUP programs, broken program entries and network providers. '
        'Registry reads only.',
    'PUP-программы': 'PUP programs',
    'Битые записи программ': 'Broken program entries',
    'Провайдеры': 'Providers',
    'Файлы System32': 'System32 files',
    'Ограничения системы': 'System restrictions',
    'Пустые записи программ': 'Empty program entries',
    'Устаревшее ПО': 'Outdated software',
    'Защита системы': 'System protection',
    'Ассоциации файлов': 'File associations',
    'Контроль учётных записей': 'User Account Control',
    'Уязвимые драйверы': 'Vulnerable drivers',
    'Остатки PUP': 'PUP leftovers',
    'Подмена средств доступности': 'Accessibility tools hijack',
    'Провайдеры AMSI': 'AMSI providers',
    'Помощники netsh': 'netsh helpers',
    'Автозапуск команд': 'Command autorun',
    'App Paths': 'App Paths',
    'Автозагрузка RunEx': 'RunEx autostart',
    'Закрепление в .NET': '.NET persistence',
    'Редкие точки закрепления': 'Rare persistence points',
    'Ловушки автозапуска': 'Autorun traps',
    'Учётные записи': 'Accounts',
    'Центр безопасности': 'Security Center',
    'Программы': 'Programs',
    'Потоки NTFS': 'NTFS streams',
    'Брандмауэр': 'Firewall',
    'Автозагрузка': 'Startup',
    'Ассоциации': 'Associations',
    'Точки восстановления': 'Restore points',
    'Ярлыки': 'Shortcuts',
    'Диски': 'Drives',
    'Ошибки журнала': 'Event log errors',
    'Другие области': 'Other areas',

    # --- результаты -------------------------------------------------------
    'Найденные элементы': 'Found items',
    'Отметьте то, что нужно исправить, или нажмите «Рекомендовано».':
        'Check what to fix, or click “Recommended”.',
    'Изменить разделы': 'Change sections',
    'Сканировать снова': 'Scan again',
    'Запустить сканирование заново с теми же разделами':
        'Rescan with the same sections',
    'Найдено элементов: 0': 'Found items: 0',
    'Найдено элементов: {count}': 'Found items: {count}',
    'Подозрительных элементов не найдено': 'No suspicious items found',
    'К разделам сканирования': 'Back to scan sections',
    'Проверены выбранные разделы — исправлять нечего. При необходимости '
    'измените разделы и запустите сканирование заново.':
        'The selected sections were checked — nothing to fix. Change the '
        'sections and run a new scan if needed.',
    'Директивы:': 'Directives:',
    'Точка восстановления': 'Restore point',
    'Перезагрузить систему': 'Restart system',
    'Очистить временные файлы': 'Clear temporary files',
    'Очистить кэш и куки браузеров': 'Clear browser cache and cookies',
    'Закрыть блокирующие процессы': 'Close blocking processes',
    'CreateRestorePoint: создать точку восстановления перед исправлением.':
        'CreateRestorePoint: create a restore point before fixing.',
    'Reboot: перезагрузить систему после исправления (службы и драйверы).':
        'Reboot: restart the system after fixing (services and drivers).',
    'EmptyTemp: удалить содержимое папок Temp (%TEMP%, %TMP%, '
    'C:\\Windows\\Temp). Куки и профили браузеров не затрагиваются.':
        'EmptyTemp: delete the contents of the Temp folders (%TEMP%, %TMP%, '
        'C:\\Windows\\Temp). Browser cookies and profiles are not touched.',
    'ClearBrowserCache: удалить кэш и куки Chrome, Edge, Brave, Yandex '
    'и Firefox. Вы выйдете из всех аккаунтов на сайтах.':
        'ClearBrowserCache: delete cache and cookies of Chrome, Edge, Brave, '
        'Yandex and Firefox. You will be logged out of all websites.',
    'CloseProcesses: завершить только процессы, чьи файлы выбраны к удалению '
    '(например, браузер перед удалением папки расширения). Остальные программы не трогает.':
        'CloseProcesses: terminate only processes whose files are selected for '
        'deletion (for example, the browser before deleting an extension folder). '
        'Other programs are not touched.',
    'Рекомендовано': 'Recommended',
    'Отметить найденные элементы и включить нужные директивы по анализу':
        'Select found items and enable the directives suggested by the analysis',
    'Исправить': 'Fix',
    'только вручную': 'manual only',
    'Отмечено: {count} {word}.': 'Selected: {count} {word}.',
    'Галочки сняты.': 'All unchecked.',
    'Снять всё': 'Unselect all',
    'Снять галочки со всех элементов': 'Uncheck every item',
    'Отметить все элементы, которые исправляются автоматически':
        'Select every item that can be fixed automatically',
    'Отмечено рекомендуемых: {count} из {total}.': 'Recommended selected: {count} of {total}.',
    'Остальные требуют вашего решения.': 'The rest are up to you.',
    'Отметить рекомендованные элементы и включить нужные директивы '
    'по анализу. Остальные элементы остаются на ваше усмотрение.':
        'Mark the recommended items and apply the matching directives. '
        'Other items are left to your judgement.',
    'Исправление...': 'Fixing…',
    'Исправление завершено.': 'Fix completed.',
    'Исправление завершено. Запустите сканирование заново, чтобы проверить результат.':
        'Fix completed. Run a new scan to verify the result.',

    # --- исправление ------------------------------------------------------
    'Исправить выбранное?': 'Fix selected items?',
    'Будут изменены системные настройки.': 'System settings will be changed.',
    'Перед изменениями создаются точка восстановления и резервные копии, '
    'удалённое сохраняется в карантин.':
        'A restore point and backups are created before changes; removed items '
        'are kept in quarantine.',
    'После исправления потребуется перезагрузка — программа предложит её.':
        'A restart will be required after fixing — the program will offer it.',
    'Очистка Temp удалит содержимое папок %TEMP%, %TMP% и '
    'C:\\Windows\\Temp. Незавершённые установки и обновления '
    'могут прерваться, а открытые программы — потерять временные '
    'данные. Куки, сохранённые пароли и входы в аккаунты не '
    'затрагиваются.':
        'Clearing Temp deletes the contents of %TEMP%, %TMP% and '
        'C:\\Windows\\Temp. Unfinished installations and updates may break, '
        'and running programs may lose temporary data. Cookies, saved '
        'passwords and account sessions are not affected.',
    'Будут удалены кэш и куки Chrome, Edge, Brave, Yandex и '
    'Firefox. Браузеры будут закрыты, и вы выйдете из всех '
    'аккаунтов на сайтах.':
        'Cache and cookies of Chrome, Edge, Brave, Yandex and Firefox will be '
        'deleted. Browsers will be closed and you will be logged out of all '
        'websites.',
    'Настройки браузера правятся в файлах профиля, поэтому браузер '
    'будет закрыт; вкладки восстановятся при следующем запуске.':
        'Browser settings are edited in profile files, so the browser will be '
        'closed; tabs will be restored on the next start.',
    'Требуется перезагрузка': 'Restart required',
    'Для завершения исправления нужно перезагрузить компьютер.':
        'The computer must be restarted to complete the fix.',
    'Можно перезагрузить сейчас (через 30 секунд) или отложить '
    'и сделать это вручную позже.':
        'You can restart now (in 30 seconds) or postpone and do it manually later.',
    'Перезагрузить сейчас': 'Restart now',
    'Позже': 'Later',
    'Перезагрузка запланирована через 30 секунд. Отменить: shutdown /a.':
        'Restart scheduled in 30 seconds. Cancel with: shutdown /a.',
    'Не удалось запланировать перезагрузку. Перезагрузите компьютер вручную.':
        'Could not schedule the restart. Restart the computer manually.',
    'Требуется перезагрузка — перезагрузите компьютер вручную позже.':
        'Restart required — restart the computer manually later.',
    'Директивы: {names}': 'Directives: {names}',
    'Исправление завершено с ошибками': 'Fix completed with errors',
    'Исправление выполнено': 'Fix completed',
    'Исправление не выполнено': 'Fix not completed',
    'Итог: изменено {changed}, ошибок {failed}, вручную {manual}':
        'Result: changed {changed}, failed {failed}, manual {manual}',
    'Подробности — в разделе «Журнал».': 'See the “Log” section for details.',
    'Подробности и пути резервных копий — в разделе «Журнал».':
        'Details and backup paths are in the “Log” section.',
    '{message}\n\nПодробности — в разделе «Журнал».':
        '{message}\n\nSee the “Log” section for details.',

    # --- таблица найденного ----------------------------------------------
    'Категория': 'Category',
    'Действие': 'Action',
    'Элемент': 'Item',

    # --- сканирование -----------------------------------------------------
    'Сканирование...': 'Scanning…',
    'Сканирование завершено за {seconds} с.': 'Scan completed in {seconds} s.',
    'Идёт сканирование. Остановить его и закрыть программу?':
        'A scan is running. Stop it and close the program?',
    'Сканирование останавливается. Закройте окно через пару секунд.':
        'The scan is still stopping. Close the window in a couple of seconds.',
    'Идёт операция': 'Operation in progress',
    'Дождитесь завершения операции, чтобы закрыть программу.':
        'Wait for the operation to finish before closing the program.',
    'Собрано записей: {entries} в основном отчёте{addition} · время: {seconds} с':
        'Records collected: {entries} in the main report{addition} · time: {seconds} s',
    ' · новых: {new} · устранено: {gone}':
        ' · new: {new} · resolved: {gone}',
    'Только новые': 'Only new',
    'Показать только находки, которых не было в прошлом скане':
        'Show only findings that were absent in the previous scan',
    ', {count} в дополнительном': ', {count} in the additional report',
    'Ошибка: {message}': 'Error: {message}',
    'Сканирование не удалось': 'Scan failed',
    'Ничего не выбрано': 'Nothing selected',
    'Отметьте хотя бы один раздел сканирования.':
        'Select at least one scan section.',

    # --- прогресс сканера -------------------------------------------------
    'Запланированные задачи': 'Scheduled tasks',
    'Реестр: автозагрузка': 'Registry: startup',
    'Реестр: политики': 'Registry: policies',
    'Установленные программы': 'Installed programs',
    'Пользовательские CLSID': 'Custom CLSIDs',
    'Альтернативные потоки данных': 'Alternate data streams',
    'Браузеры Chromium': 'Chromium browsers',
    'Браузер Firefox': 'Firefox browser',

    # --- карантин ---------------------------------------------------------
    'Всё, что удалил фиксер, лежит в Reports\\Backups. Можно вернуть файлы '
    'и ветки реестра, удалить выбранные записи или очистить карантин полностью.':
        'Everything the fixer removed is stored in Reports\\Backups. You can '
        'restore files and registry keys, delete selected entries or clear the '
        'whole quarantine.',
    'Когда': 'When',
    'Тип': 'Type',
    'Что вернуть': 'What to restore',
    'Обновить': 'Refresh',
    'Вернуть выбранное': 'Restore selected',
    'Удалить выбранное': 'Delete selected',
    'Очистить карантин': 'Clear quarantine',
    'Удалить из карантина?': 'Delete from quarantine?',
    'Безвозвратно удалить записей: {count}': 'Permanently delete {count} entries',
    'Файлы и .reg-бэкапы будут удалены. Восстановить их после этого нельзя.':
        'Files and .reg backups will be deleted. They cannot be restored afterwards.',
    'Очистить карантин?': 'Clear quarantine?',
    'Карантин будет очищен полностью.': 'The quarantine will be cleared completely.',
    'Будет удалено записей: {count}. Все файлы и .reg-бэкапы исчезнут '
    'без возможности восстановления.':
        'Entries to delete: {count}. All files and .reg backups will be gone '
        'permanently.',
    'Восстановление...': 'Restoring…',
    'Удаление...': 'Deleting…',
    'Очистка карантина...': 'Clearing quarantine…',
    'Удалено: {count}': 'Deleted: {count}',
    ', ошибок: {count}': ', errors: {count}',
    'Не удалось удалить': 'Delete failed',
    'Карантин уже пуст': 'Quarantine is already empty',
    'реестр': 'registry',
    'файл': 'file',
    'hosts': 'hosts',
    'Записей: {count}': 'Entries: {count}',
    'Карантин пуст': 'Quarantine is empty',
    'Сначала выделите строки': 'Select rows first',
    'Вернуть из карантина?': 'Restore from quarantine?',
    'Будет восстановлено объектов: {count}': 'Objects to restore: {count}',
    'Файлы вернутся на прежние места, hosts будет перезаписан, ветки реестра '
    'импортируются из бэкапа. Существующие файлы не перезаписываются, кроме hosts.':
        'Files will be returned to their original locations, hosts will be '
        'overwritten, registry keys will be imported from the backup. Existing '
        'files are not overwritten, except hosts.',

    # --- журнал -----------------------------------------------------------
    'Подробный лог: время запуска, разделы сканирования, найденные элементы, '
    'исправления, ошибки и резервные копии.':
        'Detailed log: start time, scan sections, found items, fixes, errors '
        'and backups.',
    'Очистить журнал': 'Clear log',
    'Открыть папку журнала': 'Open log folder',
    'Открыть папку с журналом и отчётами':
        'Open the folder with the log and reports',
    'Удалить все записи журнала': 'Delete all log entries',
    'Очистить журнал?': 'Clear log?',
    'Все записи журнала будут удалены.': 'All log entries will be deleted.',

    # --- откат исправлений -------------------------------------------------
    'Откат исправлений': 'Rollback',
    'Каждое исправление сохраняет бэкап: выберите его, отметьте объекты '
    'и верните файлы, ветки реестра и hosts.':
        'Every fix keeps a backup: select it, mark the objects and restore '
        'files, registry keys and hosts.',
    'Объекты выбранного исправления:': 'Objects of the selected fix:',

    # --- статусы и категории ---------------------------------------------
    'выполнено': 'done',
    'ошибка': 'failed',
    'не найдено': 'not found',
    'вручную': 'manual',
    'пропущено': 'skipped',
    'план': 'planned',
    'процессы': 'processes',
    'нет': 'none',
    'Политики': 'Policies',
    'Расширения оболочки': 'Shell extensions',
    'Браузеры': 'Browsers',
    'Службы и драйверы': 'Services and drivers',
    'Файлы': 'Files',
    'Прочее': 'Other',
    'Оценка': 'Assessment',
    'Угроза': 'Threat',
    'Проблема безопасности': 'Security issue',
    'Мусор': 'Junk',
    'Системная проблема': 'System problem',
    'Требует проверки': 'Needs review',
    'Класс: {assessment}\nСтатус: {status}\nОснование: {basis}':
        'Class: {assessment}\nStatus: {status}\nBasis: {basis}',
    'Класс: {assessment}': 'Class: {assessment}',
    'Статус: {status}': 'Status: {status}',
    'Основание: {basis}': 'Basis: {basis}',
    'рекомендуется': 'recommended',
    'требует решения пользователя': 'user decision required',
    'эвристический или ручной анализ': 'heuristic or manual analysis',
    'обнаружен признак вредоносной активности':
        'a sign of malicious activity was detected',
    'небезопасная системная настройка': 'insecure system setting',
    'остаточная запись без рабочего объекта': 'orphaned record without a working object',
    'системная запись с отсутствующим объектом': 'system record with a missing object',
    'возможная неисправность Windows или программы':
        'possible Windows or application malfunction',
    'автоматическая классификация недостаточно уверена':
        'automatic classification is not confident enough',
    'Оценка находок:': 'Item assessment:',
    'Перехват Winsock': 'Winsock hijack',
    'URL-протоколы': 'URL protocols',
    'Безопасный режим': 'Safe mode',
    'Подмена системных DLL': 'System DLL substitution',
    'Кодеки': 'Codecs',
    'Что означают оценки?': 'What do the assessments mean?',
    'Что означают оценки': 'What the assessments mean',
    'Оценки находок': 'Item assessments',
    'Понятно': 'Got it',
    '{name}: {meaning}': '{name}: {meaning}',
    'Оценка показывает, чем является найденный элемент: угрозой, '
    'небезопасной настройкой, остаточной записью или сбоем системы. '
    'Кнопка «Рекомендовано» отмечает только те элементы, которые '
    'безопасно исправить автоматически.':
        'The assessment tells what a found item is: a threat, an insecure '
        'setting, an orphaned record or a system failure. “Recommended” marks '
        'only the items that are safe to fix automatically.',
    'Признаки вредоносной активности: вредоносное расширение, опасный домен '
    'или подозрительная команда автозапуска. Проверьте элемент и удалите его.':
        'Signs of malicious activity: a malicious extension, a dangerous domain '
        'or a suspicious startup command. Review the item and remove it.',
    'Опасная или ослабленная настройка Windows, браузера или брандмауэра. '
    'Система работает, но защита снижена; исправление возвращает '
    'безопасное значение.':
        'A dangerous or weakened Windows, browser or firewall setting. The '
        'system works, but protection is reduced; the fix restores a safe value.',
    'Остаточная запись: ссылается на удалённый файл, задачу или программу. '
    'Сама по себе не вредит, но засоряет систему и мешает диагностике.':
        'An orphaned record that points to a deleted file, task or program. It '
        'does no harm by itself but clutters the system and hinders diagnostics.',
    'Сломанная служба, драйвер, ярлык или ассоциация. Может мешать работе '
    'Windows и установленных программ.':
        'A broken service, driver, shortcut or file association. It may disturb '
        'Windows and installed programs.',
    'Автоматическая оценка неуверенна или элемент исправляется только '
    'вручную. Решение принимает пользователь.':
        'The automatic assessment is not confident, or the item can only be '
        'fixed manually. The decision is up to the user.',

    # --- виды действий фиксера -------------------------------------------
    'значения реестра': 'registry values',
    'ключи реестра': 'registry keys',
    'восстановление настроек': 'settings restore',
    'задачи': 'tasks',
    'правила брандмауэра': 'firewall rules',
    'записи Центра безопасности': 'Security Center entries',
    'ярлыки': 'shortcuts',
    'ярлыки автозагрузки': 'startup shortcuts',
    'файлы и папки': 'files and folders',
    'альтернативные потоки': 'alternate streams',
    'очистка Temp': 'Temp cleanup',
    'экспорт веток': 'key export',
    'точка восстановления': 'restore point',
    'перезагрузка': 'reboot',
    'служебные строки': 'service lines',

    # --- причины «только вручную» ----------------------------------------
    'политики групповых политик удаляются вручную':
        'group policies are removed manually',
    'настройки браузера правятся в его профиле':
        'browser settings are edited in its profile',
    'расширение оболочки удаляется вручную':
        'shell extension is removed manually',
    'неизвестная команда fixlist': 'unknown fixlist command',
    'не разобрать путь реестра': 'cannot parse registry path',
    'нет имени значения реестра': 'no registry value name',
    'Что изменено': 'Changes',
    'Объектов': 'Items',
    'файлы': 'files',
    'значение реестра': 'registry value',
    'файл настроек': 'settings file',
    'настройки браузера': 'browser settings',
    'расширения': 'extensions',
    'Доступно откатов: {count}': 'Available rollbacks: {count}',
    'Откатывать нечего — исправлений с бэкапами нет':
        'Nothing to roll back — no fixes with backups',
    'Откатить выбранное': 'Roll back selected',
    'Вернуть файлы и параметры реестра из выбранного исправления':
        'Restore files and registry values from the selected fix',
    'Сначала выделите исправление': 'Select a fix first',
    'В бэкапе этого исправления нет данных':
        'This backup has no recoverable items',
    'Откатить исправление от {created}?': 'Roll back the fix from {created}?',
    'Будут возвращены объекты из бэкапа: {count}.':
        'Items will be restored from the backup: {count}.',
    'Файлы вернутся на прежние места, ветки реестра импортируются, '
    'hosts перезаписывается. Если по прежнему пути появился другой '
    'файл, он будет перемещён в папку бэкапа. Службы и драйверы '
    'заработают после перезагрузки.':
        'Files return to their original places, registry keys are imported, '
        'hosts is overwritten. If another file now occupies the original path, '
        'it is moved into the backup folder. Services and drivers will work '
        'after a reboot.',
    'Откат...': 'Rolling back...',
    'Отметьте объекты, которые нужно вернуть':
        'Mark the objects you want to restore',
    'задача': 'task',
    'Открыть папку': 'Open folder',
    'Открыть папку с бэкапами выбранного исправления':
        'Open the backup folder of the selected fix',
    'Папка бэкапа не найдена': 'Backup folder not found',    'Откат выполнен': 'Rollback completed',
    'Обработано объектов: {count}.\n\nСлужбы и драйверы заработают после '
    'перезагрузки.':
        'Items processed: {count}.\n\nServices and drivers will work after a '
        'reboot.',
    'Откат завершён с ошибками': 'Rollback finished with errors',
    'Часть объектов вернуть не удалось. Подробности — в журнале и в '
    'restore-log.txt папки бэкапа.':
        'Some items could not be restored. See the log and restore-log.txt in '
        'the backup folder.',
    'Откат не выполнен': 'Rollback failed',

    # --- проверка безопасности -------------------------------------------
    'Проверка безопасности': 'Security check',
    'Проверяет параметры, которые ослабляют защиту: учётные данные, '
    'удалённый доступ, SMB, брандмауэр, журналирование и обновления. '
    'Ниже — весь список проверок; нажмите на строку, чтобы прочитать '
    'описание до запуска.':
        'Checks the settings that weaken protection: credentials, remote '
        'access, SMB, firewall, logging and updates. The full list of checks '
        'is shown below — click a row to read its description before running.',
    'Проверка ещё не запускалась — показаны все проверяемые параметры.':
        'The check has not run yet — all checked parameters are listed below.',
    'Проверить': 'Check',
    'Готово к проверке.': 'Ready to check.',
    'Идёт проверка...': 'Checking...',
    'Проверка завершена.': 'Check completed.',
    'Проверка не выполнена': 'Check failed',
    'Отклонений не найдено': 'No deviations found',
    'Все проверяемые параметры соответствуют рекомендуемым значениям.':
        'All checked settings match the recommended values.',
    'Отклонений: {count} · высокая {high} · средняя {medium} · низкая {low}':
        'Deviations: {count} · high {high} · medium {medium} · low {low}',
    'Отметить всё': 'Select all',
    'Отметить все проверки, которые исправляются автоматически':
        'Select every check that can be fixed automatically',
    'Отметить рекомендуемые проверки — важные исправления без риска '
    'для сети и устройств. Уже отмеченные остаются.':
        'Mark the recommended checks — important fixes that do not risk the '
        'network or devices. Already selected ones stay.',
    'рекомендуется к исправлению': 'recommended for fixing',
    'необязательная проверка': 'optional check',
    'Сейчас: {current} · должно быть: {expected}':
        'Current: {current} · expected: {expected}',
    'Почему исправлять: {reason}': 'Why fix: {reason}',
    'Возможные минусы: {risk}': 'Possible downsides: {risk}',
    'Как исправить: {how}': 'How to fix: {how}',
    'Команда PowerShell (от администратора):':
        'PowerShell command (run as administrator):',
    'Изменение обратимо: перед исправлением сохраняется копия ветки реестра.':
        'The change is reversible: the registry key is backed up before fixing.',
    'Отмечены рекомендуемые проверки: {count} из {total} исправляемых. '
    'Остальные выберите сами.':
        'Recommended checks selected: {count} of {total} fixable. '
        'Select the rest yourself.',
    'Раздел': 'Section',
    'Проверка': 'Check',
    'Сейчас': 'Current',
    'Должно быть': 'Expected',
    'Важность': 'Severity',
    'высокая': 'high',
    'средняя': 'medium',
    'низкая': 'low',
    'исправляется только вручную': 'fixed manually only',
    'Исправлять нечего': 'Nothing to fix',
    'Выбранные отклонения исправляются только вручную.':
        'The selected deviations can only be fixed manually.',
    'Будут изменены параметры безопасности системы.':
        'System security settings will be changed.',
    'Отклонений выбрано: {count} (высокая {high}, средняя {medium}, '
    'низкая {low}).':
        'Selected deviations: {count} (high {high}, medium {medium}, '
        'low {low}).',
    'Перед изменениями создаются точка восстановления и резервные копии '
    'веток реестра, поэтому исправление обратимо.':
        'A restore point and registry backups are created first, so the '
        'change can be reverted.',
    'Часть изменений вступит в силу после перезагрузки — '
    'программа предложит её.':
        'Some changes take effect after a reboot — the program will offer it.',
    'Запустите проверку заново, чтобы убедиться в результате.':
        'Run the check again to confirm the result.',
    'Создать точку восстановления перед исправлением.':
        'Create a restore point before fixing.',
    'Запланировать перезагрузку не удалось — перезагрузите вручную.':
        'Could not schedule the reboot — restart manually.',

    # --- разделы проверки безопасности -----------------------------------
    'Учётные данные и аутентификация': 'Credentials and authentication',
    'Удалённый доступ': 'Remote access',
    'Сетевое окружение': 'Network environment',
    'Журналирование': 'Logging',
    'Обновления и прочее': 'Updates and other',

    # --- проверки безопасности -------------------------------------------
    'Уровень проверки подлинности NTLM': 'NTLM authentication level',
    'Защита LSASS (LSA protection)': 'LSASS protection (LSA protection)',
    'Запрет анонимного перечисления': 'Anonymous enumeration disabled',
    'Запрет анонимного доступа к SAM': 'Anonymous SAM access disabled',
    'Запрет входа с пустым паролем': 'Blank password logon disabled',
    'Запрет хранения LM-хэшей': 'LM hash storage disabled',
    'Запрет хранения паролей в WDigest': 'WDigest password storage disabled',
    'Ограничение исходящего NTLM': 'Outgoing NTLM restriction',
    'Удалённый рабочий стол отключён': 'Remote Desktop is disabled',
    'RDP требует Network Level Authentication':
        'RDP requires Network Level Authentication',
    'RDP использует TLS': 'RDP uses TLS',
    'Минимальный уровень шифрования RDP': 'Minimum RDP encryption level',
    'Сервер SMB1 отключён': 'SMB1 server disabled',
    'Анонимный доступ к сетевым папкам запрещён':
        'Anonymous access to network shares disabled',
    'Подпись SMB для входящих подключений': 'SMB signing for incoming connections',
    'Подпись SMB для исходящих подключений': 'SMB signing for outgoing connections',
    'LLMNR отключён': 'LLMNR disabled',
    'Брандмауэр: профиль «Домен»': 'Firewall: domain profile',
    'Брандмауэр: профиль «Частный»': 'Firewall: private profile',
    'Брандмауэр: профиль «Публичный»': 'Firewall: public profile',
    'Журнал блоков PowerShell': 'PowerShell script block log',
    'Журнал модулей PowerShell': 'PowerShell module log',
    'Стенограмма PowerShell': 'PowerShell transcript',
    'Размер журнала Security': 'Security log size',
    'Служба журналов событий включена': 'Event log service is enabled',
    'Автоматическое обновление не отключено': 'Automatic updates are not disabled',
    'Сервер обновлений не подменён': 'Update server is not redirected',

    # --- отмена, фильтры, исключения и экспорт ----------------------------
    'Остановить': 'Stop',
    'Останавливаю…': 'Stopping…',
    'Сканирование отменено.': 'Scan cancelled.',
    'Поиск по найденному…': 'Search found items…',
    'Все категории': 'All categories',
    'Ничего не найдено по фильтру.': 'Nothing matches the filter.',
    'Показано: {shown} из {total}': 'Shown: {shown} of {total}',
    'Скрыто исключениями: {count}': 'Hidden by exclusions: {count}',
    'Исключений: {count}': 'Exclusions: {count}',
    'Все найденные элементы скрыты исключениями: {count}. '
    'Верните их через «Исключения…».':
        'All found items are hidden by exclusions: {count}. '
        'Restore them via “Exclusions…”.',
    'Исключения…': 'Exclusions…',
    'Исключения ({count})': 'Exclusions ({count})',
    'Посмотреть скрытые элементы и вернуть их в результаты':
        'View hidden items and restore them to the results',
    'Исключить выбранное': 'Exclude selected',
    'Скрыть выбранные элементы при следующих сканированиях':
        'Hide the selected items in future scans',
    'Исключено: {count}': 'Excluded: {count}',
    'Исключения': 'Exclusions',
    'Скрытые элементы не показываются при следующих сканированиях.':
        'Hidden items are not shown in future scans.',
    'Снимите галочки с тех, что нужно вернуть в результаты проверки.':
        'Clear the checkboxes of the items to restore.',
    'Вернуть выбранные': 'Restore selected',
    'Очистить всё': 'Clear all',
    'Закрыть': 'Close',
    'Отметьте элементы, которые нужно вернуть.':
        'Check the items to restore.',
    'Очистить исключения?': 'Clear exclusions?',
    'Все скрытые элементы снова появятся в результатах.':
        'All hidden items will appear in the results again.',
    'Исключить из проверок': 'Exclude from checks',
    'Открыть папку файла': 'Open file folder',
    'Открыть в Regedit': 'Open in Regedit',
    'Скопировать путь': 'Copy path',
    'Скопировать строку': 'Copy line',
    'Путь реестра сокращён в отчёте — проверьте в Regedit вручную':
        'The registry path is shortened in the report — check it in Regedit manually',
    'Путь не найден': 'Path not found',
    'Папка не существует: {path}': 'The folder does not exist: {path}',
    'Путь скопирован — вставьте его в адресную строку Regedit (Ctrl+L).':
        'Path copied — paste it into the Regedit address bar (Ctrl+L).',
    'Скопировано.': 'Copied.',
    'Экспорт': 'Export',
    'Сводка (Markdown)': 'Summary (Markdown)',
    'Архив для поддержки (ZIP)': 'Support archive (ZIP)',
    'Сохранить сводку': 'Save summary',
    'Сохранить архив для поддержки': 'Save support archive',
    'Сводка сохранена': 'Summary saved',
    'Сводка сохранена: {path}': 'Summary saved: {path}',
    'Архив сохранён': 'Archive saved',
    'Архив сохранён: {path}': 'Archive saved: {path}',
    'Не удалось сохранить сводку': 'Could not save the summary',
    'Не удалось сохранить архив': 'Could not save the archive',

    # --- предпросмотр исправления -----------------------------------------
    'Предпросмотр исправления': 'Fix preview',
    'Проверьте план перед применением.':
        'Review the plan before applying.',
    'Объект': 'Object',
    'Что будет сделано': 'What will be done',
    'Будет изменено: {planned} · вручную: {manual} · не найдено: {missing}':
        'Will be changed: {planned} · manual: {manual} · not found: {missing}',
    'ошибок: {count}': 'errors: {count}',
    'Применить': 'Apply',
    'Отмена': 'Cancel',
    'В плане нет изменений — исправлять нечего.':
        'There are no changes in the plan — nothing to fix.',
    'Предпросмотр не удался': 'Preview failed',
    '{message}\n\nИсправление не запущено.':
        '{message}\n\nThe fix was not started.',

    # --- тщательное сканирование ------------------------------------------
    'Тщательное сканирование': 'Thorough scan',
    'Дополнительные проверки: COM-перехват, политики браузеров, '
    'ярлыки, SvcHost, устаревшая автозагрузка, LSA, модули процессов, '
    'брандмауэр, сеть, WMI-подписки, переменные окружения и все задачи. '
    'Скан дольше.':
        'Additional checks: COM hijacking, browser policies, shortcuts, '
        'SvcHost, legacy autostart, LSA, process modules, firewall, network, '
        'WMI subscriptions, environment variables and all tasks. '
        'The scan takes longer.',
    'Дополнительных находок: {count}': 'Additional findings: {count}',
    'Включите тщательное сканирование для проверки COM-перехватов, '
    'политик браузеров, ярлыков, SvcHost, процессов, BITS, расширений '
    'оболочки, свежих файлов, путей служб, поисковых движков, '
    'Native Messaging, устаревших точек автозагрузки, LSA, двоичных '
    'файлов служб, модулей процессов, правил брандмауэра, портов, '
    'маршрутов, WMI-подписок, переменных окружения, корней дисков и '
    'всех задач.':
        'Enable thorough scanning to check COM hijacking, browser policies, '
        'shortcuts, SvcHost, processes, BITS, shell extensions, recent files, '
        'service paths, search engines, Native Messaging, legacy autostart, '
        'LSA, service binaries, process modules, firewall rules, ports, '
        'routes, WMI subscriptions, environment variables, drive roots '
        'and all tasks.',
    'Расширения браузеров': 'Browser extensions',
    'Сеть': 'Network',
    'Устаревшая автозагрузка': 'Legacy autostart',
    'LSA и учётные данные': 'LSA and credentials',
    'Модули процессов': 'Process modules',
    'WMI-подписки': 'WMI subscriptions',
    'Переменные окружения': 'Environment variables',
    'COM-перехват': 'COM hijack',
    'Политики браузеров': 'Browser policies',
    'Ярлыки браузеров': 'Browser shortcuts',
    'SvcHost/ServiceDll': 'SvcHost/ServiceDll',
    'Корни дисков': 'Drive roots',
    'ярлыки браузеров': 'browser shortcuts',
    'BITS-задания': 'BITS jobs',
    'Свежие файлы': 'Recent files',
    'Поисковые движки': 'Search engines',
    'Native Messaging': 'Native Messaging',
    'поисковые движки': 'search engines',
    'пути служб': 'service paths',
    'RUSecurity {version} запущен, права: {rights}':
        'RUSecurity {version} started, rights: {rights}',
    'администратор': 'administrator',
    'пользователь': 'standard user',
    'Добавить': 'Add',
    'Добавить маску, например *реклама*': 'Add a mask, e.g. *adware*',
    'ASR: блокировка обфусцированного кода':
        'ASR: block obfuscated code',
    'ASR: блокировка персистентности через WMI':
        'ASR: block WMI persistence',
    'ASR: блокировка уязвимых подписанных драйверов':
        'ASR: block vulnerable signed drivers',
    'ASR: защита LSASS от кражи учётных данных':
        'ASR: protect LSASS from credential theft',
    'UAC запрашивает подтверждение у администратора':
        'UAC asks administrators for confirmation',
    'Журнал входящего NTLM': 'Incoming NTLM logging',
    'Запрос UAC на защищённом рабочем столе':
        'UAC prompt on the secure desktop',
    'Защита Defender от нежелательных программ (PUA)':
        'Defender protection against unwanted programs (PUA)',
    'Контроль учётных записей (UAC) включён':
        'User Account Control (UAC) enabled',
    'Ограничение входящего NTLM': 'Restrict incoming NTLM',
    'включена': 'enabled',
    'включён': 'enabled',
    'не задан': 'not set',
    'не менее 1': 'at least 1',
    'не менее 2': 'at least 2',
    'не менее 3': 'at least 3',
    'не менее 20971520': 'at least 20971520',
    'Автовход': 'Autologon',
    'Логон-скрипты': 'Logon scripts',
    'Отложенные операции': 'Pending operations',
    'Профили PowerShell': 'PowerShell profiles',
    'Экранная заставка': 'Screen saver',
    'кэш и куки браузеров': 'browser cache and cookies',
    'службы и драйверы': 'services and drivers',
    'скрыто отмечено: {count}': 'checked while hidden: {count}',
    'Строится план исправления…': 'Building the fix plan…',
    'Архив для поддержки': 'Support archive',
    'Что попадёт в архив?': 'What will be in the archive?',
    'Сырые отчёты и журналы содержат имя пользователя, имя компьютера, '
    'пути, список установленных программ и другие данные системы. '
    'Передавайте архив только доверенным лицам.':
        'Raw reports and logs contain your user name, computer name, paths, '
        'installed programs and other system data. Share the archive only '
        'with people you trust.',
    'Сырые отчёты: основной, дополнительный и deep-находки':
        'Raw reports: main, additional and deep findings',
    'Журналы: журнал приложения, исправлений и fixlist':
        'Logs: application log, fix logs and fixlist',
    'Сводка проверки включается всегда. Манифест последнего бэкапа '
    'содержит только пути и типы объектов, без содержимого карантина.':
        'The scan summary is always included. The latest backup manifest '
        'contains only paths and object types, not quarantined contents.',
    'Сохранить архив': 'Save archive',
    'Сканирование начато': 'Scan started',
    'Сканирование отменено пользователем': 'Scan cancelled by the user',
    'Сканирование останавливается по запросу пользователя':
        'Stopping the scan at the user’s request',
    'Список исключений очищен': 'Exclusions cleared',
    'Перезагрузка отложена — пользователь перезагрузит компьютер вручную':
        'Reboot postponed — the user will restart the computer manually',
    'Перезагрузка запланирована через 30 секунд':
        'Reboot scheduled in 30 seconds',
    'Не удалось запланировать перезагрузку': 'Failed to schedule a reboot',
    'Журнал исправления не найден.': 'Fix log not found.',
    'Проверка безопасности начата': 'Security check started',
    'Перезагрузка отложена': 'Reboot postponed',
    'Очистка карантина': 'Clearing quarantine',
}

# Динамические пояснения исключений Defender.
_TRANSLATIONS.update({
    'исключения нет': 'not present',
    'Исключение указывает на временную папку — типичный приём вредоносных программ.':
        'The exclusion points to a temporary folder — a typical malware technique.',
    'Проверьте, что исключение добавлено осознанно.':
        'Verify that this exclusion was added deliberately.',
    'Если исключение добавлено для доверенной программы, антивирус снова '
    'начнёт проверять её файлы и может удалить их как угрозу; при '
    'необходимости исключение можно добавить заново.':
        'If the exclusion was added for a trusted program, Defender will scan its files '
        'again and may remove them as a threat; the exclusion can be added back if needed.',
    'Антивирус снова начнёт проверять содержимое папки: возможны ложные '
    'срабатывания на доверенных файлах.':
        'Defender will scan the folder contents again; false positives on trusted files are possible.',
    'Безопасность Windows → Защита от вирусов и угроз → Управление '
    'параметрами → Исключения → удалить запись.':
        'Windows Security → Virus & threat protection → Manage settings → Exclusions → remove the entry.',
})

# Подписи прогресса быстрых и тщательных проверок.
_TRANSLATIONS.update({
    'Быстро: .NET startup hooks': 'Quick: .NET startup hooks',
    'Быстро: App Paths': 'Quick: App Paths',
    'Быстро: AutoRun командной строки': 'Quick: Command Processor AutoRun',
    'Быстро: KnownDLLs': 'Quick: KnownDLLs',
    'Быстро: PUP-программы': 'Quick: PUP programs',
    'Быстро: RunEx': 'Quick: RunEx',
    'Быстро: URL-протоколы': 'Quick: URL protocols',
    'Быстро: Winsock': 'Quick: Winsock',
    'Быстро: безопасный режим': 'Quick: Safe Mode',
    'Быстро: битые записи программ': 'Quick: broken program entries',
    'Быстро: кодеки': 'Quick: codecs',
    'Быстро: ограничения системы': 'Quick: system restrictions',
    'Быстро: помощники netsh': 'Quick: netsh helpers',
    'Быстро: провайдеры': 'Quick: providers',
    'Быстро: провайдеры AMSI': 'Quick: AMSI providers',
    'Быстро: пустые записи программ': 'Quick: empty program entries',
    'Быстро: скрытые учётные записи': 'Quick: hidden accounts',
    'Быстро: службы защиты': 'Quick: security services',
    'Быстро: состояние Defender': 'Quick: Defender status',
    'Быстро: средства доступности': 'Quick: accessibility tools',
    'Быстро: устаревшее ПО': 'Quick: outdated software',
    'Быстро: уязвимые драйверы': 'Quick: vulnerable drivers',
    'Тщательно: BCD-флаги': 'Deep: BCD flags',
    'Тщательно: BITS': 'Deep: BITS',
    'Тщательно: COM': 'Deep: COM',
    'Тщательно: Defender': 'Deep: Defender',
    'Тщательно: LSA': 'Deep: LSA',
    'Тщательно: Native Messaging': 'Deep: Native Messaging',
    'Тщательно: SvcHost': 'Deep: SvcHost',
    'Тщательно: WMI-подписки': 'Deep: WMI subscriptions',
    'Тщательно: автовход': 'Deep: autologon',
    'Тщательно: ассоциации файлов': 'Deep: file associations',
    'Тщательно: все задачи': 'Deep: all tasks',
    'Тщательно: двоичные файлы служб': 'Deep: service binaries',
    'Тщательно: корни дисков': 'Deep: drive roots',
    'Тщательно: ловушки автозапуска': 'Deep: autorun traps',
    'Тщательно: логон-скрипты': 'Deep: logon scripts',
    'Тщательно: маршруты': 'Deep: routes',
    'Тщательно: метаданные задач': 'Deep: task metadata',
    'Тщательно: модули процессов': 'Deep: process modules',
    'Тщательно: остатки PUP': 'Deep: PUP leftovers',
    'Тщательно: отложенные операции': 'Deep: pending operations',
    'Тщательно: переменные окружения': 'Deep: environment variables',
    'Тщательно: поисковые движки': 'Deep: search engines',
    'Тщательно: политики Firefox': 'Deep: Firefox policies',
    'Тщательно: политики браузеров': 'Deep: browser policies',
    'Тщательно: порты': 'Deep: listening ports',
    'Тщательно: права расширений': 'Deep: extension permissions',
    'Тщательно: правила брандмауэра': 'Deep: firewall rules',
    'Тщательно: профили PowerShell': 'Deep: PowerShell profiles',
    'Тщательно: процессы': 'Deep: processes',
    'Тщательно: пути служб': 'Deep: service paths',
    'Тщательно: расширения оболочки': 'Deep: shell extensions',
    'Тщательно: редкие точки закрепления': 'Deep: rare persistence points',
    'Тщательно: свежие файлы': 'Deep: recent files',
    'Тщательно: сетевые соединения': 'Deep: network connections',
    'Тщательно: сеть': 'Deep: network settings',
    'Тщательно: устаревшая автозагрузка': 'Deep: legacy autorun',
    'Тщательно: файлы System32': 'Deep: System32 files',
    'Тщательно: экранная заставка': 'Deep: screen saver',
    'Тщательно: ярлыки браузеров': 'Deep: browser shortcuts',
})


def current() -> str:
    return _current


def load() -> str:
    """Прочитать язык из настроек; неизвестное значение — русский."""
    global _current
    code = str(config.load().get('language') or 'ru').lower()
    _current = code if code in LANGUAGES else 'ru'
    return _current


def set_language(code: str, save: bool = True) -> str:
    global _current
    if code not in LANGUAGES:
        return _current
    _current = code
    if save:
        try:
            settings = config.load()
            settings['language'] = code
            saved_reports = settings.get('reports_dir')
            if saved_reports:
                try:
                    if Path(saved_reports).resolve() == config.REPORTS_DIR.resolve():
                        settings.pop('reports_dir', None)
                except OSError:
                    pass
            config.save(settings)
        except OSError:
            pass
    return _current


def tr(text: str, **kwargs) -> str:
    """Перевести строку; без перевода вернуть исходную."""
    result = text if _current == 'ru' else _TRANSLATIONS.get(text, text)
    return result.format(**kwargs) if kwargs else result


def hardening_text(rule_id: str, field: str, text: str) -> str:
    """Английское пояснение проверки по её стабильному rule_id."""
    if _current != 'en':
        return text
    return _HARDENING_EN.get(rule_id, {}).get(field, _TRANSLATIONS.get(text, text))


def log_text(message: str) -> str:
    """Перевод динамических сообщений журнала и прогресса для EN-режима."""
    if _current != 'en':
        return message
    exact = _TRANSLATIONS.get(message)
    if exact is not None:
        return exact
    if message.startswith('Разделы: '):
        parts = message[len('Разделы: '):].split(', ')
        return 'Sections: ' + ', '.join(
            _TRANSLATIONS.get(part, part) for part in parts)
    patterns = (
        (r'^Тщательно: свежие файлы — (.+)$', 'Deep: recent files — {}'),
        (r'^Тщательно: свежие файлы \((\d+), найдено (\d+)\)$',
         'Deep: recent files ({}, found {})'),
        (r'^Тщательно: файлы System32 \(проверено подписей: (\d+)\)$',
         'Deep: System32 files (signatures checked: {})'),
        (r'^Тщательно: ярлыки браузеров — (.+)$',
         'Deep: browser shortcuts — {}'),
        (r'^Тщательно: ярлыки браузеров \(просмотрено (\d+)\)$',
         'Deep: browser shortcuts ({} inspected)'),
        (r'^  • (.+): (\d+)$', '  • {}: {}'),
    )
    for pattern, template in patterns:
        match = re.match(pattern, message)
        if match:
            groups = list(match.groups())
            if pattern.startswith('^  • '):
                groups[0] = _TRANSLATIONS.get(groups[0], groups[0])
            return template.format(*groups)
    dynamic = (
        (r'^Сканирование завершено за (.+) с: записей — (\d+) '
         r'в основном отчёте(?:, (\d+) в дополнительном)?$',
         lambda g: 'Scan completed in {} s: main report entries — {}{}'.format(
             g[0], g[1], ('; additional — ' + g[2]) if g[2] else '')),
        (r'^С прошлого скана: новых — (\d+), устранено — (\d+)$',
         lambda g: f'Since the previous scan: new — {g[0]}, resolved — {g[1]}'),
        (r'^Анализ: найдено элементов — (\d+)$',
         lambda g: f'Analysis: findings — {g[0]}'),
        (r'^Скрыто исключениями: (\d+)$',
         lambda g: f'Hidden by exclusions: {g[0]}'),
        (r'^Ошибка сканирования: (.*)$',
         lambda g: f'Scan error: {g[0]}'),
        (r'^«Рекомендовано»: отмечено рекомендуемых (\d+) из (\d+); '
         r'директивы — (.*)$',
         lambda g: f'Recommended: marked {g[0]} of {g[1]}; directives — {g[2]}'),
        (r'^Исключено элементов: (\d+)$',
         lambda g: f'Excluded items: {g[0]}'),
        (r'^Исключён элемент: (.*)$',
         lambda g: f'Excluded item: {g[0]}'),
        (r'^Добавлено в исключения: (\d+)$',
         lambda g: f'Added to exclusions: {g[0]}'),
        (r'^Возвращено из исключений: (\d+)$',
         lambda g: f'Restored from exclusions: {g[0]}'),
        (r'^Сводка сохранена: (.*)$',
         lambda g: f'Summary saved: {g[0]}'),
        (r'^Архив для поддержки сохранён: (.*)$',
         lambda g: f'Support archive saved: {g[0]}'),
        (r'^Исправление начато: элементов — (\d+); директивы — (.*)$',
         lambda g: f'Fix started: items — {g[0]}; directives — {g[1]}'),
        (r'^Резервные копии: (.*)$',
         lambda g: f'Backups: {g[0]}'),
        (r'^Исправление не выполнено: (.*)$',
         lambda g: f'Fix failed: {g[0]}'),
        (r'^Откат исправления от (.*): объектов — (\d+)$',
         lambda g: f'Rollback of fix from {g[0]}: {g[1]} objects'),
        (r'^Откат исправления от (.*) завершён с ошибками$',
         lambda g: f'Rollback of fix from {g[0]} completed with errors'),
        (r'^Откат исправления от (.*) выполнен: объектов — (\d+)$',
         lambda g: f'Rollback of fix from {g[0]} completed: {g[1]} objects'),
        (r'^Откат не выполнен: (.*)$',
         lambda g: f'Rollback failed: {g[0]}'),
        (r'^Проверка безопасности: отклонений — (\d+) '
         r'\(высокая (\d+), средняя (\d+), низкая (\d+)\)$',
         lambda g: f'Security check: {g[0]} issues '
                   f'(high {g[1]}, medium {g[2]}, low {g[3]})'),
        (r'^Проверка безопасности не выполнена: (.*)$',
         lambda g: f'Security check failed: {g[0]}'),
        (r'^Исправление проверки безопасности: отклонений — (\d+)$',
         lambda g: f'Security fix: {g[0]} issues'),
        (r'^Восстановление из карантина: (\d+) объектов$',
         lambda g: f'Restoring from quarantine: {g[0]} objects'),
        (r'^Ошибка восстановления: (.*)$',
         lambda g: f'Restore error: {g[0]}'),
        (r'^Удаление из карантина: (\d+) объектов$',
         lambda g: f'Deleting from quarantine: {g[0]} objects'),
        (r'^Карантин: удалено записей — (\d+), ошибок — (\d+)$',
         lambda g: f'Quarantine: deleted — {g[0]}, errors — {g[1]}'),
        (r'^Ошибка очистки карантина: (.*)$',
         lambda g: f'Quarantine clear error: {g[0]}'),
        (r'^  • \[(.+?)\] (.+?): (.+?) → нужно (.+)$',
         lambda g: '  • [{}] {}: {} → should be {}'.format(
             _TRANSLATIONS.get(g[0], g[0]),
             _TRANSLATIONS.get(g[1], g[1]), g[2],
             _TRANSLATIONS.get(g[3], g[3]))),
        (r'^«Рекомендовано»: отмечено (\d+) из (\d+) исправляемых '
         r'\(важные исправления без риска для сети и устройств\)$',
         lambda g: 'Recommended: marked {} of {} fixable '
                   '(important fixes without network/device risk)'.format(*g)),
    )
    for pattern, render in dynamic:
        match = re.match(pattern, message)
        if match:
            return render(match.groups())
    return message


def decimal(value: float) -> str:
    """Десятичный разделитель выбранного языка."""
    text = f'{value:.1f}'
    return text.replace('.', ',') if _current == 'ru' else text


def element_word(count: int) -> str:
    if _current == 'en':
        return 'element' if count == 1 else 'elements'
    if count % 10 == 1 and count % 100 != 11:
        return 'элемент'
    if 2 <= count % 10 <= 4 and not 12 <= count % 100 <= 14:
        return 'элемента'
    return 'элементов'


def translate_widgets(root) -> None:
    """Перевести статические подписи готового окна (один раз при старте)."""
    from PySide6.QtWidgets import QCheckBox, QLabel, QPushButton, QTableWidget

    for widget in root.findChildren(QLabel) + root.findChildren(QPushButton) + \
            root.findChildren(QCheckBox):
        if widget.objectName() == 'Lang':
            continue
        text = widget.text()
        if text:
            widget.setText(tr(text))
        tip = widget.toolTip()
        if tip:
            widget.setToolTip(tr(tip))
    for table in root.findChildren(QTableWidget):
        for column in range(table.columnCount()):
            item = table.horizontalHeaderItem(column)
            if item is not None and item.text():
                item.setText(tr(item.text()))
