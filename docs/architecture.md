# Perehod — архитектура

Статус: канон для M1–M3 (сведён из `.director/PLAN.md`, решений `.director/DECISIONS.md` и спайков
`docs/research/*.md`). Точные форматы и поля — `docs/formats.md`; тесты — `docs/testing.md`; лицензии/пины —
`docs/THIRD_PARTY.md`.

## 1. Назначение и инварианты

Perehod — нативное Windows-приложение (Rust), которое для каждого сервиса/потока выбирает маршрут
(напрямую → обход DPI → VPN-узел подписки → Telegram-мост), проверяет реальную работоспособность и при любом
сбое возвращает Direct.

Инварианты (не обсуждаются в коде):

1. **Fail-open.** Любая авария обхода (падение движка, плохая стратегия, смена сети, сон) → возврат в Direct;
   обычный интернет не ломается никогда.
2. **Opt-in по сервисам.** Только выбранные сервисы/списки. Широкие ipset-фильтры по умолчанию выключены;
   hostlist-first.
3. **Транзакции переключения.** Снапшот → стоп старого → проверка чистоты → старт нового → готовность → пробы →
   коммит/откат.
4. **Честные пробы.** Сценарий (видео с googlevideo, gateway/STUN Discord, контрольные сервисы), а не HTTP 200.
   Стратегия не активна при красной контрольной пробе.
5. **DPI самодостаточен.** DPI-режим работает без VPN/подписки/Telegram. Падение proxy-движка не ломает DPI.
6. **Никаких `.bat`.** Стратегия = версионированный JSON-профиль; аргументы движка генерирует адаптер.
7. **Секреты** (URL/ключ подписки, UUID/пароли серверов, `secret` tg-ws-proxy, HWID) — только в DPAPI-хранилище
   на машине пользователя; не в git, логах, отчётах, чате, IPC-ответах, аргументах командной строки.
8. **Наблюдаемость без телеметрии.** У каждого решения есть причина в событии/логе и в UI.

## 2. Компоненты

```
perehod-ui.exe (non-admin: egui/eframe + tray-icon)
   │  named pipe \\.\pipe\perehod-daemon-v1, JSON-lines, ACL
   ▼
perehod-daemon.exe — служба Windows (SYSTEM), --console для разработки
 ├─ Orchestrator / Policy / State Machine      crates/core (чистая логика, без WinAPI)
 ├─ Probe Engine + Health Monitor              crates/core::probes
 ├─ Validator/Compiler DPI + sing-box config   crates/core::dpi, core::proxy
 ├─ NetGuard (снапшот/восстановление, SafeMode) crates/win
 ├─ Supervisors (job objects, kill-on-close)   crates/win
 ├─ DPI adapter → winws2.exe (zapret 2.0.0)    crates/engines::dpi
 ├─ Proxy adapter → sing-box.exe (1.14.11)     crates/engines::proxy
 ├─ Telegram adapter → tg-ws-proxy 1.12.0      crates/engines::telegram
 └─ ConfigStore (DPAPI) · Logs · Feed/Updater (M3) · Reports
```

| Крат | Тип | Ответственность |
|---|---|---|
| `perehod-common` | lib | Модели данных, IPC-конверт и сообщения, коды ошибок, константы путей/лимитов; без WinAPI и I/O |
| `perehod-core` | lib | Policy, state machine, scoring/classifier, компилятор `StrategyProfile` → argv winws2 + валидатор, генератор конфига sing-box, парсер подписок/`crypt1`, маска/redaction, интерфейсы проб (чистая логика; время/сеть — через инъекцию) |
| `perehod-win` | lib | Служба Windows, named-pipe сервер (ACL), job supervisor, NetGuard, DPAPI, NLM-события (сеть/сон), single instance, запуск процесса в пользовательской сессии (`WTSQueryUserToken`), autostart |
| `perehod-engines` | lib | Адаптеры внешних процессов: `dpi` (winws2), `proxy` (sing-box), `telegram` (tg-ws-proxy) + загрузчик/установщик движков с проверкой SHA-256 (feed/updater — M3) |
| `perehod-daemon` | bin | Служба `perehod-daemon.exe` (+ `--console`), конфиг/состояние, логи, проводка всего, IPC-обработчики |
| `perehod-ui` | bin | `perehod-ui.exe`: egui-экраны + трей, IPC-клиент, открытие `tg://` в пользовательской сессии |
| `perehod-ctl` | bin | `perehod-ctl.exe`: CLI status/start/stop/probe/report поверх того же IPC |

Зависимости между кратами: `common` ← все; `core` ← `common` (без `win`, `engines`); `win` ← `common`;
`engines` ← `common`, `core` (компилятор/модели); `daemon` ← все; `ui` ← `common` (и тонкий IPC-клиент, можно
вынести в `common`/отдельный модуль); `ctl` ← `common`. Циклов нет; `core` тестируется без Windows API.

## 3. Режимы и маршрутизация

| Режим | Этап | Как идёт трафик |
|---|---|---|
| Direct / Off | M1 | Напрямую; движки не запущены |
| DPI | M1 | `winws2.exe` (WinDivert) обрабатывает только hostlist/L7-цели узких профилей; ipset off |
| Proxy (TUN) | M2 | sing-box TUN: proxy-сервисы → outbound подписки; DPI-цели → direct (их пакеты по-прежнему видит WinDivert); protected/RU → direct; DNS через sing-box (DoH) |
| Telegram | M2 | tg-ws-proxy: локальный MTProto-мост + ссылка `tg://`; фолбэк — CIDR Telegram через proxy-outbound |
| Hybrid | M2 | Всё вместе; TUN не перехватывает DPI-цели (sing-box rule → direct) |

Модель состояния (детали — `formats.md`):

- `CoreState`: `Off | Active | Paused { until, reason } | SafeMode`.
- Маршрут сервиса (`ServiceRuntime`): `Disabled | Direct | Probing | Dpi { strategy_id } | Proxy { group } |
  TelegramBridge | Degraded | Failed { reason }`.
- Режим пользователя: `auto` (автоподбор/фолбэк), `dpi` (только DPI), `off`.
- Политика сервиса: `prefer: dpi | proxy`, `proxy_fallback`, `protected` (protected никогда не попадает под desync,
  а его пробы обязательны для любой активной стратегии).

M2-оговорка: если тест покажет конфликт TUN+WinDivert — переходим на include-routes (TUN только для proxy-целей,
`route.routes`/ручные маршруты); решение — по результатам спайка M2.

## 4. Транзакция переключения и health

**Транзакция (любое изменение маршрута/стратегии):**

1. Снапшот (`NetGuard`): маршрут по умолчанию, DNS, TCP timestamps, службы/driver WinDivert, `hosts` (хэш),
   список процессов движков, активные профили.
2. Остановка старого: kill job object, ожидание выхода (≤ 3–5 с), проверка, что порт/процесс освобождены.
3. Проверка чистоты: процессов `winws2.exe`/`winws.exe` нет; если что-то осталось от нас — добить; чужие
   процессы/службы не трогаем.
4. Старт нового: адаптер компилирует argv/конфиг, запускает процесс, ждёт готовности (процесс жив + контрольный
   ответ/порт).
5. Пробы: целевые + контрольные; при красной контрольной — немедленный откат.
6. Коммит (запись активного профиля/стратегии, событие `state`/`service_status`) либо откат к предыдущему
   состоянию (или Direct).

**Запуск движков:** только как дочерние процессы `perehod-daemon` в Job Object (`KILL_ON_JOB_CLOSE`,
`CREATE_NO_WINDOW`), **без** `service.bat` Flowseal и без создания службы `zapret`. Права: daemon — SYSTEM,
поэтому winws2 получает права, достаточные для загрузки драйвера WinDivert.

**Health Monitor:** каждые 45 с лёгкие пробы активных целей и контрольных сервисов; `youtube_video` — каждый
3-й цикл (или по запросу). Провал → немедленный ретрай → классификация → действие: ре-подбор, proxy-фолбэк
(если разрешён), Direct. 2 провала контроля подряд → немедленный откат стратегии и SafeMode-проверка Direct.
[M4] Health-переподбор ограничен cooldown 300 с на текущую сеть (`last_health_repick_at`; сбрасывается при смене
сети, Off, SafeMode, `force_direct`, ручном pick); повторные одинаковые тосты и Unknown-предупреждения
дедуплицируются. `Unknown` не увеличивает streak и не помечает стратегию плохой. При скачке времени между
тиками > 90 с (сон/гибернация) счётчики провалов сбрасываются и выполняется одна немедленная перевалидация (а при
потерянном движке — восстановление по правилам health), чтобы сон не приводил к ложным «2 провала → bad».

**Scoring кандидата (M4):** до 2 прогонов (`SCORING_RUNS = 2`); первый провал/`Unknown` цели сразу отбрасывает
кандидата (ранний выход; контрольные пробы выполняются), зелёный первый требует подтверждающего второго; допуск —
все целевые и все контрольные пробы зелёные; score = `0.5·pass_rate + 0.3·min(1, mbps/10) + 0.2·(1 −
min(1, latency_ms/1000))`; «моргающие» не выигрывают. Кандидаты перебираются в порядке: `best_strategy` текущей
сети первым, затем seed; первый кандидат, прошедший все прогоны, сразу включается (ранний останов). Два провала
подряд на цели → стратегия помечается «плохая для этой сети», берётся следующая; кандидаты кончились → proxy-
фолбэк для сервиса (если есть подписка), иначе `Failed` + Direct. `history_version=2` (см. `formats.md` §5).

**Авто-старт (M4):** при запуске службы в режиме `auto` при наличии валидного `best_strategy` в истории
текущей сети daemon сразу запускает фоновый подбор только этого кандидата (с прогрессом/NetGuard-снапшотом, без
полного перебора); при провале — `Failed + Direct` (ручной pick доступен). В `dpi`/`off` авто-старт не выполняется.
После аварийного завершения при старте дополнительно добиваются оставшиеся процессы `winws2.exe` строго по
точному пути нашего движка (`pids_for_executable`; Job Object остаётся основным механизмом).

**NetGuard:** снапшот до включения и восстановление на всех путях выхода (включая «грязный» старт после падения
службы): остановка/удаление только тех служб WinDivert, которые появились после нашего снапшота; возврат
`netsh interface tcp set global timestamps=...` к значению снапшота; `hosts` — только если меняли мы (Perehod его не
меняет); DNS/маршруты — если меняли. Если Direct после очистки плох → `SafeMode` (всё выключено, DNS сброшен на
DHCP, уведомление в UI).

**Смена сети/сон:** события NLM/питания → пауза проверок → перевалидация. Профиль привязан к отпечатку сети
(OUI шлюза + подсеть + DNS + MTU); история лучших стратегий хранится по отпечатку.

**Античиты/игры (M3):** daemon раз в 5 с перечисляет процессы (`perehod_win::running_process_names`,
Toolhelp32) и ищет `vgc.exe`, `vgtray.exe`, `faceitclient.exe`, `faceit.exe`, `esea.exe`, `eseaclient.exe`. При
обнаружении и активном обходе — `force_direct()` (движки остановлены, трафик Direct) + toast/лог «Обнаружен
античит … — обход приостановлен»; повторно не срабатывает, пока процесс запущен. После завершения античита обход
не включается сам (пользователь запускает заново).

## 5. DPI-адаптер (winws2, Flowseal 2.0.0)

- Установка: `%ProgramData%\Perehod\engines\zapret\2.0.0\` (ACL SYSTEM+Administrators, ASCII-путь без пробелов,
  кириллицы и OneDrive). Скачивание по pinned URL + SHA-256 из `assets/seed/engines.json`; `LICENSE.txt` из
  репозитория Flowseal кладётся рядом; `lists/ipset-all.txt` = `203.0.113.113/32` (режим `none`).
  GameFilter и YouTube WS выключены (файлы `utils/game_filter.enabled`, `utils/youtube_ws.enabled` не используются,
  профили их не содержат).
- Свои файлы: `lists/protected-exclude.txt` (opencode.ai, GitHub, Yandex, Госуслуги, Steam) — генерируется/кладётся
  Perehod; компилятор добавляет `--hostlist-exclude=<engine>\lists\protected-exclude.txt` к каждому hostlist-
  профилю вместе с `lists/list-exclude.txt`. Списки движка принадлежат Perehod; Flowseal-обновления их не меняют.
- Профили: `assets/seed/profiles/*.json` (8 шт., см. `SCHEMA-NOTES.md`) → валидатор → компилятор в argv:
  `--wf-tcp-out/--wf-udp-out` (union), `--lua-init=@blobs.lua → zapret-lib.lua → zapret-antidpi.lua`,
  `--blob=zero4:0x00000000` при использовании `zero4`, профили (`--name`, фильтры, `--payload`, `--lua-desync...`,
  `--new`), без `--template/--import`, без `--ipset*`. cwd = `<engine>\bin`; пути — абсолютные (или от `bin`).
- Запуск: `Command::new(<engine>\bin\winws2.exe)` с массивом аргументов (никакого shell/cmd), `CREATE_NO_WINDOW`,
  job object kill-on-close. Готовность: процесс жив + короткая контрольная проба (и/или `--dry-run` в тестах).
- QUIC-политика (`config.quic_policy`): `fake` — профиль без изменений; `block_udp443` — `apply_quic_policy`
  заменяет UDP/443-фильтры на `drop` (`--lua-desync=drop`, payload `quic_initial`), TCP/Discord Voice не
  затрагиваются; применяется `CoreDpiEngine` при каждом старте стратегии.
- Ошибки/teardown: падение процесса → классификация → рестарт/следующий кандидат/Direct (fail-open ≤ 5 с);
  teardown идемпотентен: kill job → ожидание → проверка отсутствия `winws2.exe`/`winws.exe` → проверка/очистка
  WinDivert-служб (только созданных нами) → восстановление timestamps.
- Валидатор: см. `formats.md` §3 (запрет `raw_args`, ipset, protected-доменов, выхода за каталог движка,
  инъекций `: @ % # " \n`, whitelisted desync/opts/blob/порты, Discord Voice как whitelisted L7-исключение,
  лимиты длины argv).

## 6. Proxy-адаптер (sing-box 1.14.11)

- Установка: `%ProgramData%\Perehod\engines\sing-box\1.14.11\` (+ `LICENSE`), `wintun.dll` из
  `engines\wintun\0.14.1\wintun\bin\amd64\` копируется рядом с `sing-box.exe` (см. `THIRD_PARTY.md` §1.3).
- Конфиг генерируется `core::proxy` из модели подписки и политики: `log`, `dns` (DoH + local), `inbounds`
  (`tun` с `auto_route`, `strict_route`, `stack:"system"`/решение по спайку; `mixed` на loopback для диагностики),
  `outbounds` (серверы подписки + `direct`; `wireguard` — в `endpoints[]`), `route` (`auto_detect_interface`,
  `default_domain_resolver`, `rules`: DPI-цели/protected/RU → `direct`, proxy-цели → outbound подписки, `final`).
  Полные Xray-конфиги и routing-профили INCY в M2 не транслируются (`SkippedServer`); AmneziaWG/TUIC/Hysteria1/SSR
  пропускаются; неподдерживаемые транспорты (`xhttp`/`kcp`) и TLS-опции (`ech`, `vcn`, `fm`, Xray-пины) —
  `SkippedServer`/предупреждение (см. `formats.md` §7).
- Секреты в конфиге (uuid/пароли/private_key): конфиг пишется в файл только на время запуска с ACL
  SYSTEM+Administrators (например, `%ProgramData%\Perehod\run\sing-box-<pid>.json`), удаляется после остановки;
  в логи/отчёты/аргументы не попадает. Перед запуском: `sing-box check -c <file>` (fail-open: ошибка → откат в
  DPI/Direct). Запуск — job object, `CREATE_NO_WINDOW`, готовность = процесс жив + контрольная проба/период.
- Подписка: `proxy.import_subscription { secret: SubscriptionInput }` → `crypt1`/URL/links/JSON → HTTP(S) GET
  (HTTPS-only, таймауты, лимит 4 МиБ, 500 серверов, заголовки INCY-совместимые, без `x-hwid` по умолчанию) →
  парсер → `SubscriptionView` (маска, без секретов) в UI; секреты — в DPAPI (machine scope) + ACL.
  Хранение: запись `current` в `%ProgramData%\Perehod\secrets\subscriptions.bin` (JSON `{version, view, servers,
  source_url, updated_at}` под DPAPI machine scope); `config.json`/`state.json` получают только метаданные
  (`configured`, `display_name`, `masked_source`, `servers_count`, `updated_at`).
  Обновление в M2 — вручную (`proxy.refresh_subscription` по сохранённому URL; для Links/SingBoxJson — `BadRequest`);
  при ошибке прежний список серверов не затирается.
- Рантайм (`daemon::proxy_runtime::RuntimeProxy`, реализует `ProxyStub`): `available = подписка есть и !failed`;
  `ensure_started(services)` собирает конфиг (`SingboxOptions`: direct = домены protected и не-proxy сервисов,
  proxy = домены сервисов в `Proxy`, опционально CIDR Telegram), пишет `run\sing-box.json`, вызывает
  `ProxyAdapter::start` (check + запуск через `JobLauncher`), `stop()` идемпотентен; `report_failure` помечает
  proxy недоступным; `reload` перечитывает DPAPI-хранилище и сбрасывает флаг отказа.
- Daemon согласует proxy в `finish_mutation`/`tick_once` (`Orchestrator::ensure_proxy`, `check_proxy_health`):
  падение процесса sing-box → `notify_proxy_failed` → `Proxy`-сервисы в `Failed` + Direct; раз в 45 с
  `proxy_health_tick` прогоняет пробы сервисов в `Proxy` (видео — каждый 3-й цикл), при провале → тот же откат.
  `Orchestrator::apply_dpi_fallback` при исчерпании DPI-кандидатов вызывает `ensure_started`; ошибка запуска
  переводит сервисы в `Failed` + Direct (fail-open).
- Падение sing-box/TUN → откат к DPI/Direct; teardown снимает TUN (процесс убит), маршруты/DNS возвращаются
  NetGuard'ом.

## 7. Telegram-адаптер (tg-ws-proxy 1.12.0)

- Установка: `%ProgramData%\Perehod\engines\tg-ws-proxy\1.12.0\TgWsProxy_windows.exe` + `LICENSE`; pinned URL +
  SHA-256.
- Запуск: **в пользовательской сессии** (exe — tray-GUI без CLI/API и не работает из session 0). Служба SYSTEM
  получает токен активного пользователя (`WTSQueryUserToken` + `DuplicateTokenEx` + `CreateProcessAsUser`), либо
  запуск инициируется UI-процессом по IPC-команде `telegram.connect`, а служба контролирует статус. Процесс не
  разделяет job object службы; teardown — kill по PID/имени после проверки пути exe + проверка освобождения порта.
- Данные/логи — в `%LocalAppData%\Perehod\tg-ws-proxy\` **активного пользователя** (ACL: пользователь, SYSTEM,
  Administrators): служба SYSTEM определяет профиль активной сессии через `WTSQueryUserToken` +
  `GetUserProfileDirectoryW` (`perehod_win::session::active_user_profile_dir`), при недоступности — fallback и
  уточнение при `connect` (пользователь мог войти позже). Portable-режим `tg-ws-proxy` ищет `TgWsProxy_data`
  **рядом с exe**, поэтому адаптер при старте копирует `TgWsProxy_windows.exe` из ProgramData-каталога движка в
  пользовательский каталог и запускает копию с `--portable`; `config.json`/`proxy.log`/маркеры живут в
  `%LocalAppData%\Perehod\tg-ws-proxy\TgWsProxy_data\`. [M4] На сетях, где Telegram блокируется по SNI/IP, мост
  использует CF-прокси-домены `*.co.uk`; DPI-профили включают `lists/list-general-user.txt` (генерируется
  установщиком/`engines::install`, содержит `co.uk`), поэтому Telegram-мост работает через DPI-стратегию (как
  в Flowseal zapret+tg-ws-proxy); при блокировке Telegram по IP без рабочего DPI нужен VPN-фолбэк.
  `secret` постоянный (32 hex), хранится в `%ProgramData%\Perehod\secrets\tg-ws-proxy.bin` (DPAPI machine scope,
  запись `current`); `check_updates: false`; заранее создаются `.first_run_done_mtproto` и `.ipv6_warned`, чтобы
  не было модальных окон; старый `proxy.log.1` удаляется.
- Рантайм (`daemon::telegram_runtime::TelegramRuntime`, `TelegramAdmin` + `TelegramLauncher` поверх
  `perehod_win::session`): состояния `Stopped/Starting/Running/Degraded/Stopping/Failed`; подключение —
  `telegram.connect`, отключение — `telegram.disconnect`, ссылка — `telegram.get_link` (только пока мост
  запущен, не логируется/не сохраняется в отчёт). Watchdog в `tick_once`: при падении процесса — `Degraded`
  и перезапуск с backoff 1/2/5/10/20 с (до 5 попыток), затем `Failed`; при `Running/Degraded` включается
  фолбэк CIDR Telegram через proxy-outbound (`RuntimeProxy::set_telegram_fallback`). При старте службы, если
  `config.telegram.enabled=true`, выполняется попытка автозапуска моста (ошибка не фатальна, fail-open).
- `tg://`-ссылка открывается UI (`rundll32 url.dll,FileProtocolHandler <tg://...>`), кнопка «Показать ссылку»
  доступна только при запущенном мосте; UI получает ссылку через колбэк IPC-клиента и не пишет её в логи.
- Предпроверки до старта: движок установлен (`check_installed` до создания секрета), exe/LICENSE на месте, порт
  1443 (или настроенный) свободен, нет чужих `TgWsProxy*.exe`/lock/мьютекса. [M4] Осиротевшие процессы моста из
  нашего пользовательского каталога добиваются перед стартом/`disconnect` по точному пути exe
  (`win::process::pids_for_executable`), а `terminate` убивает дерево процессов PyInstaller (bootloader + дочерний
  слушатель, `descendant_pids` + `kill_pid`). `DaemonShared::shutdown()` отключает мост, чтобы он не переживал
  перезапуск службы. Готовность: процесс жив + TCP-connect к `127.0.0.1:<port>` (таймаут 8–10 с) + строка
  `Listening on` в логе. Watchdog: каждые 15–30 с процесс + TCP; до N рестартов с backoff, затем `Failed` (fail-open).
- Ссылка `tg://proxy?server=127.0.0.1&port=<port>&secret=dd<hex>` вычисляется детерминированно из конфига
  (в `config.json`), дублируется в `proxy.log`; извне отдаётся только по IPC-запросу `telegram.get_link` в UI
  для показа/открытия `ShellExecuteW`, в общие логи/отчёты не пишется (redaction). UI открывает ссылку в
  пользовательской сессии.
- Фолбэк M2: CIDR Telegram → proxy-outbound в sing-box (если подписка есть). Мост не меняет маршруты/DNS машины.

## 8. UI и IPC

- `perehod-ui.exe` (egui/eframe + tray-icon, русский язык, non-admin). [M4] Тёмная тема, сайдбар с векторными
  иконками и подписью **by Lirege** (также в заголовке окна, «О программе» и `--version`), single-instance:
  мьютекс `Local\PerehodUi` + auto-reset событие `Local\PerehodUiShow` (повторный запуск показывает/фокусирует
  существующее окно и выходит с кодом 0; поток-наблюдатель будит egui через `request_repaint`). Экраны:
  **Статус** (hero-статус, режим Авто/Только DPI/Выкл, «Подобрать и включить»/«Стоп», карточка прогресса подбора
  с прогресс-баром и «Отменить подбор» (`cancel_pick`), активные маршруты, здоровье), **Сервисы** (группы
  Основные/Контрольные/Каталог: тумблер, маршрут, статус пробы, «Проверить»), **Telegram** (статус, пошаговая
  инструкция, Подключить/Отключить/Показать ссылку/Открыть в Telegram, понятные ошибки и подсказки),
  **Диагностика** (движки, сеть/NetGuard, последние пробы, журнал, «Обновить»/«Собрать отчёт»), **Настройки**
  (подписка с маской, контрольные сервисы, QUIC, пауза, автозапуск, служба, About). Трей: иконка-статус,
  меню (Открыть, Пауза 30/60 мин, Выкл, Выход). Если служба недоступна — карточка с инструкцией и «Повторить
  подключение».
- IPC: `\\.\pipe\perehod-daemon-v1`, JSON-lines (≤ 1 МиБ), конверт `{v,id,kind:"cmd"|"resp"|"evt",method,params}`;
  ACL канала — SYSTEM, Administrators, интерактивные пользователи (чтение/запись); подробно — `formats.md` §9.
  [M4] `get_state.pick: Option<PickProgress>` (running/done/cancelled/failed, кандидат/проба/прогон/итог)
  обновляется вне core-lock; `cancel_pick` отменяет активный подбор без смены режима; `set_mode(off)` во время
  подбора также выставляет cancel до захвата мьютекса ядра.
- Секреты по IPC обратно не отдаются: только факт наличия, маска и (для Telegram) `tg://`-ссылка по запросу.
- Логи: служба — `%ProgramData%\Perehod\logs\` (5×10 МБ), UI — `%LocalAppData%\Perehod\logs\`. Отчёт
  `export_report` — zip с диагностикой и хвостом логов, прошедший redaction.

## 9. Безопасность и привилегии

- UI — non-admin, общается только через pipe с ACL; служба — SYSTEM. Установка/удаление службы и файлов в
  `%ProgramData%\Perehod` — только через UAC/`scripts/install.ps1`.
- Каталоги `%ProgramData%\Perehod\` — ACL SYSTEM+Administrators (данные движков и секреты недоступны обычному
  пользователю на запись; Lua-скрипты движка нельзя подменить = нельзя повысить привилегии через winws2).
- Исключение: `%LocalAppData%\Perehod\tg-ws-proxy\` — ACL пользователь+SYSTEM+Administrators (user-процесс
  tg-ws-proxy должен писать свой конфиг/лог).
- Все внешние бинарники — только pinned URL + SHA-256; проверка размера; распаковка без path traversal
  (zip-slip) и только в ожидаемый `engines\<id>\<version>`.
- Валидатор `StrategyProfile` и генератор sing-box-конфига — единственный путь к argv/JSON; никаких строк
  пользователя/feed в аргументах без whitelist-проверки.
- Секреты: DPAPI `CRYPTPROTECT_LOCAL_MACHINE` + ACL, файл `%ProgramData%\Perehod\secrets\subscriptions.bin`
  (версия формата, записи `{id, protected_blob}`); расшифровка только в памяти daemon; в памяти — по возможности
  `zeroize`; `Debug`-выводы не печатают секреты.
- Redaction обязателен для логов, событий, отчётов: URL с токеном, `incy://crypt1/…`, `tg://proxy?...`,
  `secret`/`dd<32hex>`/`ee<32hex>…`, uuid/пароли/private_key. Тест «секрет не встречается в логах/отчёте» — в
  `docs/testing.md`.
- Никакой телеметрии; сеть — только пробы, загрузка движков/списков/подписки (по запросу пользователя).

## 10. Установка, запуск и автозапуск

- `scripts/install.ps1` (M1, T1.8): создаёт каталоги с ACL, ставит службу `perehod-daemon` (LocalSystem,
  auto-start, recovery restart), кладёт seed-файлы (`services.json`, профили, `engines.json`), при необходимости
  скачивает/проверяет движки; `uninstall.ps1` — снимает службу, останавливает движки, чистит свои файлы
  (секреты/логи — по подтверждению).
- `perehod-daemon.exe --console` — dev-режим без установки службы (логи в консоль + файл; те же IPC-методы).
- Single instance daemon: именованный мьютекс; повторный запуск завершается.
- Автозапуск UI (опция): `HKCU\...\Run` — только по явному включению пользователем.

## 11. Этапы и границы

- **M0** (сделано): репозиторий, скелет workspace, `scripts/check.ps1`, спайки A/B/C, seed-профили,
  `docs/architecture.md`/`formats.md`/`testing.md`/`THIRD_PARTY.md`, `assets/seed/engines.json`.
- **M1**: `common`, `core` (state machine, policy, classifier, scoring, компилятор winws2, probes), `win` (pipe,
  job supervisor, NetGuard, DPAPI, NLM), `engines::dpi`, `daemon` (служба + `--console`), `ui` (Статус, Сервисы,
  Диагностика), `ctl`, `install.ps1`, `manual-smoke.md`. Автоподбор по seed-профилям (ipset off), 3× пробы,
  история по отпечатку сети.
- **M2**: `proxy` (sing-box + подписка INCY + `crypt1`), Hybrid-маршрутизация (TUN, правила, DoH), fallback
  DPI→VPN, Telegram-адаптер (запуск в user-сессии, `tg://`, watchdog, фолбэк CIDR).
- **M3** (код готов, автономный режим): каталог сервисов расширен до 19 (12 выключенных по умолчанию);
  QUIC-политика (`apply_quic_policy`, `CoreDpiEngine::with_quic_policy`); автопауза античитов
  (`anticheat_tick`, Toolhelp32); подписанный Ed25519 feed + A/B-слоты + откат + CLI (`--apply-feed`,
  `--rollback-feed`, `--install-feed-engines`); установщик/деинсталлятор/`build-release.ps1`/`docs/INSTALL.md`/
  `README.md`; UI-поля подписки и Telegram. Общие списки Re:filter/geosite и сетевой updater по URL не подключены
  (нет сети в автономном режиме; инфраструктура слотов/подписи готова); LAN-прокси и IPv6-политика — задел на
  следующий этап (mixed-inbound 127.0.0.1:2080 уже в конфиге sing-box).
- **Вне scope**: свой VPN-протокол/серверы, мобильные ОС, macOS/Linux, звонки Telegram и телефон, публичный
  коммерческий сервис, форк/замена zapret или sing-box, встраивание/модификация INCY.

## 12. Ключевые риски (сводка)

- Flowseal/winws2 меняет API между релизами → pinned-версии, манифест SHA-256, тесты компилятора, feed-обновления.
- Подписка INCY: HWID/UA/полные Xray-конфиги/ротация `crypt1` → `SkippedServer`, ручное обновление, запасной путь
  «DPI/Direct без VPN».
- TUN+WinDivert конфликт → спайк M2, запасной include-routes.
- tg-ws-proxy зависит от сторонних WS/CF-эндпоинтов и tray-GUI → user-сессия, watchdog, fail-open, свой мост — M3+.
- Антивирус/SmartScreen на WinDivert/PyInstaller → документация, запасные ассеты, позже подпись.
- Секреты в чужих логах (`tg-ws-proxy` пишет secret в `proxy.log`) → отдельный ACL-каталог, redaction, не
  включать эти файлы в отчёты без очистки.
