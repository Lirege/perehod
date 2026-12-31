# Perehod — архитектура

Статус: канон для M1–M5 (сведён из `.director/PLAN.md`, `.director/M5_PLAN.md`, решений `.director/DECISIONS.md`
и спайков `docs/research/*.md`). Точные форматы и поля — `docs/formats.md`; тесты — `docs/testing.md`;
лицензии/пины — `docs/THIRD_PARTY.md`; отчёт и баги M5 — `docs/qa/M5-REPORT.md`, `docs/qa/M5-BUGS.md`.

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
perehod.exe (M5; GUI-subsystem, non-admin: egui/eframe + tray-icon)
   ├─ без аргументов — окно UI; --tray — скрытый старт в трей; --pipe-name <name> — dev
   ├─ daemon <args> — консольный демон/операции движков (--console, --install-engines, feed)
   ├─ ctl <args> / сокращения (hello, status, mode, pick, ...) — CLI поверх IPC
   ├─ service status|start|stop|restart — управление службой Windows через SCM (start/stop/restart — UAC)
   ├─ autostart status|on|off — HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Perehod
   │  named pipe \\.\pipe\perehod-daemon-v1, JSON-lines, ACL
   ▼
perehod.exe --service — служба Windows (SYSTEM, имя службы perehod-daemon; SCM), daemon --console для разработки
 ├─ Orchestrator / Policy / State Machine      crates/core (чистая логика, без WinAPI)
 ├─ Probe Engine + Health Monitor              crates/core::probes
 ├─ Validator/Compiler DPI + sing-box config   crates/core::dpi, core::proxy
 ├─ NetGuard (снапшот/восстановление, SafeMode) crates/win
 ├─ Supervisors (job objects, kill-on-close)   crates/win
 ├─ DPI adapter → winws2.exe (zapret 2.0.0)    crates/engines::dpi
 ├─ Proxy adapter → sing-box.exe (1.14.11)     crates/engines::proxy
 ├─ Telegram adapter → tg-ws-proxy 1.12.0      crates/engines::telegram
 └─ ConfigStore (DPAPI) · Logs · Feed/Updater (M3) · Reports · CustomSites · QUIC
```

| Крат | Тип | Ответственность |
|---|---|---|
| `perehod-common` | lib | Модели данных, IPC-конверт и сообщения (включая `custom_sites.*`, `set_quic_policy`, `diagnose`, `TelegramClientStats`), коды ошибок, константы путей/лимитов, модели диагностики (`DiagnosisReport`, `BlockerClass`, `HttpTimings`, `ProbeFamily`, сетевая сводка); без WinAPI и I/O |
| `perehod-core` | lib | Policy, state machine, scoring/classifier, компилятор `StrategyProfile` → argv winws2 + валидатор, генератор конфига sing-box, парсер подписок/`crypt1`, маска/redaction, интерфейсы проб (чистая логика; время/сеть — через инъекцию), пробы v2 (`family` → `curl -4/-6`, тайминги `curl -w` через stderr-маркер), `diagnose` (шаги L0–L8, классификатор `BlockerClass`, DoH-эталон через `curl.exe`) |
| `perehod-win` | lib | Служба Windows, named-pipe сервер (ACL), job supervisor, NetGuard, DPAPI, NLM-события (сеть/сон), single instance, запуск процесса в пользовательской сессии (`WTSQueryUserToken`), autostart (`HKCU Run\Perehod`), read-only `netdiag` (интерфейсы/шлюз/DNS/MTU, Wi-Fi SSID/BSSID-хэш через `wlanapi`, ICMP v4/v6, traceroute через `ping.exe -i`) |
| `perehod-engines` | lib | Адаптеры внешних процессов: `dpi` (winws2), `proxy` (sing-box), `telegram` (tg-ws-proxy, `pool_size: 0` по умолчанию) + загрузчик/установщик движков с проверкой SHA-256 (feed/updater — M3) |
| `perehod-daemon` | lib (+ тестовая обёртка `perehod-daemon.exe`) | Служба (`entry::run_main` для `--service`/`daemon`), конфиг/состояние, логи, проводка всего, IPC-обработчики, `custom_sites`, QUIC-reapply, Telegram-runtime, `diagnose_runtime` (связка `win::netdiag` + `core::diagnose` + `op_diagnose` вне мьютекса ядра); тестовая обёртка в поставку не входит |
| `perehod-ui` | lib (+ тестовая обёртка `perehod-ui.exe`) | egui-экраны + трей, темы (`Palette`/`ui-settings.json`), IPC-клиент, настройки/автозапуск, открытие `tg://` через `ShellExecuteW`; тестовая обёртка в поставку не входит |
| `perehod-ctl` | lib (+ тестовая обёртка `perehod-ctl.exe`) | CLI status/mode/pick/probe/diagnose/pause/diag/report/telegram/proxy/stop поверх того же IPC; тестовая обёртка в поставку не входит |
| `perehod` | bin | Единый `perehod.exe`: диспетчер режимов UI/`--tray`/`--service`/`daemon`/`ctl`/`service`/`autostart`, консольный вывод при GUI-subsystem (`AttachConsole`/`SetStdHandle`), SCM-команды службы |

Зависимости между кратами: `common` ← все; `core` ← `common` (без `win`, `engines`); `win` ← `common`;
`engines` ← `common`, `core` (компилятор/модели); `daemon` ← все; `ui` ← `common` (и тонкий IPC-клиент, можно
вынести в `common`/отдельный модуль); `ctl` ← `common`; `perehod` ← `daemon`, `ui`, `ctl`, `common`, `win`.
Циклов нет; `core` тестируется без Windows API.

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

**[M5] Возврат в рабочий режим:** `op_set_mode` в `auto`/`dpi` при `CoreState::Active` без активной стратегии
и при наличии подходящих кандидатов сам запускает `auto_apply_startup_best()` (лучшая из истории) либо фоновый
подбор `PickRequest::All { targets: vec![] }`; при пустом seed подбор не стартует (исправление M5-BUG-02).

**[M5] Пере-применение после настроек:** изменение своих сайтов (`custom-sites.json` → sync-блок в
`list-general-user.txt`) или QUIC-политики (`set_quic_policy`) при активной DPI-стратегии запускает фоновый
reapply одиночного кандидата (`PickRequest::SingleCandidate` с прогрессом/пробами/NetGuard; winws2 перечитывает
список и политику только при старте). Если `pick_job` уже занят, пере-применение пропускается с записью в лог —
новый список/политика применятся при следующем запуске стратегии. При `Off`/без активной стратегии
перезапуска нет — синхронизируется только файл/политика.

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
  затрагиваются; применяется `CoreDpiEngine` при каждом старте стратегии. [M5] Меняется из UI/IPC
  `set_quic_policy`: daemon сохраняет `config.json`, пишет лог «политика QUIC: …», обновляет handle движка и
  пере-применяет активную стратегию; `get_state.quic_policy` отражает текущее значение.
- [M5] Свои сайты и приложения: daemon хранит записи в `%ProgramData%\Perehod\custom-sites.json`
  (`{"schema_version":1,"sites":[...]}`), нормализует/валидирует домены (lowercase, без схемы/пути/порта/`www.`/`*.`,
  запрет IP/не-ASCII/битых меток/TLD/защищённых доменов, лимиты: имя 80, доменов 50, записей 100) и синхронизирует
  `engines\zapret\<ver>\lists\list-general-user.txt`: ручные строки и `co.uk` вне управляемого блока сохраняются
  дословно, домены включённых записей пишутся в блок `# >>> Perehod custom domains` …
  `# <<< Perehod custom domains` (UTF-8 без BOM, атомарная запись, идемпотентно). Синхронизация выполняется при
  старте daemon, после add/remove/set_enabled и при установке движка; при активной стратегии — reapply (см. §4).
  IPC: `custom_sites.{list,add,remove,set_enabled,probe}`; проба — HTTP GET `https://<первый домен>/` с таймаутом
  5 с активным исполнителем проб (учитывает текущий обход).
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
  не было модальных окон; старый `proxy.log.1` удаляется. [M5] `config.telegram.enabled` по умолчанию `true`,
  `TelegramOptions.pool_size = 0` (прямой WS-пул отключён, CF-фолбэк и H2-медиа остаются; `pool_size > 0` можно
  вернуть конфигом).
- Рантайм (`daemon::telegram_runtime::TelegramRuntime`, `TelegramAdmin` + `TelegramLauncher` поверх
  `perehod_win::session`): состояния `Stopped/Starting/Running/Degraded/Stopping/Failed`; подключение —
  `telegram.connect`, отключение — `telegram.disconnect`, ссылка — `telegram.get_link` (только пока мост
  запущен, не логируется/не сохраняется в отчёт). Watchdog в `tick_once`: при падении процесса — `Degraded`
  и перезапуск с backoff 1/2/5/10/20 с (до 5 попыток), затем `Failed`; при `Running/Degraded` включается
  фолбэк CIDR Telegram через proxy-outbound (`RuntimeProxy::set_telegram_fallback`). При старте службы, если
  `config.telegram.enabled=true`, выполняется попытка автозапуска моста (ошибка не фатальна, fail-open).
  [M5] При `SessionUnavailable` (служба стартовала до входа пользователя) `tick` повторяет `connect` с backoff
  5/15/30/60 с (далее 60 с), пока сессия не появится; ошибка не `SessionUnavailable` повторения прекращает;
  ручной `telegram.connect` сбрасывает расписание, `disconnect` очищает.
- [M5] **Статус клиента:** при `Running` daemon не чаще раза в ~5 с читает хвост `proxy.log` (≤ 64 КиБ), вырезает
  секреты и разбирает последнюю строку `stats:` в только числовые поля `TelegramClientStats`
  (`total, active, ws, h2, h2_req, cf, tcp_fb, bad, err, up_bytes, down_bytes`); `client_seen = total > 1 ||
  (cf + ws + h2 + tcp_fb) > 0`. Поля аддитивно отдаются в `get_state.telegram.client_stats/client_seen`; сырые
  строки лога/секреты наружу не выходят, `proxy.log` в отчёт не включается.
- [M5] `tg://`-ссылка открывается UI кнопкой «Открыть в Telegram» через `ShellExecuteW`: предварительно
  проверяется существование exe из обработчика `tg://` в реестре, при необходимости ищется `Telegram.exe`
  (App Paths, Uninstall, типовые пути, включая `D:\Telegram Desktop`); при неудаче/ошибке — понятный тост с
  подсказкой (скопировать ссылку / «Избранное»), без «молчаливого успеха» (`rundll32` не используется).
  Кнопка «Показать ссылку» доступна только при запущенном мосте, ссылка показывается только после неё;
  «Скопировать ссылку» кладёт её в буфер обмена (+ тост), ссылка очищается при уходе моста из `Running`; UI
  получает ссылку через колбэк IPC-клиента и не пишет её в логи.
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

- [M5] UI — часть единого `perehod.exe` (egui/eframe + tray-icon, русский язык, non-admin): без аргументов —
  окно, `--tray` — скрытый старт в трей (`with_visible(false)`; если трей не создался — окно показывается),
  повторный запуск `perehod.exe` сигналит существующему экземпляру показать/сфокусировать окно и выходит с
  кодом 0 (single-instance: мьютекс `Local\PerehodUi` + событие `Local\PerehodUiShow`; поток-наблюдатель будит
  egui через `request_repaint`). Крестик сворачивает окно в трей; «Выйти из приложения»/трей-«Выход» завершают
  только UI — служба и обход продолжают работать. Старый `perehod-ui.exe` — тестовая обёртка, не поставляется.
- [M5] Оформление: три темы — Тёмная / Светлая / Системная (`theme::Palette`, все цвета из палитры; цвета
  статусов в трее фиксированные). Выбор хранится в `%LocalAppData%\Perehod\ui-settings.json`
  (`{"schema_version":1,"theme":"dark|light|system"}`, по умолчанию `dark`; при отсутствии/повреждении —
  `dark`), применяется сразу; тема заголовка окна синхронизируется `ViewportCommand::SetTheme(Light|Dark)`; в
  режиме «Системная» тема Windows (`AppsUseLightTheme`) опрашивается раз в 2 с.
- [M5] Экраны: **Статус** (hero-статус, режим Авто/Только DPI/Выкл, «Подобрать и включить»/«Остановить обход»
  с двухшаговым подтверждением, карточка прогресса подбора с «Отменить подбор», активные маршруты, здоровье),
  **Сервисы** («Мои сайты и приложения»: форма добавления, список, тумблер, «Проверить», удаление с
  подтверждением; группы Основные/Контрольные/Каталог: тумблер, маршрут, статус пробы, «Проверить»; VPN-маршрут
  disabled без подписки, контрольные сервисы always-on), **Telegram** (статус моста, статус клиента по
  `client_stats`/`client_seen`, пошаговая инструкция, «Подключить/Отключить/Показать ссылку/Скопировать
  ссылку/Открыть в Telegram», понятные ошибки и подсказки), **Диагностика** (движки, сеть/NetGuard, последние
  пробы, журнал, «Обновить»/«Собрать отчёт», карточка «Отчёт готов» с «Открыть папку отчёта»/«Скопировать
  путь»), **Настройки** (темы, автозапуск-тумблер через `HKCU Run\Perehod`, подписка с маской и подтверждением
  удаления, QUIC-радио, пауза, служба: «Перезапустить службу…»/«Остановить службу…»/«Запустить службу…»,
  «Выйти из приложения», About). Трей: иконка-статус, меню (Открыть, Пауза 30/60 мин, «Снять паузу», «Остановить
  обход», Выход). Если служба недоступна — общая карточка с «Повторить подключение» (`IpcClient::reconnect()`,
  не `GetState`) и «Запустить службу…».
- [M5] Управление службой из UI: подтверждение (inline/модальное) →
  `ShellExecuteW("runas", <perehod.exe>, "service restart|stop|start")` в фоновом потоке; отмена/ошибка UAC →
  тост; после рестарта — один тост
  «Служба перезапущена»; IPC `stop_daemon` для этого не используется. Тосты — правый верхний угол, максимум 3,
  автоскрытие 6 с (инфо/успех) и 10 с (ошибки), «Очистить»/×; фиксированная высота элементов тоста (иначе
  egui 0.38 растягивает `Area`). Адаптивный сайдбар (< 900 pt — только иконки), `Esc` закрывает
  форму/подтверждения, AccessKit-имена/роли и видимая фокус-обводка у кастомных элементов.
- IPC: `\\.\pipe\perehod-daemon-v1`, JSON-lines (≤ 1 МиБ), конверт `{v,id,kind:"cmd"|"resp"|"evt",method,params}`;
  ACL канала — SYSTEM, Administrators, интерактивные пользователи (чтение/запись); подробно — `formats.md` §9.
  [M4] `get_state.pick: Option<PickProgress>` (running/done/cancelled/failed, кандидат/проба/прогон/итог)
  обновляется вне core-lock; `cancel_pick` отменяет активный подбор без смены режима; `set_mode(off)` во время
  подбора также выставляет cancel до захвата мьютекса ядра. [M5] `get_state` дополнен `quic_policy` и
  `telegram.client_stats/client_seen`; новые методы — `set_quic_policy`,
  `custom_sites.{list,add,remove,set_enabled,probe}`.
- Секреты по IPC обратно не отдаются: только факт наличия, маска и (для Telegram) `tg://`-ссылка по запросу
  (`telegram.get_link`).
- Логи: служба — `%ProgramData%\Perehod\logs\` (5×10 МБ), UI — `%LocalAppData%\Perehod\logs\`. Отчёт
  `export_report` — zip с диагностикой (`state.json`, `config.json`, `diagnostics.json`, `daemon.log`) и
  хвостом логов, прошедший redaction; `proxy.log`, `secrets` и `TgWsProxy_data` в отчёт не включаются.
- [M6.0] Пробы v2 и диагностика «Почему не работает» (T6.0.3/T6.0.2):
  - `ProbeDef.family` (`any|v4|v6`) → `HttpRequest.family` → `curl -4/-6` (TCP/DNS-резолв фильтруется по
    семейству); `curl -w` пишет компактные тайминги в **stderr** по маркеру `__PEREHOD_CURL_TIMINGS__`
    (`dns/connect/tls/ttfb/total/remote_ip/http_version/http_code/size_download`), не загрязняя
    stdout-заголовки/тело; `HttpTimings` кладётся в `HttpResponse.timings` и аддитивно в `ProbeResult::Ok`
    (события `probe_result`, `get_diagnostics.last_probes`); при обрезке тела таймингов нет.
  - Поток `perehod.exe ctl diagnose <service|url>` (сокращение `perehod.exe diagnose ...`): CLI `crates/ctl`
    → IPC `diagnose {service?|url?}` → `DaemonShared::op_diagnose` валидирует параметры (ровно одно поле;
    `BadRequest`/`NotFound`), снимает с сервиса URL HTTP-пробы и краткий снимок маршрута (ядро/режим/DPI/
    VPN/Telegram/QUIC), **отпускает мьютекс ядра** и вызывает `DiagnoseRunner` (`diagnose_runtime`:
    `SystemNetDiagProvider` поверх `win::netdiag` + `SystemDiagnoseTransport` поверх `SystemTransport` и
    DoH JSON `curl.exe`); `core::diagnose::run_diagnosis` проходит шаги L0–L8 с общим бюджетом ≤ 15 с,
    `classify_steps` выбирает `BlockerClass`, отчёт (`DiagnosisReport`) возвращается в CLI/`--json`.
  - `win::netdiag`: read-only `system_network_info` (`GetAdaptersAddresses` + `GetIpForwardTable2` +
    `WlanQueryInterface`: интерфейсы, IPv4/IPv6, шлюзы, DNS, MTU, SSID/BSSID-хэш `sha256:…`),
    `icmp_ping`/`ping_ip` (`IcmpSendEcho2`/`Icmp6SendEcho2`, таймаут), `traceroute_with_runner` (`ping.exe
    -i <ttl>`, инъектируемый `CommandRunner`, общий лимит ≤ 15 с) и трейт `NetDiagBackend` для mock-тестов.
  - `core::diagnose` не зависит от WinAPI: `NetDiagProvider`/`DiagnoseTransport` инъектируются, фикстуры
    классов (DNS fail/spoof, IP block, SNI reset/timeout, TLS, IPv6 broken, captive portal, 403/капча,
    QUIC, engine failed, no internet, ok) проверяются на mock без сети.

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

- `scripts/build-release.ps1` собирает `dist\perehod-0.2.1-win64.zip`: в `bin\` один `perehod.exe` (+ `install.cmd`/
  `uninstall.cmd`, `scripts\*.ps1`, seed, docs, README); бинари движков не входят.
- `scripts/install.ps1` (M1; [M5] единый exe): создаёт каталоги с ACL, копирует `perehod.exe` в
  `C:\ProgramData\Perehod\bin` (Users — RX), удаляет legacy `perehod-daemon.exe`/`perehod-ui.exe`/
  `perehod-ctl.exe`, ставит/обновляет службу `perehod-daemon` (имя службы не меняем, DisplayName `Perehod`,
  LocalSystem, auto-start, recovery restart) с `binPath = "\"C:\ProgramData\Perehod\bin\perehod.exe\" --service"`,
  кладёт seed-файлы (`services.json`, профили, `engines.json`), при необходимости скачивает/проверяет движки
  через `perehod.exe daemon --install-engines`, дописывает `co.uk` в `list-general-user.txt` вне управляемого
  блока, **[M5] по умолчанию включает автозапуск UI в трей**:
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Perehod` = `"C:\ProgramData\Perehod\bin\perehod.exe" --tray`
  (`-NoAutostart` — не создавать и удалить существующую запись), открывает окно `perehod.exe` (`-NoUi` — не
  открывать). Повторная установка = обновление: сохраняет `config.json`, `state.json`, DPAPI-секреты, движки;
  `uninstall.ps1` — снимает службу, завершает процессы `perehod`/`perehod-ui` и движки из `DataRoot`, удаляет
  `HKCU Run\Perehod` и `bin\perehod.exe`, данные/локальные данные — по флагам `-RemoveData`/`-RemoveLocalData`.
  В поставку 0.2.0 входят только `perehod.exe`; `perehod-daemon.exe`/`perehod-ui.exe`/`perehod-ctl.exe` —
  тестовые обёртки workspace и не устанавливаются.
- `perehod.exe --service` — режим службы Windows для SCM (вне SCM — ошибка с подсказкой); `perehod.exe daemon
  --console` — dev-режим без установки службы (логи в консоль + файл; те же IPC-методы). Консольный вывод при
  GUI-subsystem: `AttachConsole(ATTACH_PARENT_PROCESS)` + сохранение перенаправленных `SetStdHandle`/`CONOUT$`,
  без консоли — `NUL` (без паники); коды 0/1/2/3/5.
- Single instance daemon: именованный мьютекс; повторный запуск завершается. `perehod.exe service
  status|start|stop|restart` управляет службой через SCM API (`status` — без админа; `start/stop/restart` без
  прав — сообщение и код 5). `perehod.exe autostart status|on|off` читает/пишет/удаляет `HKCU Run\Perehod`.
- Автозапуск UI [M5]: по умолчанию (после установки) — `HKCU\...\Run\Perehod` = `"<путь>\perehod.exe" --tray`;
  в UI — рабочий тумблер «Настройки → Автозапуск» (статусы включён/выключен/указывает на другую копию; ошибка
  записи — тост и перечитывание). Служба `perehod-daemon` стартует автоматически и поднимает обход/Telegram
  независимо от UI.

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
- **M4** (сделано): быстрый автоподбор (лучшая стратегия первой, ранний останов, 2 прогона, отмена, прогресс
  в IPC/UI), health-переподбор с cooldown 300 с и обработкой сна, NetGuard-снапшот до старта движка, авто-старт
  best из истории, `youtube_video` через InnerTube, CF-прокси `*.co.uk` в `list-general-user.txt`.
- **M5** (сделано, версия 0.2.0): единый `perehod.exe` (UI/`--tray`/`--service`/`daemon`/`ctl`/`service`/
  `autostart`), один exe в архиве/установке и удаление legacy exe при обновлении; автозапуск UI в трей по
  умолчанию; темы Тёмная/Светлая/Системная (`ui-settings.json`) с синхронизацией заголовка окна; рабочий
  тумблер автозапуска; «Мои сайты и приложения» (`custom-sites.json`, sync-блок в `list-general-user.txt`,
  reapply активной стратегии); рабочие QUIC-радио (`set_quic_policy`) и `get_state.quic_policy`; Telegram:
  `enabled=true`, `pool_size=0`, `client_stats`/`client_seen`, retry при `SessionUnavailable`, «Показать/
  Скопировать ссылку», «Открыть в Telegram» через `ShellExecuteW` с проверкой обработчика; управление службой
  из UI через UAC, «Остановить обход» с подтверждением, «Повторить подключение» через reconnect, тосты с
  автоскрытием, адаптивный сайдбар/AccessKit; обновлённые скрипты и документация; отчёт и баги M5 —
  `docs/qa/M5-REPORT.md`, `docs/qa/M5-BUGS.md`.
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

## M5.1 (0.2.1) — устойчивость автоподбора DPI

- **Профиль `general-mixed`** (`assets/seed/profiles/general-mixed.json`, девятый seed-профиль): правило
  `list-google.txt` (443/tcp) взято от `general-fake-tls-auto` (zero4 + fake_default_tls +
  multidisorder — проходит YouTube web/video и `googlevideo.com`), общее правило (80,443/tcp) — от
  `general-alt3` (fake_default_tls + hostfakesplit по `ya.ru` — проходит Discord gateway/cdn и др.),
  QUIC/Discord Voice/порты `discord.media` — как в `general-alt3`. Один профиль одновременно проходит
  YouTube, Discord и Twitch.
- **История стратегий не «травится» неудачными подборами** (`crates/core/src/orchestrator.rs`):
  - пометки «плохая для сети» (`mark_strategy_bad`) накапливаются в `pending_bad` и применяются к
    `state.network.history` только когда подбор нашёл и включил рабочую стратегию; при провале всех
    кандидатов/контрольной пробы/отмене история и серии провалов (`target_streaks`) откатываются;
  - если для целей не осталось ни одного кандидата (все профили помечены плохими), `bad_strategies`
    целевых сервисов автоматически сбрасываются и подбор повторяется (самолечение);
  - в health-цикле откат по контрольным пробам помечает активную стратегию плохой только если Direct
    контрольные пробы проходят; при недоступном Direct (сбой сети) стратегия не штрафуется.
- **Авто-старт службы** (`crates/daemon/src/app.rs`): `DaemonShared::auto_start_on_boot()` применяет
  `best_strategy` из истории; если лучшей стратегии нет (или профили не покрывают цели) — запускает полный
  подбор; если `best` не прошёл проверку (`PickRequest::SingleCandidate { fallback_full: true }`), после
  освобождения слота задачи автоматически запускается полный подбор (`PickRequest::All`). Пере-применение
  активной стратегии после `custom_sites.*`/`set_quic_policy` (`fallback_full: false`) полный подбор не
  запускает.
## M6.0 (0.3.0) — фундамент: диагностика, сетевые профили, Health 2.0, feed v2

- **Диагностика (`diagnose`, T6.0.2):** `win::netdiag` (read-only: интерфейсы/шлюзы/DNS/MTU/SSID + хэш BSSID,
  ICMP v4/v6, traceroute, mock-бэкенды) → `core::diagnose` (шаги L0–L8, `BlockerClass`, вердикт/рекомендации,
  бюджет ≤ 15 с, мьютекс ядра не удерживается во время сетевых шагов) → `daemon::diagnose_runtime` → IPC
  `diagnose` → `perehod.exe [ctl] diagnose <сервис|url> [--json]`.
- **Пробы v2 (T6.0.3):** `ProbeFamily` (`any|v4|v6` → `curl -4/-6`), `curl -w` тайминги через stderr-маркер
  (`HttpTimings`: dns/connect/tls/ttfb/total, remote_ip, http_version, http_code, size_download) в
  `ProbeResult::Ok.timings` и событиях `probe_result`.
- **Сетевые профили v2 (T6.0.4):** `%ProgramData%\Perehod\network-profiles.json` (schema 2), id `np-…`,
  миграция legacy `state.network.fingerprint`/`history` (см. `docs/formats.md` §5.3). `NetworkWatch` в daemon:
  poll 3 с, debounce 1 с, немедленный опрос после скачка времени > 90 с; при смене сети — `pick_cancel`
  активному подбору до захвата мьютекса ядра, `apply_observation_locked` (профиль/история), `on_network_change_with_history`,
  затем `auto_start_on_boot` (best → `SingleCandidate` с фолбэком в полный подбор; без истории — полный
  подбор; при занятом pick_job — отложенный `pending_network_pick`). `persist_state` синхронизирует историю
  профиля из `state.network.history`. Стоимость полного `system_network_info()` ~2.6 мс, опрос 3 с (~0.09%
  ядра); полное наблюдение применяется только при подтверждённой смене.
- **Health 2.0 (T6.0.5):** канарейка в `tick_once` (liveness движка ≤ 1 с; адаптивный интервал 5/15/30/60 с;
  `tcp_connect` цели + 1 ротируемый protected-контроль), ретрай через 2 с, классификация при 2 провалах с
  Direct-контролем (`NoInternet` — стратегия приостановлена, Direct, без штрафа; возврат сети → перепроверка
  и восстановление). Warm standby: фоновый поток `perehod-standby` после 60 с стабильности, транзакция
  стоп→кандидат→пробы→стоп→восстановление active, результат в `health.standby`, использование при
  деградации (≤ 10 с) с фолбэком в полный подбор и backoff 300→600→1200 с, лимит 1 автоперезапуска движка
  за 60 с. «Чёрный ящик»: кольцо логов/проб, дедуп 30 с, `incidents/incident-*.json` (≤ 20 файлов, ≤ 64 КиБ,
  redaction), сводка в `export_report`/`diagnostics.json`.
- **Feed v2 (T6.0.8):** реальный Ed25519-ключ владельца (`FEED_PUBLIC_KEY_HEX`; приватный seed — вне репо,
  `%LOCALAPPDATA%\Perehod\keys\feed-ed25519.seed`), `FeedPayload` v2 (`profile_packs: Vec<ProfilePackRef>`,
  https + size + sha256), `ProfilePack` (`schema_version: 1`, 1..32 профиля, валидатор `core::dpi`, запрет
  базовых id) и `ProfilePackStore` (A/B-слоты, staging/activate/rollback, сверка meta/sha256/size),
  `runtime::load_seed` подмешивает активный пак к 9 базовым профилям (при ошибке — предупреждение и пропуск).
  CLI: `daemon --feed-keygen`, `daemon --sign-feed`, `daemon --apply-profile-pack`, `--rollback-profile-pack`
  (сеть/загрузка по URL — M7.0).- **NetGuard v2 + preflight + IPC guard (T6.0.6):** `NetSnapshot` v2 (`schema_version: 2`, аддитивно:
  `dns_by_interface`, `mtu_by_interface`, `default_routes_v4/v6`, `tcp_globals`, `qos_policies_owned` только
  `Perehod-*`), идемпотентный `restore_snapshot`/`restore_system_snapshot` (меняет только отличающееся,
  чужие политики/маршруты не трогает, ошибки в `RestoreReport.errors`), персистентность
  `%ProgramData%\Perehod\run\netguard-snapshot.json` и crash-recovery при старте (`initialize_startup` →
  restore до нового capture, битый файл → warning + удаление). `win::preflight::detect_conflicts` —
  read-only предупреждения о чужих VPN-адаптерах/процессах/активных службах `WinDivert*` (наши исключены),
  лог с дедупом + один toast `Warn` + `DiagnosticsResult.preflight_warnings` (и `diagnostics.json`).
  Защита опасных IPC: `ClientIdentity` из named pipe (`GetNamedPipeClientProcessId/SessionId`,
  `QueryFullProcessImageNameW`) в `pipe`/`process`/`session`; `SENSITIVE_METHODS` (`optimize.apply`,
  `updates.apply`, `warp.register/enable/forget`, `dns.enable/disable`, `custom_sites.import`); чистая
  `is_trusted_client` (ProgramData `perehod.exe` или dev-канал/`PEREHOD_ALLOW_DEV_IPC=1` + `current_exe()`,
  активная интерактивная сессия; PID 0/session 0 → отказ) и `ErrorCode::Forbidden` до диспетчеризации;
  провайдер идентичности инъецируется через `DaemonInit`.- **ReapplyQueue + Custom Sites 2.0 (T6.0.7):** `daemon::reapply_queue::ReapplyQueue` (`ReapplyKind:
  CustomSites | QuicPolicy | DnsPolicy | Other`, last wins по ключу с `coalesced`, порядок первого появления,
  `take_all`/`restore`/`clear`). `reapply_active_dpi_if_needed(reason, kind)` при занятом `pick_job` кладёт
  запрос в очередь (IPC `custom_sites.*` не блокируется мьютексом ядра), при `Off`/без активной стратегии
  очищает очередь, иначе запускает `SingleCandidate { fallback_full: false }`; `Conflict` возвращает запрос в
  очередь. В потоке `launch_pick_job` после снятия `pick_job`: приоритет `pending_network_pick` (авто-старт
  сети, очередь не трогается) → `run_pending_reapply` (один `SingleCandidate` для текущей активной стратегии,
  при ошибке — `restore`) → `fallback_full`. Флаг `network_apply_in_progress` защищает очередь от гонки с
  `network_tick`. Custom Sites 2.0: `custom_sites.update/export/import/presets` (см. `docs/formats.md` §5.1),
  лимит `MAX_TOTAL_DOMAINS = 2000`, дубликаты доменов между записями запрещены, пресеты (RuTracker,
  Instagram/Facebook с warning, Spotify, Patreon); UI — inline-редактирование, импорт/экспорт
  (копирование в буфер), кнопки-пресеты, авто-проба после add/update/import и follow-up `diagnose {url}` при
  провале с подсказкой про IP-блок/SNI (backend `custom_sites.probe` не менялся).
## M6.1 (0.4.0) — оптимизация: метрики и замеры

- **T6.1.1 (`be8e65d`):** `common::metrics` (типы замеров), `core::metrics` (R-7 перцентили, джиттер, 24 бакета,
  `bufferbloat_grade` A–F, `quality_score_v2` 0..10, `score_v2` 0..1, `compare_runs`, `fit_run_summary`),
  `daemon::metrics_store::MetricsStore` (`metrics/runs.jsonl` + ротация `.1/.2` 2 МиБ, ≤ 500 запусков, 90 дней,
  компактация, `latest.json` ≤ 256 КиБ атомарно, `baselines\<profile>.json` ≤ 128 КиБ), `DaemonShared.metrics_store`
  (отдельный мьютекс, не под мьютексом ядра; `record_metrics_run`; flush при shutdown), IPC `metrics.get_state`,
  `metrics.history`, `metrics.compare` и CLI `ctl metrics …`. `get_state`/health/pick не менялись; события
  `metrics.progress/result`, `metrics.run` и рантайм замеров — следующие задачи (T6.1.2–T6.1.8).- **T6.1.2/T6.1.4 (`ping`/`netprobe`):** контракты `common::ping` (`PingTarget`, `PingOptions`, `PingBackend`)
  и `common::netprobe` (`PmtuBackend`, `TracerouteBackend`, `WifiInfo`); алгоритмы `core::ping::run_ping_targets`
  (ICMP→TCP fallback, бюджет quick 9 с) и `core::netprobe` (`probe_pmtu`/`run_mtu_probe`, `parse_tracert_output`/
  `run_traceroute`); системные примитивы и бэкенды `win::netdiag` (`SystemPingBackend`, `SystemPmtuBackend`,
  `SystemTracerouteBackend`, `wifi_info`, `http_probe_rtt`). Runtime-вызовы и `metrics.run` — T6.1.8.- **T6.1.3/T6.1.5 (speed/DNS):** контракты `common::speed`/`common::dns`, `win::speedtest::SystemSpeedtestBackend`
  (curl.exe, временный upload-файл в `%TEMP%` с `Drop`-удалением, `Retry-After` из дампа заголовков) и
  `win::dnsbench::SystemDnsBackend` (`ToSocketAddrs` в потоке с таймаутом); алгоритмы `core::speed` (идемпотентный
  `SpeedtestState` cooldown, fallback Cachefly, bufferbloat по медианам R-7) и `core::{dns_wire, doh, dns_bench}`
  (`rustls`+`webpki-roots`, bootstrap IP + SNI, keep-alive, consensus/mismatch/spoof). Read-only, fail-open;
  ошибки → заметки/`None`, не паника.- **T6.1.6 (`9feda46`):** `core::scoring` — `candidate_score_v2` (p50/jitter/max_mbps/stability через
  `core::metrics::score_v2`), топ-2 прошедших кандидата (`PICK_MAX_PASSED_CANDIDATES=2`,
  `PICK_SECOND_CANDIDATE_MIN_REMAINING_MS=7000`), бюджет `PICK_BUDGET_MS=20000` с сужением таймаутов проб
  (`PICK_PROBE_MIN_REMAINING_MS=500`, `PICK_COMMIT_RESERVE_MS=500`), `ServiceHistory.best_score_v2`, поля
  `score_v2` в `PickProgress`/`PickOutcome`.- **T6.1.8a (`52f91dc`):** `daemon::metrics_runtime` (`MetricsBackend`/`SystemMetricsBackend`, поток
  `perehod-metrics`, один job, этапы/бюджеты quick 24 с soft / full 60 с soft, `SpeedtestState` cooldown,
  A/B baseline), события `metrics.progress/result/error` и тема `SubscribeTopic::Metrics`, `metrics_job` в
  `get_state`, CLI `measure`/`ping`/`dns bench`/`optimize measure`, `last_measurements.json` в отчёте.- **T6.1.7a (`c8c5ec6`):** `common::optimize` (типы `OptimizeProposal/Action/Record/State/Outcome/EffectVerdict`),
  `core::optimize` (`PlanContext`, `plan_proposals`, `evaluate_effect` с порогами §5.3 `max(10%, 3 мс)` (AND),
  `OptimizeEngine` с `OptimizeActionBackend` и таймерами 60/120 с). Daemon-интеграция/персистентность/IPC/CLI —
  T6.1.7b.- **T6.1.7b/T6.1.8b (`2ca52b6`):** `daemon::optimize_store` (`optimization/history.jsonl` 200/30 дн/2 МиБ,
  `pending.json`), `daemon::optimize_runtime` (планирование из `MetricsStore`, `OptimizeSystemBackend`/
  `DaemonOptimizeBackend` для QUIC/MTU/TCP/Strategy, фоновая валидация `quick`-замером + `evaluate_effect`,
  анти-плацебо откат, таймер 60/120 с в `optimize_tick`, crash-recovery в `initialize_startup`), IPC
  `optimize.plan/apply/keep/rollback/status`, события `optimize.state` (тема `optimize`), `get_state.optimization`,
  `ctl optimize …`, `optimization.json` в отчёте; `win::netguard::{set_interface_mtu, set_tcp_autotuning}`.- **Phase 0 для мобильных (`414ae43`):** `crates/mobile-core` (общий Rust: мобильный билдер `sing-box` JSON,
  офлайн-разбор подписки, C ABI для будущих Android/iOS-приложений), daemon `op_mobile_export_profile` (DPAPI-
  серверы подписки + seed-сервисы + свои сайты → mobile-core → JSON), IPC `mobile.export_profile` (sensitive),
  CLI `ctl mobile export [--out] [--force] [--json]`. Готовый `perehod-mobile.json` импортируется в официальные
  `sing-box`-клиенты; libbox/Android/iOS-приложения — следующие этапы M8.- **T6.1.10a (`scenarios`):** `common::scenario` (модели/валидация/preview/apply/protected-инвариант), seed
  `scenarios.json` (+ fallback), `daemon::scenarios` (загрузка/применение, Telegram вне lock, reapply/pick/Off),
  `Config.scenario/previous_scenario`, IPC `scenarios.list/preview/apply`, `get_state.scenario/previous_scenario`,
  CLI `ctl scenario`.