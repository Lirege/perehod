---
name: Ядро Windows служба, IPC, NetGuard
description: "Скилл исполнителя Perehod: правила для службы perehod-daemon, named-pipe IPC, NetGuard, job supervisor, DPAPI и гейтов безопасности."
---

# Ядро Windows (perehod-win + daemon)

## Служба
- Единый бинарь `perehod.exe` (crate `perehod`, GUI-subsystem): `--service` — режим службы Windows для SCM
  (точка входа `crates/daemon/src/entry.rs::run_main`); `daemon <args>` — консольный демон/операции движков
  (`--console`, `--install-engines`, `--apply-feed`/`--rollback-feed`/`--install-feed-engines`); `ctl ...` и
  сокращения (`status`, `mode`, `pick`, …) — CLI; `service status|start|stop|restart` — управление службой через
  SCM API (`start/stop/restart` без прав → сообщение и код 5); `autostart status|on|off` — `HKCU Run\Perehod`.
  Обёртки `perehod-daemon.exe`/`perehod-ui.exe`/`perehod-ctl.exe` остаются только для тестов и **не поставляются**.
- Служба: имя `perehod-daemon` (не переименовывать; DisplayName `Perehod`), binPath
  `"C:\ProgramData\Perehod\bin\perehod.exe" --service` (строка SCM с кавычками вокруг пути exe), auto-start,
  recovery restart 5/10/30 с. `--service` вне SCM — ошибка с подсказкой
  `perehod.exe daemon --console`. Консольный вывод при GUI-subsystem: `AttachConsole(ATTACH_PARENT_PROCESS)` +
  сохранение перенаправленных `SetStdHandle`/`CONOUT$`, без консоли — `NUL` (без паники); коды 0/1/2/3/5.
- Служба — единственный владелец привилегированных действий (движки, маршруты, DNS, драйвер). UI — обычный пользователь.
- Дочерние процессы движков запускаются в Job Object с `KILL_ON_JOB_CLOSE`; при остановке — kill, wait, проверка,
  что процессы мертвы. Никаких «осиротевших» winws2/sing-box.
- Данные: `%ProgramData%\Perehod\` (`config.json`, `state.json`, `custom-sites.json`, `engines\`, `data\lists\`,
  `logs\`, `reports\`, `secrets\`). UI-логи и `ui-settings.json` — `%LocalAppData%\Perehod\`. В тестах пути
  инжектируются, не хардкодятся.
- Автозапуск UI: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Perehod` (REG_SZ) =
  `"<путь к perehod.exe>" --tray` (`perehod_win::autostart` / `crates/perehod/src/autostart.rs`): статусы
  включён/выключен/другая копия; установщик пишет по умолчанию (`-NoAutostart` отключает и удаляет),
  `uninstall.ps1` удаляет; ошибка записи в UI — тост и перечитывание.

## IPC
- Канал: `\\.\pipe\perehod-daemon-v1`, JSON-lines (≤ 1 МиБ), конверт `{v, id, kind, method, params}`.
- Типы сообщений и имена методов — в `perehod-common` (единый источник для daemon и ui). Версия протокола `v: 1`.
- Сервер: только локальные клиенты, лимит размера, таймауты чтения; ошибки — типизированные ответы.
- Секреты по IPC обратно не отдаются: только `has_subscription: true/false` и маска. `telegram.get_link` —
  единственный метод, возвращающий `tg://`-ссылку (только UI, не логируется).
- UI при недоступности службы показывает понятное состояние и кнопку установки/запуска (UAC), не падает.
- [M5] Новые методы/поля: `set_quic_policy {policy}` → `{policy}`; `custom_sites.{list,add,remove,set_enabled,probe}`;
  `get_state` дополнен `quic_policy` и `telegram.client_stats`/`client_seen` (аддитивно, старый JSON читается:
  `quic_policy=fake`, `client_stats=None`, `client_seen=false`).

## Свои сайты, QUIC, Telegram (M5)
- `custom-sites.json` (`{"schema_version":1,"sites":[CustomSiteView...]}`) пишет только daemon (temp + `sync_all` +
  rename); `CustomSiteView = {id:"custom-<n>", name, kind:"site"|"app", domains:[...], enabled}`. Валидация:
  lowercase, без схемы/пути/порта/`www.`/`*.`/точки, запрет IP/не-ASCII/битых меток/TLD/`localhost` и protected-
  доменов (равенство/поддомен/родительский суффикс protected), дубликаты между записями — ошибка; лимиты: имя 80,
  доменов 50, записей 100; ошибки — `BadRequest` с русским текстом. Битый JSON/чужая `schema_version` → пустой
  список + notice, без падения.
- Синхронизация `engines\zapret\<ver>\lists\list-general-user.txt`: вне блока `# >>> Perehod custom domains` …
  `# <<< Perehod custom domains` всё сохраняется дословно (ручные строки, `co.uk`; при отсутствии `co.uk`
  добавляется); блок — домены включённых записей; UTF-8 без BOM, атомарно, идемпотентно; при старте daemon,
  после add/remove/set_enabled и установки движка. При активной DPI-стратегии — фоновое пере-применение
  `PickRequest::SingleCandidate`; при `Off`/без стратегии — только файл; при занятом `pick_job` — пропуск с логом.
- QUIC: `set_quic_policy` сохраняет `config.json.quic_policy`, пишет лог «политика QUIC: …», обновляет handle
  движка и пере-применяет активную стратегию; `fake` профиль не меняет, `block_udp443` заменяет UDP/443 на `drop`
  (`--payload=quic_initial --lua-desync=drop`), TCP/Discord Voice не затрагивает. Смена режима `op_set_mode` в
  Auto/Dpi при `CoreState::Active` без активной стратегии сама запускает `auto_apply_startup_best()` или подбор
  (если есть кандидаты; пустой seed — без подбора).
- Telegram: `TelegramPrefs::default().enabled = true`, `TelegramOptions::default().pool_size = 0` (прямой WS-пул
  отключён; CF-фолбэк и H2-медиа остаются). `TelegramRuntime::tick`: при `SessionUnavailable` повторять `connect`
  с backoff 5/15/30/60 с (далее 60 с) без спама; ручной connect сбрасывает расписание, disconnect очищает; при
  `Running` раз в ~5 с читать хвост `proxy.log` ≤ 64 КиБ, вырезать секреты и отдавать только числа
  `TelegramClientStats` (`total, active, ws, h2, h2_req, cf, tcp_fb, bad, err, up_bytes, down_bytes`);
  `client_seen = total > 1 || (cf+ws+h2+tcp_fb) > 0`. Сырые строки лога/секреты наружу не отдавать; `proxy.log` и
  `TgWsProxy_data` в отчёт не включать.

## NetGuard и fail-open
- До включения любого движка — снапшот (маршрут по умолчанию/шлюзы, DNS активных адаптеров, процессы движков, WinDivert).
- Любой выход из активного режима (стоп, ошибка, паника) обязан вернуть сеть: остановить движки, проверить Direct-пробой.
- «Грязный старт» (state.json говорит «активно», а процессов нет / служба упала): очистка → Direct-проба → при плохом
  Direct — SafeMode (всё выключено, DNS DHCP, уведомление).
- Не трогай чужие VPN/клиенты и системные настройки, не относящиеся к проекту.
- Автопауза: список процессов античитов (vgc, faceit, ESEA и т.п.) — появление → Paused + уведомление.

## Безопасность
- Секреты (подписка INCY, `secret` tg-ws-proxy и т.п.) шифруются DPAPI; в логи/отчёты/UI-логи не попадают.
  `export_report` вырезает секретные поля; `proxy.log`/`TgWsProxy_data`/`secrets` в zip не включаются.
- `ui-settings.json` и `custom-sites.json` секретов не содержат.
- Никаких сетевых листенеров, кроме localhost, без явного разрешения; LAN-прокси — только с паролем и тумблером.
- Права на `%ProgramData%\Perehod\` — SYSTEM + Administrators (Users — traverse корня и RX на `bin\perehod.exe`).

## Тестирование
- Юнит-тесты без админа: чистая логика, парсеры, сборка конфигов, `custom_sites`/sync/валидация, `parse_proxy_stats`/
  `client_seen`/backoff, диспетчер `perehod.exe`. Реальные запуски winws2/sing-box — только `#[ignore]`/manual-smoke
  по согласованию с Директором.
