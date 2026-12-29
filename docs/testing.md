# Perehod — стратегия тестирования и приёмки

Согласовано с `docs/architecture.md`, `docs/formats.md`, `.director/PLAN.md` §10 и `.director/DECISIONS.md`.

## 1. Гейты и запреты

- Единый гейт перед каждым отчётом: `powershell -ExecutionPolicy Bypass -File scripts\check.ps1` →
  `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`;
  итог — `ALL CHECKS PASSED`.
- Запрещены `todo!()`, `unimplemented!()`, пустые заглушки «вернуть Ok и ничего не делать», отключённые
  (`#[ignore]` без причины) и удалённые тесты.
- `cargo test` — без сети (кроме явно `#[ignore]`/opt-in интеграционных с реальными движками/подпиской),
  без админ-прав, без реальных секретов; временные каталоги — во временной папке ОС, убираются за собой.
- Детерминизм: время/сеть/процессы — через инъекцию (traits/функции), фиксированные фикстуры; никаких
  `sleep`-гонок в тестах (ожидания — с таймаутом и polling).
- Каждая задача M1/M2/M3/M4/M5 несёт свои юнит-тесты и, где применимо, интеграционные с mock-движками.
- Состояние гейта на 0.2.1 (M5.1): `ALL CHECKS PASSED`, **597 passed / 0 failed / 0 ignored** (33 строки
  `test result: ok`); отчёт и баги живого прогона — `docs/qa/M5-REPORT.md`, `docs/qa/M5-BUGS.md`.

## 2. Тесты по кратам/модулям (что и как проверяем)

### `perehod-common`
- Serde round-trip всех моделей (`ServiceDef`, `StrategyProfile`, `ProbeResult`, `SubscriptionInput/View`,
  `TelegramBridgeState`, IPC-конверты) + `deny_unknown_fields` там, где нужно.
- Табличные тесты валидации полей (диапазоны портов, id, enum-значения), коды ошибок/их `Display` без секретов.
- [M5] `custom_sites.*` типы (params/result, `CustomSiteKind`), `SetQuicPolicyParams/Result`,
  `TelegramClientStats` (пустой/частичный JSON), `GetStateResult` с `quic_policy`, `telegram.client_stats`
  (`skip_serializing_if=None`) и `client_seen`; обратная совместимость: старый JSON без новых полей читается
  (`quic_policy=fake`, `client_stats=None`, `client_seen=false`); имена методов `custom_sites.*`/`set_quic_policy`.

### `perehod-core`
- **State machine/policy**: переходы `Off/Active/Paused/SafeMode` × `ServiceRuntime`; запрет `protected` под
  desync; пауза; смена сети → перевалидация; откаты при провале контрольной пробы.
- **Scoring/classifier**: формула score (пограничные значения), pass_rate, mbps, latency; «моргающие»
  кандидаты; 2 провала подряд → «плохая для сети»; классификация `ProbeClass` по фикстурам ответов.
- **Валидатор `StrategyProfile`** (см. `formats.md` §3.3): на 8 seed-профилях — `Ok`; негативные фикстуры на
  каждое правило (raw_args, ipset, protected-домен во включающем списке, фильтр без hostlist кроме Discord Voice,
  инъекции `: @ % # " \n`, путь с `..`/абсолютный, неизвестный blob/type/opts, `repeats` 0/13, `seqovl` вне
  диапазона, `payload=all`, несовпадение `capture` с union).
- **Компилятор winws2**: golden argv для всех 9 seed-профилей (полный массив аргументов; проверяются:
  `--wf-tcp-out`/`--wf-udp-out`, порядок `--lua-init`, `--blob=zero4:0x00000000` для `general-fake-tls-auto*`,
  `--hostlist-exclude` с `protected-exclude.txt`, отсутствие `--ipset/--template/--import`, step-level `payload`
  в multi-phase профилях, `tls_mod` с `=` и запятыми, порядок desync, cwd=bin, длина argv ≤ 30000).
  Тест «нет `: ` / инъекций в собранных значениях».
- **`crypt1`**: pinned-вектор из `incy-link-encoder` (IV, URL, полный линк, tag) — decrypt + re-encrypt
  бит-в-бит; публичный пример из `deep-links.md` (маскированный); хвостовые `/`; неверный префикс/регистр;
  `crypt2` → `UnsupportedCryptScheme`; пустой payload/короткий wire/битый base64 → `Crypt1Malformed`; изменённый
  байт → `Crypt1AuthFailed`; не-JSON/пустой `url`/`url` не https/`v!=1`/`n>128` → `Crypt1PayloadInvalid`;
  проверка `SHA-256(K1) == b6bf7084…c08c`.
- **Парсеры подписок** (фикстуры в `crates/core/tests/fixtures/subscriptions/`): base64 (обычный и URL-safe),
  plain, mixed со спецстроками и `#`-метаданными, JSON-массив/одиночный full Xray/объект `outbounds`, сырой
  WG `.conf`, AWG `.conf` → `AmneziaWg`, `amneziawg://`/JSON-контейнер, `ssr://`/`tuic://`/`hysteria://` → skip,
  битые строки не ломают остальные; лимиты (4 МиБ, 500 серверов); ответы с `profile-title`/`hide-url`/
  `profile-update-interval`/`subscription-userinfo`.
- **Маппинг outbounds** (golden JSON): VLESS (tcp/ws/grpc/http/httpupgrade/quic; reality/tls; flow; utls-таблица),
  VMess, Trojan, Shadowsocks, Hysteria2 (порты/hopping/obfs/up/down), SOCKS, HTTP, WG → `endpoints[]`; `xhttp`/`kcp`
  → `SupportedTransport=false`/skip; pcs/pinSHA256 → standard base64; ECH/vcn/fm → предупреждение; теги уникальны.
- **Генератор конфига sing-box**: структура (log/dns/inbounds tun+mixed/outbounds/route rules) на фикстуре
  подписки; DPI-цели/protected → direct, proxy-цели → outbound; отсутствие секретов в логах/событиях.
- **Redaction/маска**: фиктивные секреты (`https://sub.example/token`, `incy://crypt1/...`, `tg://proxy?...`,
  `dd<32hex>`, uuid, пароли, private_key) не встречаются в выводе `redact()`/`mask()`/`SubscriptionView`/
  сериализованных событиях; маска `https://host/••••`, `incy://crypt1/••••`, `vless://••••@host:port`.
- **Telegram-формула/конфиг**: сборка `config.json` (все ключи, `check_updates:false`, `pool_size: 0`), формула
  `tg://proxy?server=127.0.0.1&port=<p>&secret=dd<hex>`, валидация secret (32 hex), классификация ошибок по
  фикстурам логов (`port_busy`, `Address already in use`, `already running`, `Listening on`).
- [M5] **QUIC-политика**: `apply_quic_policy` (`fake` не меняет профиль; `block_udp443` заменяет UDP/443 на
  `drop` с payload `quic_initial`, TCP/Discord Voice не затрагиваются), golden-тесты argv обоих вариантов для
  seed-профилей.
- **Пробы**: разбор HTTP/YouTube Range/STUN-ответов на фикстурах (mock-транспорт), пороги pass/degraded/fail,
  классификация; без реальной сети.

### `perehod-win`
- **DPAPI**: `CryptProtectData`/`CryptUnprotectData` round-trip (machine scope), повреждённый blob → ошибка;
  файл `subscriptions.bin` — запись/чтение/повреждение/удаление (юнит-тест на временном каталоге, без админа;
  реальный machine-scope тест — интеграционный, с пометкой).
- **Job supervisor**: запуск `cmd /c timeout`/`ping` (безобидный процесс) в job object, kill-on-close/терминация
  дерева, ожидание выхода с таймаутом; тест на идемпотентность teardown.
- **Named pipe**: сервер+клиент на уникальном имени (тестовый pipe), JSON-lines фрейминг, лимит 1 МиБ, ACL-дескриптор
  (проверка, что создаётся; интеграционно — подключение UI-клиента), обработка обрыва/мусора.
- [M5] **Autostart**: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Perehod` — чтение/запись/удаление
  (без порчи реального значения; параметризация имени/осторожные тесты), команда `"<path>" --tray`, статусы.
- [M5] **Single-instance/CLI единого exe**: `crates/perehod/tests/cli_dispatch.rs` — 13 интеграционных тестов
  (версия, справка, ctl и сокращения, daemon, `--tray --version`, `service`/`autostart` usage/статус, коды 2,
  перенаправленный вывод).
- **NetGuard**: парсинг/формирование снапшота (маршрут/DNS/timestamps/службы/hosts-хэш) на фикстурах; логика
  «удалять только созданное нами» (снапшот до/после), идемпотентность restore; реальные `netsh`/`sc` — только
  read-only проверки или ручной смоук (без изменения сети в `cargo test`).
- **Single instance/мьютекс**, `--console` парсинг аргументов, path-безопасность распаковки (zip-slip).

### `perehod-engines`
- **Установщик движков**: SHA-256/size проверка (good/bad hash, неверный размер), распаковка zip с
  `archive_root`, защита от `../` в zip (фикстура), `exe`-архив, идемпотентность, отсутствие LICENSE → ошибка/нота;
  для zapret — `ipset-all.txt` = `203.0.113.113/32`, `protected-exclude.txt` создан.
- **DPI адаптер**: на mock-процессе (trait `ProcessLauncher`) — команда/аргументы/cwd, готовность, kill job,
  teardown, классификация ошибок; классификация `HostMismatch`/`StartTimeout`; без запуска winws2.
- **Proxy адаптер**: mock-процесс, запись конфига с ограниченным ACL и удаление после остановки, `sing-box check`
  как опциональный шаг (если бинарь есть — `#[ignore]`/opt-in), падение → откат.
- **Telegram адаптер**: mock-процесс; генерация каталога/маркеров/config.json; предпроверки (порт занят,
  чужой процесс, нет exe); готовность (TCP-connect к тестовому listener'у); watchdog backoff; teardown
  идемпотентен; redaction `proxy.log` хвоста.

### `perehod` (единый `perehod.exe`, M5)
- Диспетчер режимов: `--version`/`--help` (`perehod 0.2.1 (by Lirege)`), `ctl` и сокращения ctl
  (`status`, `mode`, `pick`, …), `daemon` (проброс аргументов, `--version`/`--help`, ошибка аргументов — код 2),
  `--tray --version` без открытия окна, `service`/`autostart` (usage/коды 2; `service status` — SCM без админа;
  `autostart status` — чтение реестра без изменений), legacy-диспетчер по `argv[0]`; перенаправленный
  stdout/stderr при GUI-subsystem (пайпы/файлы); `crates/perehod/src/autostart.rs` (команда `"<path>" --tray`,
  разбор значения, статусы, другая копия), `service.rs` (парсинг действий).

### `perehod-daemon`
- Конфиг/состояние: загрузка/сохранение, миграции, повреждённый JSON → дефолты + предупреждение, отсутствие
  секретов в файлах.
- IPC-проводка: `hello/get_state/set_mode/set_service/pick_strategy/probe_service/pause/get_diagnostics/
  export_report` на mock-движках и фиктивных часах; события подписки; end-to-end сценарий «включить DPI →
  пробы → коммит → провал → откат → Direct». [M5] новые методы/поля: `set_quic_policy` (сохранение
  `config.quic_policy`, `get_state.quic_policy`, пере-применение активной стратегии), `custom_sites.list/add/
  remove/set_enabled/probe` (IPC pipeline), `telegram.client_stats/client_seen`.
- [M5] `custom_sites.rs` (14 unit): нормализация URL/`www.`/`*.`/порта/верхнего регистра, IP/не-ASCII/локальные
  имена, метки/TLD, protected-домены и их поддомены/родители, дубликаты внутри/между записями, лимиты
  (имя 80, доменов 50, записей 100), синхронизация `list-general-user.txt` (ручные строки и `co.uk`
  сохраняются, управляемый блок `# >>> Perehod custom domains` / `# <<< Perehod custom domains`, UTF-8 без
  BOM, идемпотентность, повторная запись), битый/чужой `schema_version` `custom-sites.json` → пустой список +
  notice; IPC pipeline: add → список в файле и записи, reapply активной стратегии (`SingleCandidate`), при
  `Off`/без стратегии — без перезапуска, `set_enabled`/`remove` обновляют блок, `probe` — HTTP-проба.
- [M5] Режимы: `op_set_mode(Off)` отменяет идущий подбор; `op_set_mode(Auto/Dpi)` при `Active` без активной
  стратегии запускает `auto_apply_startup_best()` или фоновый подбор при наличии кандидатов (M5-BUG-02),
  пустой seed — без подбора; тесты `set_mode_off_cancels_running_pick_and_allows_new_pick`,
  `set_quic_policy_*`, `custom_sites_change_reapplies_*`.
- [M5] Telegram: `TelegramPrefs::default().enabled == true`, `TelegramOptions::default().pool_size == 0`;
  `parse_proxy_stats` (фикстуры `stats:`, суффиксы B/KB/MB/GB/TB, отсутствие строки/мусор → `None`/нули,
  redaction секретов), `client_seen = total > 1 || (cf+ws+h2+tcp_fb) > 0`, `TelegramClientStats` serde
  (пустой/частичный JSON), `session_retry_backoff_schedule` (5/15/30/60 с, сброс при ручном connect/ошибке не
  `SessionUnavailable`), watchdog/teardown.
- `--console` smoke: процесс стартует, отвечает на `hello`, завершается по `stop_daemon`; `auto_start` —
  авто-применение `best_strategy` из истории при старте службы.

### `perehod-ui`, `perehod-ctl` (библиотеки; `perehod-ui.exe`/`perehod-ctl.exe` — тестовые обёртки)
- UI: модели экранов (Статус/Сервисы/Диагностика/Настройки/Telegram) без GUI — преобразование
  `CoreState`/событий в view-model, маска подписки, статусы трея; IPC-клиент на тестовом pipe (запрос/ответ/
  события/таймаут, `request_reconnect`). [M5] темы/настройки: `ThemeMode` serde snake_case и дефолт `dark`,
  `ui-settings.json` roundtrip/атомарная запись, отсутствующий/битый файл → `dark`, `system_theme` fallback,
  контраст пар палитр; автозапуск: `"<path>" --tray`, статусы, другая копия, маппинг ошибок `ShellExecuteW`;
  Telegram-индикатор (`client_seen`/`stats`/`bad>0` тексты), проверка обработчика `tg://` и поиск
  `Telegram.exe`; «Мои сайты» (форма/валидация/ошибки/удаление), QUIC-радио, сервис-кнопки; тосты, включая
  регрессию `toast_is_painted_near_top_right_and_does_not_drift` (egui 0.38, M5-BUG-01).
- `ctl`: парсинг аргументов и форматирование вывода (`status`, `probe`, `report`), ошибки подключения.

## 3. Интеграция и ручные проверки

Автоматизируемо локально (CI/машина разработчика):
- Все `scripts/check.ps1`, юнит- и интеграционные тесты на mock-движках, фикстурах и временных каталогах.
- `scripts\install.ps1`/`uninstall.ps1` — только с явного разрешения владельца (создают службу/каталоги
  ProgramData); проверка dry-run частей (построение путей/ACL) — в тестах.
- Если в CI/на машине есть `sing-box.exe` — опциональный прогон `sing-box check` на сгенерированном конфиге
  (`#[ignore]`/скрипт, не часть обязательного гейта).

Только владелец / ручной смоук (админ-права, реальная сеть, секреты) — оформляется в `docs/manual-smoke.md`
(создаётся в T1.8) и выполняется с согласия владельца:
1. Установка движка zapret 2.0.0 (скачивание, SHA-256), запуск DPI из службы, проверка WinDivert/teardown,
   timestamps/hosts, отсутствие чужих служб.
2. Автоподбор на сетях Билайн/Ростелеком/ТИС Диалог: YouTube/Discord работают либо честно «DPI не помог».
3. Убийство `winws2.exe` → ≤ 2 с деградация → рестарт/Direct, интернет не пропадает > 5 с.
4. Kill службы/стоп при активном DPI → фильтры сняты, Direct OK.
5. KV: контрольные пробы зелёные при активной стратегии; красный контроль → авто-откат.
6. M2: импорт реального ключа INCY (ввод в UI, без секретов в чате), VPN-фолбэк, TUN+WinDivert, `wintun.dll`,
   Telegram (tg-ws-proxy в user-сессии, `tg://`, перезапуск службы, медиа/текст), стоп/креш sing-box → DPI/Direct,
   `proxy.log`/отчёты без секретов.
7. M3: обновление feed с плохим движком/профилем → откат; свежая установка по инструкции.
8. M5 (0.2.0, `docs/qa/M5-REPORT.md`, `docs/manual-smoke.md` §7): установка из `perehod-0.2.0-win64.zip` и
   обновление поверх 0.1.0 (один `perehod.exe`, удаление legacy exe, `binPath` с `--service`, HKCU Run);
   `--version`/`--help`/`ctl`/сокращения/`service status`/`autostart status`; `--tray` и single-instance; темы
   Dark/Light/System; автозапуск-тумблер; свои сайты (добавление/тумблер/проверка/удаление, sync-блок в
   `list-general-user.txt`, reapply); QUIC-радио; Telegram с реальным Telegram Desktop (подключение, `stats:`,
   индикатор, копирование/открытие ссылки); управление службой из UI (UAC); «Остановить обход» и возврат «Авто»;
   отчёт без секретов; реальная перезагрузка, меню трея, UAC-отмена, не-админ, ключ INCY, другие сети — по
   возможности/согласованию владельца. Найденные баги — в `docs/qa/M5-BUGS.md`.

## 4. Приёмка этапов: какие проверки доказывают критерий

| Критерий приёмки (PLAN §10) | Чем доказывается |
|---|---|
| M1: `scripts/check.ps1` зелёный | Запуск гейта (вывод в отчёте) |
| M1: убийство winws2 → ≤ 2 с деградация → рестарт/Direct, интернет не пропадает > 5 с | Интеграционный тест на mock-процессе (тайминги state machine) + ручной смоук `manual-smoke.md` §1–2 с `winws2.exe` |
| M1: kill службы/стоп при активном DPI → фильтры сняты, Direct OK | Юнит-тесты NetGuard (снапшот/restore, только наше), job supervisor kill-on-close + ручной смоук |
| M1: контрольные пробы зелёные; красный контроль → авто-откат | Тесты state machine/scoring (фикстуры проб, сценарий красного контроля) + `ProbeEngine` mock |
| M1: сети Билайн/Ростелеком/ТИС Диалог (ручная) | `manual-smoke.md` (владелец), фиксация результата в отчёте |
| M1: никаких ручных `.bat` | Проверка кода/ревью: нет `.bat`/`cmd`, компилятор argv в `core`; тест golden argv |
| M1/M4: автоподбор по seed-профилям (ipset off), 2 прогона с ранним выходом, `best_strategy` первым, история по сети | Тесты `pick_strategy`/scoring/истории/cancel/прогресса (fixtures) + golden argv (нет `--ipset`) |
| M1: секреты не в логах/отчётах | Автотесты redaction/export_report с фиктивными секретами |
| M2: VPN-фолбэк поднимает цель, недоступную через DPI | Golden-тесты генератора конфига, `sing-box check`, mock-адаптер; ручной смоук с реальной подпиской |
| M2: гибрид не ломает контрольные пробы | Тесты правил `route` (protected/DPI-цели → direct) + ручной смоук |
| M2: стоп/креш sing-box возвращает DPI/Direct | Интеграционный тест на mock + ручной смоук |
| M2: ссылка Telegram открывает Telegram и переживает перезапуск службы | Тесты формул/конфига/teardown + ручной смоук `manual-smoke.md` |
| M2: секретов нет в логах/отчётах (подписка, Telegram) | Автотесты redaction (URL, crypt1, tg secret, uuid/пароль/private_key), проверка zip-отчёта |
| M3: обновление с плохим движком/профилем откатывается | Тесты верификатора подписи Ed25519/A-B слотов/отката (фикстуры) + ручной смоук |
| M3: свежая установка по инструкции работает | `manual-smoke.md` (чистая машина/ВМ) |
| M3: «всё заблокированное» покрывается списком с контрольными пробами | Тесты каталога/списков + ручная проверка на сетях |
| M5: один `perehod.exe` в архиве/`bin\`, служба `--service`, CLI/`service`/`autostart`/`--tray` | `crates/perehod` (9 unit + 13 integration `cli_dispatch`), `install.ps1`/`build-release.ps1`, живой прогон `M5-REPORT.md` §3.2 |
| M5: автозапуск в трей по умолчанию и тумблер | Тесты `crates/perehod/src/autostart.rs`, `crates/ui/src/settings.rs`; живой прогон (реестр, `--tray`, повторный запуск) |
| M5: темы Dark/Light/System и `ui-settings.json` | Тесты `settings.rs` (serde/дефолт `dark`/битый файл/контраст) и `theme.rs`; живой прогон переключения и заголовка окна |
| M5: «Мои сайты и приложения» | `crates/daemon/src/custom_sites.rs` (14 unit), `ipc_pipeline.rs` (add/list/set_enabled/remove/probe, reapply/Off), `crates/ui` (форма/список/удаление); живой прогон `Patreon` + `curl`/hostlist |
| M5: `set_quic_policy` и `get_state.quic_policy` | Тесты common/daemon/core (`set_quic_policy_*`, golden argv `drop` UDP/443); живой прогон config/лог/argv |
| M5: Telegram `enabled=true`, `pool_size=0`, `client_stats/client_seen`, retry | Тесты common/engines/daemon (`parse_proxy_stats`, `client_seen`, `session_retry_backoff_schedule`, defaults); живой прогон с portable Telegram Desktop 7.5.4 и синтетическим MTProto-клиентом |
| M5: «Открыть в Telegram» через `ShellExecuteW`, копирование ссылки, индикатор | Тесты `crates/ui/src/app.rs` (`open_telegram_link`, `telegram_tg_handler_available`, `find_telegram_exe`) и `view_model`; живой прогон |
| M5: управление службой из UI через UAC, «Остановить обход», тосты | Тест `shell_execute_error_mapping`, регрессия тостов `toast_is_painted_near_top_right_and_does_not_drift`; живой прогон restart/stop/start и mode off/auto |
| M5: в отчёт не попадают секреты (`tg://proxy`, `secret`, `dd<hex>`, `incy://`, `proxy.log`) | Тесты redaction/`export_report` + живая проверка zip из 4 файлов (`M5-REPORT.md` §3.6) |
| M5: QA-отчёт и баги | `docs/qa/M5-REPORT.md` (78 строк кейсов, P0 29/33), `docs/qa/M5-BUGS.md` (M5-BUG-01…09) |
| M5.1 (0.2.1): `general-mixed`, самовосстановление истории, авто-старт полного подбора | `crates/common/tests/seed_files.rs` (9 профилей), `crates/daemon/src/runtime.rs` (9 профилей), `crates/core/tests/orchestrator.rs` (`all_candidates_bad_is_self_healed_on_pick`, `unknown_between_real_failures_does_not_increment_streak`, `all_candidates_fail_uses_proxy_fallback_when_available`, health-тесты), `crates/daemon/tests/auto_start.rs` (`auto_start_failed_best_falls_back_to_full_pick_and_failed_direct`, `auto_start_on_boot_without_history_best_runs_full_pick`); живой прогон 0.2.1: `general-mixed` выбран полным подбором (score 0.927), симуляция «все 9 профилей bad, best=null» → самолечение и восстановление за 37.6 с |

## 5. Фикстуры и организация

- `crates/core/tests/fixtures/`: `subscriptions/*.txt|json` (фиктивные, токены вымышленные), `profiles/*.json`
  (копии seed для golden), `probes/*.json`, `logs_tg/*.log` (без реальных секретов — фиктивные hex).
- `assets/seed/profiles/*.json` — источник golden argv (тесты читают их из репозитория).
- Pinned-векторы (`crypt1`, fingerprint, blob-имена) — константы в тестах / `tests/vectors.rs`.
- Временные файлы — `std::env::temp_dir()`/`tempfile` (добавить `tempfile` в dev-dependencies при необходимости,
  согласование Директора на новую зависимость).
- Никаких бинарей движков в репозитории и тестах; интеграционные смоуки с реальными движками — только вручную
  (`manual-smoke.md`) или opt-in скриптом вне гейта.
