# Perehod — STATE (Директор)

Обновлено: 2026-12-28

## Этап
M0 — завершён. M1 (код) завершён (T1.1–T1.8). M2 (код) завершён (T2.1–T2.4). M3 — код завершён (T3.1–T3.3, часть
возможностей отложена из-за отсутствия сети: Re:filter/geosite, сетевой updater, LAN-прокси, IPv6-политика).
**M4 — завершён** (`.director/AUTONOMOUS_PLAN.md`, коммит `5e85ba5`, 498 тестов, zip 0.1.0).
**M5 / M5.1 — выполнено и принято (2026-12-29)**: единый `perehod.exe` (UI/`--tray`/`--service`/`daemon`/`ctl`/`service`/`autostart`),
версия **0.2.1**; Telegram-обход подтверждён живым Telegram Desktop (CF WS + H2 медиа); темы Тёмная/Светлая/Системная,
свои сайты/приложения, рабочие QUIC/автозапуск/кнопки службы; исправлены найденные живым QA баги (тосты, «Выкл»→«Авто»,
заголовок окна). M5.1: профиль `general-mixed`, самовосстановление истории стратегий и авто-запуск полного подбора
(лечение «постоянных ошибок подбора» YouTube/Discord). Детали — раздел M5/M5.1 ниже, `docs/qa/M5-REPORT.md`,
`docs/qa/M5-BUGS.md`. Ручные проверки — за владельцем (`docs/manual-smoke.md`); итоговая оценка — `.director/EVALUATION.md`.

## Сделано
- Планирование завершено, план заморожен (`.director/PLAN.md`).
- Глобальный конфиг OpenCode очищен от FocusPilotRPG/CS2/Tasker, поставлен новый глобальный `AGENTS.md` (Директор Perehod).
- Репозиторий создан в `C:\Users\gents\dev\perehod`: `AGENTS.md`, `.director/*`, `.opencode/skills/*` (4 скилла Директора, 5 скиллов исполнителей).
- Тулчейн проверен: rustc/cargo 1.100.1 (stable-x86_64-pc-windows-msvc), MSVC BuildTools 2022, git 2.56.
  Cargo лежит в `C:\Users\gents\.cargo\bin` и НЕ добавлен в PATH процесса.
- T0.1 принято: workspace из 7 кратов, `rust-toolchain.toml`, `scripts/check.ps1` зелёный (fmt/clippy/test).
  В `[workspace.dependencies]` объявлены все стартовые крейты, но к кратам подключены только базовые
  (serde/serde_json/thiserror/anyhow); тяжёлые зависимости ещё не собирались — проверить при первом подключении.
  `unused_dependencies`/`unused_workspace_dependencies` временно в `allow` до M1.

- T0.5 принято: `docs/research/tg-ws-proxy.md` (v1.12.0 от 23.11.2026, `TgWsProxy_windows.exe` 21 843 941 байт,
  SHA-256 `859575ced2…4d67a`, MIT; tray-GUI без CLI/API, ссылка `tg://` детерминированно из `config.json`;
  конфиг portable `TgWsProxy_data`, `check_updates=false`, маркеры первого запуска создавать заранее).
  Решения Директора: запускать мост в пользовательской сессии из службы (`WTSQueryUserToken`+`CreateProcessAsUser`);
  данные и логи — `%LocalAppData%\Perehod\tg-ws-proxy\` (ACL user+SYSTEM); `secret` постоянный (хранить в DPAPI,
  ссылка не «протухает»); источник — pinned GitHub URL + SHA-256 из seed, зеркала не пинним (см. DECISIONS 2026-12-27).

- T0.3 принято: `docs/research/zapret.md`. Целевой движок — Flowseal **2.0.0** (winws2 + Lua, MIT), pin с полным
  манифестом SHA-256; `C:\zapret` (1.10.4) — только справка (в `ipset any` + `game_filter all`, не использовать).
  Схема `StrategyProfile` (§5): `capture` + `filters[]` с `payload`/`out_range`/`in_range` и упорядоченными `desync[]`;
  компилятор детерминированно разворачивает Lua/списки, сам выводит `--payload`/`--out-range`, не использует шаблоны
  и `service.bat`. Решения: Discord Voice — whitelisted L7-исключение (UDP 19294-19344/50000-50100, `discord,stun`);
  protected-exclude — компилятор сам добавляет Perehod-файл `protected-exclude.txt` (opencode.ai, GitHub, Yandex,
  Госуслуги, Steam) к каждому hostlist-фильтру и валидатор запрещает protected-домены во включающих списках;
  YouTube WS и GameFilter в MVP выключены; ipset off; `--wf-tcp-out/--wf-udp-out` только из union портов профиля.

- T0.7 принято: `assets/seed/profiles/` — 8 профилей (`general`, `general-alt`, `general-alt2`, `general-alt3`,
  `general-fake-tls-auto`, `general-fake-tls-auto-alt`, `general-simple-fake`, `general-simple-fake-alt`) +
  `SCHEMA-NOTES.md`. В каждом 5 фильтров (Domain Quic, Discord Voice, Discord Media, Youtube, Domain TLS); ipset/
  GameFilter/YouTube WS выброшены, шаблоны развёрнуты, `raw_args:null`. Требования к компилятору M1 (T1.4):
  глобальный `--blob=zero4:0x00000000` при использовании `zero4` в opts; `tls_mod` допускает `=` внутри значения;
  step-level `payload` (переопределяет фазу перед шагом); `capture` — числа или пары `[lo,hi]`; `in_range`/`out_range`
  опциональны; `fake_default_tls` — встроенный blob winws2.

- T0.4 принято: `docs/research/incy.md`. «Ключ INCY» = URL подписки (обычный или `incy://crypt1/…`,
  `incy://add/…`, `incy://import/…`). `crypt1` декодируется: AES-256-GCM, ключ K1=SHA-256(seed с публичными
  ассетами incy-link-encoder v1.3.0), fingerprint `b6bf7084…c08c`, официальный вектор проверен. Форматы тела:
  base64/plain ссылки, JSON Xray/outbounds, mixed со спецстроками, `.conf` WG. INCY отдаёт VLESS/VMess/Trojan/SS/
  Hysteria2/SOCKS/HTTP/WireGuard (TUIC/Hysteria1/SSR не парсит; AWG только мобилки → пропуск). sing-box pin
  **v1.14.11** (GPLv3+clause), `sing-box check` прошёл; transports http/ws/quic/grpc/httpupgrade, утилиты utls
  ограничены; WG только `endpoints[]`; `wintun.dll` в архиве отсутствует (пин/поставка в M2); full Xray config
  в M2 пропускаем. Решения: DPAPI machine scope + ACL SYSTEM+Administrators (`%ProgramData%\Perehod\secrets\`);
  без `x-hwid` по умолчанию (`HwidRequired` → сообщение владельцу); заголовки INCY-совместимые; HTTPS-only;
  WG endpoint поддержать, AWG/Premium API/new-url — нет; обновление подписки вручную в M2; INCY Desktop как
  внешний прокси не используем.

- T0.6/T0.8 выполнены Директором (субагенты упали: «OpenCode Go is active. Switch to an OpenCode Go model» —
  лимит модели субагентов; впредь при таком сбое писать самим или просить владельца сменить модель):
  `docs/architecture.md`, `docs/formats.md`, `docs/testing.md`, `docs/THIRD_PARTY.md`, `assets/seed/engines.json`.
  Wintun 0.14.1 проверен локально: zip 750 540 B sha256 `07c25618…ef51`, `wintun/bin/amd64/wintun.dll` 427 552 B
  sha256 `e5da8447…afce`, Prebuilt Binaries License (WireGuard LLC).
  Пины: zapret 2.0.0 commit `7c8937de…`, sing-box v1.14.11 commit `dd41fd80…`, tg-ws-proxy v1.12.0 commit
  `3fc8b9ee…`, wintun 0.14.1. M0 завершён — следующий этап M1.

- T1.1 принято: `perehod-common` — все модели/форматы/IPC/redaction (12 модулей), 63 теста; `ProxyServer` сериализует
  секреты только для DPAPI, Debug/Display redacted; `OptsMap` сохраняет порядок ключей opts; `PortSpec` serde
  число/[lo,hi]; `ProbeResult` тег `status`; `CoreState`/`ServiceRuntime` теги `state`/`runtime`; `ErrorBody.detail_code`
  опционален. Директор добавил `assets/seed/services.json` и тест сверки с `seed_services()`.
  Замечания: `SecretString`/`SecretHex32` без zeroize (новая зависимость — решить в M2); `seed services.json`
  проверен тестом.

- T1.2 `win` принято: `process` (CreateProcessW, таймауты, run_capture, CommandRunner), `job` (KILL_ON_JOB_CLOSE,
  CREATE_SUSPENDED→assign→resume, kill_tree), `pipe` (overlapped named pipe, ACL SDDL + FA создателю, несколько
  клиентов, broadcast, FrameDecoder ≤1 МиБ), `dpapi` (machine scope, LocalFree, обнуление), `netguard` (снапшот:
  timestamps, WinDivert/WinDivert14, hosts SHA-256, default route GetIpForwardTable2, DNS GetAdaptersAddresses;
  restore timestamps; cleanup только Absent→появившиеся), `session` (WTSQueryUserToken+DuplicateTokenEx+
  CreateEnvironmentBlock+CreateProcessAsUserW; под обычным user → SessionUnavailable(1314)), `mutex`.
  58 тестов, реально проверены DPAPI/job/pipe/netguard-readonly/mutex. NLM-подписка (сеть/сон) НЕ реализована —
  в T1.6 polling отпечатка сети/таймера (или отдельная задача позже). Замечания: PIPE_SECURITY_SDDL базовый +
  динамический FA; реальный restore/cleanup и session под SYSTEM — ручной смоук.

- T1.7 `ui` принято: `perehod-ui` — egui/eframe 0.38 (default features → wgpu), трей tray-icon 0.29 (иконка-цвет
  статуса, меню Открыть/Пауза 30/60/Выкл/Выход, закрытие в трей), IPC-клиент с реконнектом 1→2→5 с, команды
  (set_mode/set_service/pick_strategy/probe_service/pause/get_state/get_diagnostics/export_report/stop_daemon/
  telegram.*), `UiModel`, view_model (русские подписи), экраны Статус/Сервисы/Telegram(заглушка M2)/Диагностика/
  Настройки; dev `--pipe-name`/env `PEREHOD_PIPE_NAME`. 34 теста (28 unit + 6 IPC против PipeServer). Замечания:
  визуально окно/трей не запускались; файловый лог UI (`%LocalAppData%\Perehod\logs\ui.log`) не реализован (только
  stderr + журнал на экране); wgpu тяжелее glow — проверить RAM на приёмке; в release `--version` без консоли.
- T1.6 `daemon` принято (субагент оборвался по ECONNRESET, но код и тесты дописаны; Директор проверил):
  `perehod-daemon` — служба Windows (`windows-service`, имя `perehod-daemon`, Stop/Shutdown → graceful) +
  `--console`; dev-флаги `--data-dir`, `--local-data-dir`, `--pipe-name`, `--log-level`; `ConfigStore`
  (config.json/state.json, атомарная запись, повреждённые → дефолты + notice), логи `tracing` + ротация 5×10 МБ +
  redaction, `DaemonCore<D,P,X>`/`DaemonShared`, `EventBus` (per-client подписки), IPC-диспетчер всех M1-методов
  (M2/M3 → NotAvailable), `pick_strategy` в фоне (job_id + события), `probe_service`, `export_report` (zip,
  redaction), `get_diagnostics`, NetGuard backend (snapshot/restore timestamps + cleanup WinDivert), polling
  отпечатка сети 15 с, persist state, single instance `Global\PerehodDaemon`, `JobLauncher` поверх `win::job` для
  `DpiAdapter`, начальное состояние Off/Direct. 38 тестов (31 unit + 2 console_smoke реального процесса +
  5 ipc_pipeline). Попутно исправлен busy-loop в `crates/win/src/pipe.rs` (level-triggered data_event +
  регрессионный тест).

## Сделано в M1 (продолжение)
- T1.3 `core` принято: `scoring` (формула, evaluate_candidate/rank, probe_pass, flaky), `policy` (decide_route,
  protected, пороги 2 провалов), `orchestrator` (транзакции с NetGuardAction Snapshot/Restore, автоподбор всех
  кандидатов с ранжированием, health 45с/видео каждый 3-й, ретрай, красный контроль → откат/SafeMode, паузы,
  сеть/история, CoreEvent → Envelope). 70 тестов core (22 orchestrator), clippy/fmt core зелёные.
  Решения: оцениваются все кандидаты (ранжирование), средний score по всем прогонам; proxy-фолбэк только Auto
  и `proxy.available()`; SafeMode-проверка Direct через контрольные пробы.
- T1.4 `engines` принято: установщик движков (`install_entry`/`install_manifest`, SHA-256+size, `zip` 9.10.1 с
  zip-slip/лимитами, staging+атомарная замена, маркер `.installed`, post-install zapret: `ipset-all.txt` = none,
  `protected-exclude.txt` из `PROTECTED_DOMAINS`), `Fetcher`/`SystemCurlFetcher` (curl.exe, таймауты), DPI-адаптер
  `DpiAdapter<L: ProcessLauncher>` (старт через `core::dpi::compile`, `StdProcessLauncher` без job, ошибки,
  идемпотентный stop). 27 тестов. T1.6: реализовать `ProcessLauncher` поверх `win::job` и передать в адаптер.
  Проверено: реальные zip wintun/zapret/sing-box имеют ровно один корень = `archive_root`
  (строгая политика установщика совместима). Замечание: полного текста MIT Flowseal в манифесте нет →
  установщик пишет LICENSE.txt-ноту; решить в T1.6/перед релизом (положить текст лицензии в seed).

## Сделано в M1
- T1.1 `common` (63 теста), T1.3d `core::dpi` (24 теста, golden argv 8 профилей: `--name=<id>-<n>`, `zero4` blob,
  `protected-exclude.txt` добавляется компилятором, union портов сливает смежные диапазоны).

- T1.5 `core::probes` принято: `ProbeTransport` (mock в тестах), реальный `SystemTransport` на `curl.exe` (без новых
  крейтов; `--noproxy *`, таймауты, лимиты чтения; curl.exe присутствует в Windows), `ProbeEngine<T>` + `impl
  ProbeExecutor`, STUN build/parse (RFC 5389, 2 попытки), `youtube_video` (watch `dQw4w9WgXcQ` → parse
  videoplayback → Range 2 МиБ; порог min_mbps, <min → `Throttled`), `discord_gateway` (GET + JSON url, WSS позже),
  tcp_connect/dns (поток + recv_timeout), классификатор. 97 тестов core (56 unit + 11 probes + остальные), гейт
  зелёный. Решения: <0.5 Мбит/с = `Throttled`; таймаут STUN = `Timeout` (невалидный ответ = `Udp`); таймаут
  youtube_video на каждый из 2 запросов; WSS-апгрейд Discord отложен.

- T1.8 принято (код): `perehod-ctl` (lib+bin: hello/status/mode/service/pick/probe/pause/diag/report/telegram.*/
  proxy import|refresh|remove/updates/stop, `--pipe-name`, `--json`, `--timeout`, `--services`; 15 unit + 2
  интеграционных против PipeServer); `perehod-daemon --install-engines [--only ids] [--seed-dir]` (установка
  движков из seed/engines.json через engines::install, 5 новых тестов с локальным zip-фикстурой); `scripts/install.ps1`
  (admin, ACL SYSTEM+Admins, seed, бинарники, служба, recovery, `-InstallEngines`, `-NoStart`), `scripts/uninstall.ps1`
  (`-RemoveData`/`-RemoveLocalData`/`-Force`), `docs/manual-smoke.md`. Скрипты с BOM UTF-8, AST-парс без ошибок,
  не запускались (нет прав/сети). `scripts\check.ps1` зелёный.

## Этап
M1 (код) завершён: все задачи T1.1–T1.8 приняты; ждёт ручных проверок владельца (`docs/manual-smoke.md` §1–2).
Дальше — M2 (T2.1–T2.4) и M3 (T3.1–T3.3) в автономном режиме (сеть недоступна; движки/подписка не скачиваются).

## M2 (код завершён, автономный режим; ручные проверки — `docs/manual-smoke.md` §3–4)
- T2.1: `core::subscription` (crypt1 AES-256-GCM через `ring` 0.17, KDF/fingerprint/тест-вектор; парсеры share-ссылок
  VLESS/VMess/Trojan/SS/Hysteria2/SOCKS/HTTP/WG, WG `.conf`, Xray-outbounds, mixed/base64/JSON; `SubscriptionInput`
  Links/SingBoxJson; `build_config` sing-box 1.14.11: TUN+mixed, DoH+local, outbounds, selector `proxy`, WG в
  `endpoints[]`, route rules direct/proxy/telegram CIDR; curl.exe-загрузчик HTTPS-only с INCY-заголовками; маска/redaction).
  `win::secrets::SecretStore` (DPAPI machine scope, файл `PRHD` v1, повреждённые записи не фатальны).
  `engines::proxy::ProxyAdapter` (`sing-box check` + `run -c` через `ProcessLauncher`, конфиг в `run\sing-box.json`,
  удаление после stop, SystemConfigChecker с redaction). Проверено реальным `sing-box.exe 1.14.11 check` на
  сгенерированном конфиге (VLESS Reality + Hysteria2 + WireGuard endpoint) — OK.
- T2.1/T2.2 daemon: `proxy_runtime::RuntimeProxy` (Arc<Mutex>, DPAPI запись `current` в `secrets/subscriptions.bin`,
  метаданные в config/state; ensure_started/stop/report_failure/reload; конфиг: direct = protected + не-proxy сервисы,
  proxy = сервисы в Proxy, telegram CIDR при включённом мосте); `op_import/refresh/remove_subscription` (сеть без
  удержания мьютекса ядра); `Orchestrator`: `ensure_proxy`, `check_proxy_health`, `notify_proxy_failed`, `reload_proxy`,
  `update_subscription_meta`, `apply_dpi_fallback` вызывает `ensure_started` (ошибка → Failed+Direct), `ProxyStub::group`
  теперь `Option<String>`, добавлены `is_running/ensure_started/stop/report_failure/reload` с дефолтами;
  `finish_mutation`/`tick_once` согласуют proxy; `proxy_health_tick` (45 с, видео каждый 3-й цикл) при провале проб
  переводит Proxy-сервисы в Failed+Direct; падение процесса → notify_proxy_failed. Тесты daemon: 42 unit + 3
  proxy_pipeline (импорт без сети, meta в config/state без секретов, VPN-маршрут без движка → Failed+Direct, ошибки
  подписки с detail_code).
- T2.3: `engines::telegram::TelegramAdapter<L>` (5 тестов: portable config+маркеры, копия exe в LocalAppData, `--portable`,
  готовность TCP+жив, PortBusy/NotInstalled/ProcessExited с redacted-хвостом лога, StartTimeout/StopTimeout,
  идемпотентный stop, чистка `<pid>.lock`); `generate_secret` (ring SystemRandom). `daemon::telegram_runtime`
  (`TelegramRuntime`/`TelegramAdmin`, `SessionTelegramLauncher` через `win::session`, DPAPI `secrets/tg-ws-proxy.bin`
  запись `current` hex, watchdog backoff 1/2/5/10/20 с до 5 попыток, автозапуск при `config.telegram.enabled`,
  CIDR-фолбэк при Running/Degraded). IPC `telegram.connect/disconnect/status/get_link`; ops + toasts; `build_get_state`
  берёт telegram/engine status из админов. UI: рабочие кнопки Telegram (подключить/отключить/показать ссылку/открыть
  в Telegram через rundll32, ссылка через колбэк в памяти модели), в Настройках поле подписки (password), кнопки
  импорт/обновить/удалить (`IpcCommand::ProxyImport/Refresh/Remove`), `classify_subscription_input`.
  UI-тесты 34 зелёные; daemon +3 telegram тест.
- Документация: architecture.md §6–7, formats.md §8 обновлены (копия exe для portable-режима tg-ws-proxy, DPAPI-записи,
  RuntimeProxy/TelegramRuntime).

## M3 (код готов, автономный режим; часть — задел из-за отсутствия сети)
- T3.1: каталог сервисов расширен до 19 (12 сервисов каталога с `enabled_default=false`: instagram, facebook,
  whatsapp, telegram, x, spotify, twitch, openai, anthropic, linkedin, reddit, proton; `assets/seed/services.json`
  синхронизирован, тесты common/daemon обновлены). QUIC-политика: `core::dpi::apply_quic_policy` (Fake/BlockUdp443
  → UDP/443 `drop`), `CoreDpiEngine::with_quic_policy`, 3 теста (`tests/quic_policy.rs`, валидатор+компилятор всех 8
  профилей). Автопауза античитов: `perehod_win::running_process_names` (Toolhelp32, feature
  `Win32_System_Diagnostics_ToolHelp`), `detect_anticheat` (vgc.exe, vgtray.exe, faceitclient.exe, faceit.exe,
  esea.exe, eseaclient.exe), `anticheat_tick` в daemon (раз в 5 с; при активном обходе → force_direct + toast).
  Не сделано: загрузка/встраивание Re:filter и geosite (нет сети; место — `data/lists/` и feed), IPv6-политика
  (профили `filter_l3` не выделены в схему), LAN-прокси.
- T3.2: `engines::feed` — Ed25519-проверка (`ring`), конверт `{schema_version, payload, signature}`, `FeedPayload`
  (feed_version, engines[], revoked_engines[]), `sign_envelope`/`public_key_hex_from_seed`/`verify_envelope`,
  `FeedStore` A/B-слоты (`feed/slots/{a,b}/feed.json` + `active.json`), `stage_and_activate` (невалидный не меняет
  указатель), `rollback` (проверяет подпись предыдущего слота), `install_payload_engines`; 6 тестов engines.
  Публичный ключ `FEED_PUBLIC_KEY_HEX` — ДЕМО (seed [7;32], тесты), заменить у владельца. CLI daemon:
  `--apply-feed <path>`, `--rollback-feed`, `--install-feed-engines` (2 теста feed_cli + cli тест). Сетевой URL
  обновлений и `updates.check/apply` через сеть не подключены (IPC по-прежнему NotAvailable — честно, тест M1
  сохранён). `scripts/build-release.ps1` (release + zip в dist/), `docs/INSTALL.md`, `README.md`.
- T3.3: UI — рабочие вкладки Telegram и импорт/обновление/удаление подписки (поле password, классификация,
  `IpcCommand::Proxy*`), кнопка «Открыть в Telegram» (rundll32), тест классификации в UI (35 тестов ui).
  `docs/manual-smoke.md` §5 описывает ручные шаги M3; `docs/architecture.md`/`formats.md` обновлены (каталог,
  QUIC, античиты, feed, демо-ключ). Итоговая оценка — `.director/EVALUATION.md`.
- Автотесты: 417 passed, 0 failed (common 63, core 142, win 62, engines 42, daemon 56, ctl 17, ui 35);
  `scripts\check.ps1` → ALL CHECKS PASSED.
- Сборка: `cargo build --release --offline` успешно; `scripts\build-release.ps1 -SkipCheck` собрал
  `dist\perehod-0.1.0-win64.zip` (10.7 МБ, 19 записей); `dist/` в `.gitignore`.

## Упрощение установки (по запросу владельца)
- `scripts/install.ps1` / `uninstall.ps1` теперь сами запрашивают UAC (self-elevation через `Start-Process -Verb RunAs`
  с пробросом аргументов, `-NoElevate` для служебного использования), `-Pause` держит окно.
- Корневые `install.cmd` / `uninstall.cmd` — запуск двойным кликом (зовут ps1 с `-Pause`).
- `install.ps1` без флагов: каталоги+ACL → seed → бинарники → движки (если уже стоят — пропуск; иначе оффлайн-кэш
  `prepare-offline-engines.ps1`; иначе `--install-engines` по сети; tg-ws-proxy — по сети, ошибка не фатальна) →
  служба (запуск) → открывает UI (`explorer.exe <ui>`). Флаги: `-NoUi`, `-NoStart`, `-SkipTelegram`,
  `-ForceDownload`, `-NoElevate`, `-Pause`, `-BinDir`, `-SeedDir`, `-CacheRoot`.
- `scripts/install.rs`/`install.cmd` проверены AST-парсером (0 ошибок) и smoke `-NoElevate` (корректный отказ без
  админа); реальный UAC-запуск не выполнялся (нельзя подтвердить за владельца). `build-release.ps1` собирает
  stage во временном каталоге (не конфликтует с запущенным UI из dist) и кладёт `install.cmd`/`uninstall.cmd` в
  корень zip; `dist\perehod-0.1.0-win64.zip` пересобран (22 записи).
- Исправлено по пути: установщик движков (`install_manifest`, `install_and_report`, `install_payload_engines`)
  копирует `wintun.dll` и `wintun-LICENSE.txt` рядом с `sing-box.exe` (иначе TUN-адаптер не находил wintun.dll).

## Ждём от владельца
- Ручные проверки M1/M2/M3 по `docs/manual-smoke.md` (сети Билайн/Ростелеком/ТИС Диалог, ключ INCY, Telegram Desktop,
  реальные движки); интернет недоступен — сетевые/ручные шаги отложены.
- Заменить демо-ключ feed на реальный публичный ключ владельца перед выпуском обновлений.

## Факты окружения
- Канон: `C:\Users\gents\dev\perehod`.
- `C:\zapret` — установленный дистрибутив Flowseal (general*.bat, bin, lists) — образец для Spike A.
- `C:\Happ` — сторонний клиент, не трогаем.
- Для cargo в командах: `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`.

## M4 — доводка (2026-12-28, в работе)
План: `.director/AUTONOMOUS_PLAN.md` (составлен Главным планировщиком с мастер-промтом и скиллами). Владелец дал
полную свободу (можно менять/добавлять фичи, скачивать с GitHub) и указание: **по завершении работ выключить ПК
командой** (после финального отчёта, коммитов и памяти).

### Сделано и закоммичено
- `f84f8a5` — `network.history_version=2` + миграция: при загрузке старого `state.json` очищаются
  `bad_strategies` (лечит «отравленную» историю владельца — все 8 стратегий были bad для youtube).
- `d82bdbb` — проба `youtube_video`: InnerTube `youtubei/v1/player` (ANDROID_VR, прямой подписанный URL) +
  HTML-фолбэк с обязательным `sig`/`lsig` (URL из `signatureCipher` отклоняется); `POST` в `ProbeTransport`
  (`curl --data-binary @-`); `Unknown` при HTTP 200 JSON без прямого URL и без фолбэка; Discord: gateway
  проверяет `wss://`-JSON, добавлена проба `cdn` `https://cdn.discordapp.com/`; `youtube_video` timeout 15000 мс;
  dev-пример `crates/core/examples/probe_debug.rs`.
- `38edff2` — Telegram: `active_user_profile_dir()` (`WTSQueryUserToken` + `GetUserProfileDirectoryW`),
  `TelegramRuntime::for_runtime`, каталог данных в профиле пользователя, предпроверка движка без создания секрета,
  понятные русские причины `Failed`, redaction-safe `Display`.
- `2819754` — оркестратор/daemon: ранний выход при провале цели, отмена (`pick_and_enable_strategy_cancellable`,
  `pick_cancel`, `SetMode(off)` не ждёт), NetGuard-снапшот ДО старта движка, трекинг времени проб;
  строка `TelegramRuntime::for_runtime(..., !options.console)` в `app.rs`.
- `8060b95` — скрипты: остановка старой службы/UI перед заменой файлов, повторы копирования, ACL: `Users` получает
  traverse корня и RX на `bin\` (UI/ctl запускаются обычным пользователем), данные/секреты закрыты; `uninstall`
  чистит службу/UI/движки; `build-release.ps1` чистит stage и кладёт все нужные файлы.
- `b112da4` — полный редизайн `perehod-ui`: тёмная тема, сайдбар с иконками, 5 экранов, «by Lirege»
  (сайдбар/заголовок окна/About/`--version`), single-instance `Local\PerehodUi` + named event
  `Local\PerehodUiShow` (повторный запуск показывает окно), toast при сворачивании в трей; 46 тестов ui.
- `6b55660` — быстрый подбор: `SCORING_RUNS=2`, порядок `best_strategy` первым, ранний останов после первого
  прошедшего кандидата, `Unknown` не штрафует streak/bad; IPC: `PickProgress` в `GetStateResult.pick`,
  `cancel_pick {cancelled}`, прогресс-колбэк оркестратора, `perehod-ctl cancel`/строка прогресса; UI compile-fix;
  для `youtube_video` добавлен `Unknown` при деградации API.
- `2c00b18` — DPI-профили используют `lists/list-general-user.txt` (как Flowseal `general*.bat`); установщик
  создаёт/дополняет его строкой `co.uk` (CF-прокси `tg-ws-proxy` в зоне `.co.uk`; без этого ТСПУ рвёт TLS —
  см. Flowseal issue #1775). Golden argv обновлены; `engines::install` пишет `list-general-user.txt`.
- `d5b4352` — Telegram: kill дерева процессов PyInstaller (`descendant_pids`+`kill_pid`), `list-general-user.txt`
  в `prepare-offline-engines.ps1`/`install.ps1`, корректный `sc config` (раздельные аргументы).
- `620d785` — жизненный цикл Telegram: `shutdown()` службы отключает мост (иначе процесс переживает перезапуск и
  занимает порт 1443); `cleanup_stale_bridge` при старте/connect/disconnect убивает осиротевшие процессы только
  по точному пути нашего exe (`win::process::pids_for_executable`).

### Живая проверка на машине владельца (Windows 11, сеть с блокировкой YouTube/Discord/Telegram)
- Установка/обновление `install.ps1 -NoElevate -NoUi` поверх работающей службы: exit 0, служба Running, старый UI
  закрыт, `bin\perehod-ctl.exe` запускается обычным пользователем.
- Подбор (после миграции истории): **8.4–8.5 с**, выбрана `general-simple-fake` (score 0.933), прогресс виден в
  `perehod-ctl status`; в логе NetGuard-снапшот снят до старта движка; миграция истории отработала (notice).
- Через активный DPI: YouTube 200 (0.65 с), Discord gateway 200 (0.17 с), CDN 403 (достижим), контрольные 200;
  проба `youtube_video` Ok ~460 мс, 25–36 Мбит/с; `kws2.pclead.co.uk` (CF-прокси) — TLS 404/101 WS после фикса
  `co.uk` в `list-general-user.txt`.
- Telegram: мост запущен из службы в сессии пользователя (SessionId 1), путь
  `%LocalAppData%\Perehod\tg-ws-proxy\TgWsProxy_windows.exe`, порт 1443 LISTENING; `telegram status/link/
  disconnect/connect` работают; после disconnect процессов 0, порт свободен; ссылка стабильна (постоянный DPAPI
  secret); в логах службы/отчётах секретов нет (в `proxy.log` самого движка секрет пишется — в отчёт не входит).
  Осиротевшие процессы от старого перезапуска службы новый daemon убивает автоматически при старте.
- UI: один процесс `perehod-ui.exe`, второй запуск выходит за 82 мс (ExitCode 0), окно/интерфейс сняты
  скриншотами (физ. 1343×947, DPI 125%): заголовок «Perehod — Переход · by Lirege», тёмная тема, экраны
  Статус/Сервисы/Telegram/Диагностика/Настройки читаемые, без обрезки. RAM UI ~178 МБ (wgpu) — кандидат на
  переход на glow/оптимизацию в P2/P3.

### В работе / запущенные исполнители
- UI follow-up (сессия `ses_d46058945ffe8bhtczXnMBSsR2`): прогресс подбора + «Отменить подбор» в UI, мелкие
  тексты (дубль ошибки Telegram, подзаголовок статуса).
- T4.8 (сессия `ses_d45d07fa6ffesrqCkfHD2do71h`): health cooldown/дедуп тостов, сон/пробуждение без ложных
  провалов, авто-применение `best_strategy` при старте службы в `auto`, грязный старт (остатки winws2).
- T4.9–T4.11: приёмка UI, надёжность/крайние случаи, релиз 0.2.0/zip/доки, P3 по остатку.

### Ждём от владельца
- Проверить вживую: YouTube-видео и Discord (текст/голос) в браузере/клиенте при активном обходе; Telegram
  Desktop — подтвердить прокси и отправить текст/медиа (ссылка в UI «Telegram → Показать ссылку»).
- Опционально: ключ INCY в UI «Настройки → Подписка» (не в чат!) для проверки VPN/TUN; проверка на других сетях.
- В конце работ ПК будет выключен командой по указанию владельца.

### M4 — завершение P1/P2 (после T4.8)
- `a24dde6` (T4.8): health cooldown 300 с + дедуп тостов/Unknown-логов; детект сна/скачка времени >90 с
  (сброс streak + одна немедленная перевалидация/восстановление движка); `startup_best_candidate` +
  `apply_candidate_with_progress` (только best из истории, без полного перебора; при провале Failed+Direct);
  авто-старт в `run_daemon` после IPC (только `mode=auto`); очистка оставшихся `winws2.exe` по точному пути
  движка при старте; +11 тестов оркестратора и `daemon/tests/auto_start.rs` (3).
- `57ea50b` (T4.7B): UI — карточка «Подбор стратегии» с прогресс-баром/процентом, строка «Подбираем: стратегия
  N из M · проба Сервис / проба · прогон R из T», кнопка «Отменить подбор» (`cancel_pick`, флаг «Отмена…»),
  поллинг 5 с в покое / 400 мс во время подбора (без накопления запросов), один toast по завершении; исправлены
  дубль ошибки Telegram и подзаголовок статуса (учитывает `subscription.configured`/режим).
- Живая проверка T4.8 на машине владельца: `Stop-Service` → daemon=0, TgWsProxy=0, winws2=0 (shutdown отключает
  мост, Job убивает движок); `Start-Service` в `mode=auto` с `best_strategy=general-simple-fake` → авто-подбор
  сам поднял DPI за ~9 с без команд (в `status` прогресс «кандидат 1/1, проба github/web…», затем «выбрана
  стратегия general-simple-fake»); Telegram автоматически перезапущен, YouTube/Discord 200.
- Kill `winws2.exe` при активном DPI: Direct-интернет (GitHub 200) не пропал; health обнаружил и восстановил
  DPI за 23.7 с (порог health 45 с); YouTube снова 200.
- UI финальные скриншоты (после прогресса): `ui_progress2.png` (карточка подбора 20%, проба Discord/gateway,
  прогон 2/2, кнопка отмены), `ui_final_telegram.png` (Мост работает, порт 1443, кнопки), `ui3_*.png`,
  `ui4_*.png` — читаемо, без обрезки (DPI 125%).
- Рендерер UI: `eframe` переключён на `glow` (OpenGL, default-features=false, features: accesskit, clipboard,
  default_fonts, links, system_fonts, glow). Причина: wgpu держал ~167 МБ WS / 369 МБ private; glow — ~144 МБ WS /
  131 МБ private, отрисовка идентична (проверено скриншотом). Сборка release offline успешна.
- Отчёт `perehod-ctl report` проверен: 4 файла (config/state/daemon.log/diagnostics.json), без `proxy.log`,
  `secrets`, `tg://proxy`, `dd<32hex>` (единственное совпадение `dd`+32hex — фрагмент sha256 движка в diagnostics).
- Проверены AST/BOM всех `scripts\*.ps1` (5/5, 0 ошибок); `build-release.ps1` переведён на `cargo build --release
  --offline`.

## Финальная приёмка M4 (2026-12-28)
- Гейты: `scripts\check.ps1` → `ALL CHECKS PASSED`; автотестов **498** (0 failed, 0 ignored; было 417).
- Release: `scripts\build-release.ps1` (offline) → `dist\perehod-0.1.0-win64.zip` (8.06 МБ, 31 запись, все
  обязательные файлы на месте); установка **из распакованного zip** прошла (exit 0), служба Running.
- Живые проверки после финальной установки: авто-применение `best_strategy` (`general-simple-fake`) за ~9 с без
  команд; YouTube 200, Discord gateway 200, CDN достижим, контрольные 200; `kws2.pclead.co.uk` через DPI — TLS/WS
  ok; Telegram-мост Running в сессии пользователя (порт 1443), `disconnect/connect` чистые; `Stop-Service` →
  daemon/TgWsProxy/winws2 = 0; `kill winws2` → Direct работает, восстановление 23.7 с; `cancel` откат ~1 с;
  `mode off` fail-open; `report` zip без секретов.
- UI: установленный `C:\ProgramData\Perehod\bin\perehod-ui.exe` (glow) — 1 процесс, второй запуск exit 0 за
  <100 мс, заголовок «Perehod — Переход · by Lirege», RAM WS ~74.5 МБ / private ~77.4 МБ (было ~167/369 на wgpu);
  прогресс-бар/отмена подбора и экраны сняты на скриншотах (`%LOCALAPPDATA%\Temp\perehod-diag\ui_final_*`,
  `ui_progress2.png`, `ui3_*`, `ui4_*`).
- Версия оставлена **0.1.0**. P3 (ручной выбор стратегии и т.п.) — опционально, не блокирует готовность.
- В конце работ ПК выключается командой по указанию владельца.

## M5 — Telegram, единый exe, автозапуск, свои сайты, темы, UX/QA (2026-12-28, выполнено)

План: `.director/M5_PLAN.md` (DoD D1–D12, §7 — 98 кейсов). Коммиты: `71234fb` (Telegram defaults),
`22d5950` (backend: custom sites/QUIC/Telegram stats+retry), `360849f` (единый perehod.exe, UI, скрипты, v0.2.0),
плюс финальный коммит M5 (тосты, Off→Авто, заголовок окна, docs/QA/память).

### Сделано и проверено
- **Telegram**: `TelegramPrefs.enabled=true`, `TelegramOptions.pool_size=0`; мост автозапускается службой (порт 1443).
  Живое подтверждение: синтетический MTProto-клиент (CF WS + H2 медиа) и **реальный Telegram Desktop 7.5.4 portable**
  (официальный zip с GitHub во временный каталог, вход выполнил владелец): в `proxy.log` `stats: total=9 active=5 cf=8 …`,
  в UI зелёный индикатор «Telegram подключён · активных соединений: N · через Cloudflare: M» + строка статистики.
  Ссылка показывается только по «Показать ссылку»; «Скопировать ссылку» кладёт ссылку в буфер; «Открыть в Telegram»
  проверяет обработчик `tg://`/ищет Telegram.exe/открывает ссылку, ошибка — тост (не тихий отказ).
  Безопасная статистика: `client_stats`/`client_seen` из последней строки `stats:` (`proxy.log`, хвост ≤64 КиБ,
  только числа); retry запуска моста при `SessionUnavailable` (backoff 5/15/30/60 с). Секреты в daemon.log/отчёт не попадают.
- **Один exe**: `crates/perehod` (`perehod.exe`, GUI-subsystem): UI по умолчанию, `--tray`, `--service`, `daemon …`,
  `ctl …` + сокращения (`perehod.exe status --json`), `service status|start|stop|restart` (SCM, коды 0/1/2/5),
  `autostart status|on|off` (HKCU Run `Perehod`). `crates/daemon/src/entry.rs`, `crates/ui/src/runner.rs`; старые exe —
  только тестовые обёртки. Версия workspace **0.2.0**; zip `dist\perehod-0.2.0-win64.zip` (7.79 МБ, 29 записей,
  в `bin\` только `perehod.exe`).
- **Установка/автозапуск**: `install.ps1` ставит один exe, удаляет 3 старых, служба `binPath = "…\perehod.exe" --service`,
  по умолчанию пишет `HKCU Run\Perehod = "…\perehod.exe" --tray` (`-NoAutostart` отключает); `uninstall.ps1` удаляет
  запись Run и процессы; `build-release.ps1` кладёт один exe. Установка из zip поверх 0.1.0 — exit 0, хеш установленного
  exe = release. Скрытый старт `--tray`: 1 процесс UI, окно скрыто; повторный запуск показывает окно.
- **Свои сайты и приложения**: UI на «Сервисах» + `custom-sites.json` + sync-блок в `list-general-user.txt`
  (`co.uk` и ручные строки сохраняются, protected-домены запрещены), IPC `custom_sites.{list,add,remove,set_enabled,probe}`,
  фоновое пере-применение стратегии при активном DPI. Живая проверка: `patreon.com` (SNI-блок: TLS reset) → после
  добавления через UI стал доступен (HTTP 403 Cloudflare — TLS прошёл), проба «Успех 412 мс», выкл/вкл тумблером
  возвращает/убирает доступ, удаление очищает hostlist. (Instagram/RuTracker на этой сети блокируются по IP — DPI не помогает.)
- **Темы**: Тёмная/Светлая/Системная (`ui-settings.json`, по умолчанию dark), живое переключение + синхронизация
  заголовка окна, «Системная» следит за темой Windows (раз в 2 с). Проверено кликами и скриншотами, сохранение в файл.
- **QUIC**: `set_quic_policy` + `get_state.quic_policy`; живой тест: `block_udp443` → `config.json`, лог, пере-применение,
  в argv winws2 `--payload=quic_initial --lua-desync=drop`; обратно `fake`.
- **Управление службой из UI**: «Перезапустить/Остановить/Запустить службу…» с подтверждениями и `ShellExecuteW("runas")`;
  живой тест перезапуска/остановки/запуска (UAC в этом окружении авто-подтверждается), UI переподключается сам.
- **«Остановить обход»**: двухшаговое подтверждение; живой тест fail-open: `mode=off`, YouTube напрямую таймаут,
  Reddit 200; возврат «Авто» — после фикса (см. ниже) через ~6.3 с `general-simple-fake` активен, YouTube 200.
- **Найдены и исправлены живым прогоном баги**: (1) тосты не отображались (egui 0.38 `with_layout` в auto-sized `Area` —
  высота росла +85 px/кадр; исправлено `allocate_ui_with_layout` с фиксированной высотой + регрессионный тест);
  (2) «Выкл» → «Авто»/«Только DPI» оставляло ядро Active без движка и подбора (`op_set_mode` теперь запускает
  auto-apply из истории или полный подбор при наличии кандидатов; тесты обновлены; живой тест 6.3 с);
  (3) заголовок окна оставался тёмным в светлой теме (`ViewportCommand::SetTheme`). Ранее в M5 закрыты заглушки
  QUIC/автозапуска, «Открыть в Telegram», «Повторить подключение», «Остановить службу», темы, скрытый старт.
- **Диагностика/отчёт**: «Обновить» и «Собрать отчёт» работают; zip отчёта — 4 файла (`state.json`, `config.json`,
  `diagnostics.json`, `daemon.log`), секреты отредактированы (`Secret: ••••`, `tg://proxy?••••`), `proxy.log` не включён
  (в логе только текстовая строка пути `Log file: …\TgWsProxy_data\proxy.log`).
- **Гейты**: `scripts\check.ps1` → ALL CHECKS PASSED; **595 passed, 0 failed, 0 ignored** (33 набора; `perehod` 22, `common` 68, `core` 182, `ctl` 19, `daemon` 92, `engines` 44, `ui` 102, `win` 66); добавлены тесты (custom_sites, QUIC, Telegram stats/retry,
  `crates/perehod`, UI). Отчёт QA: `docs/qa/M5-REPORT.md` (78 строк кейсов A–H: 38 PASS, 17 PASS с замечанием, 22 NOT RUN, 1 BLOCKED; P0 29/33: 21 PASS + 8 PASS с замечанием, 4 NOT RUN), баги: `docs/qa/M5-BUGS.md` (M5-BUG-01…09). Репозиторий: https://github.com/Lirege/perehod (публичный, ветка main, релиз v0.2.0).

### Не проверено вживую / известные ограничения
- Клики по иконке/меню трея (создание трея, скрытый старт и показ по второму запуску — проверены).
- Реальный диалог UAC с отменой (UAC в окружении авто-подтверждается; маппинг кодов покрыт тестами).
- Смена темы Windows при «Системной» в реальном времени; масштаб 100% (проверено на 125% системы).
- Редактирование своей записи (есть добавить/выкл/вкл/проверить/удалить); ручной ввод параметров прокси Telegram в UI
  (есть ссылка/копирование/инструкция).
- Подписка INCY/VPN (нет ключа), `install.cmd`/`uninstall.cmd` и реальный запуск `uninstall.ps1` (использовались
  `scripts\install.ps1`; удаление проверялось на уровне скриптов/тестов).
- Карточка NetGuard в «Диагностике» при отсутствии активного снапшота показывает «нажмите Обновить» — мелкий UX-нитенс.
- Portable Telegram для проверки лежит во временном каталоге `%LOCALAPPDATA%\Temp\perehod-diag\telegram-portable`
  (вход выполнен владельцем); `tg://` в реестре указывает на него — при удалении temp-каталога переназначить/установить Telegram Desktop.
## M5.1 (0.2.1) — постоянные сбои автоподбора YouTube/Discord (2026-12-29, выполнено)

### Что было
- 28.12 после 14:32 UTC health-проба youtube периодически падала (timeout), а к 19:16 все 8 профилей получили
  `bad_strategies` для youtube/discord. Подбор отвечал «DPI недоступно… нет доступных DPI-кандидатов» без попыток;
  после перезагрузки 29.12 служба поднялась без стратегии (в истории не было `best_strategy`) — обход не работал.
- Диагностика 29.12: сеть/winws2 исправны (ручной запуск general-simple-fake — YouTube 200). Полный подбор с чистой
  историей: все 8 профилей fail; `general-fake-tls-auto` проходит YouTube (web+video ~36 Мбит/с) и Twitch, но падает на
  `discord cdn`; `general-alt3` проходит Discord, Twitch и youtube web, но падает на `youtube video` (googlevideo Range).
  Ни один штатный профиль не покрывал YouTube+Discord одновременно.

### Что сделано
- **Профиль `general-mixed`** (`assets/seed/profiles/general-mixed.json`, 9-й seed-профиль): правило `list-google.txt`
  от `general-fake-tls-auto` (zero4+fake_default_tls+multidisorder — YouTube/Google/googlevideo) + общее правило от
  `general-alt3` (fake_default_tls+hostfakesplit ya.ru — Discord и др.) + QUIC/Discord Voice/`discord.media`.
- **Защита истории** (`crates/core/src/orchestrator.rs`): пометки «плохая» копятся в `pending_bad` и применяются только
  при успешном выборе стратегии; при неуспехе/контрольной пробе/отмене `target_streaks` откатываются; если кандидатов
  не осталось — `bad_strategies` целей автоматически сбрасываются (самолечение); health-откат по контрольным пробам
  помечает стратегию плохой только если Direct-пробы проходят.
- **Авто-старт** (`crates/daemon/src/app.rs`): `auto_start_on_boot()` — `best` из истории, иначе полный подбор (если
  есть покрывающие профили); `PickRequest::SingleCandidate { fallback_full: true }` — провал best автоматически
  запускает полный подбор (reapply после QUIC/custom sites — `fallback_full: false`).
- Тесты: seed 9 профилей (common/daemon), core: `all_candidates_bad_is_self_healed_on_pick`, обновлены
  `unknown_between_real_failures…`, `all_candidates_fail_uses_proxy_fallback…`, health-тесты; daemon:
  `auto_start_on_boot_without_history_best_runs_full_pick`,
  `auto_start_failed_best_falls_back_to_full_pick_and_failed_direct`. Гейты: **ALL CHECKS PASSED, 597 тестов**
  (33 набора; было 595). Версия 0.2.1, zip `dist\perehod-0.2.1-win64.zip` (8 218 935 байт).
- **Живая проверка 0.2.1** (установка из zip, хеш совпал): `seed: профилей 9`; полный подбор → `general-mixed` (0.927);
  `ctl probe youtube` (web+video ~36 Мбит/с), `discord` (gateway/cdn/voice), `twitch` — OK; curl YouTube 200,
  Discord gateway 200, cdn 403 (TLS ok). Симуляция отравленной истории (все 9 профилей bad для youtube/discord/twitch,
  best=null, рестарт службы): лог «авто-старт: … полный подбор» → «bad_strategies целей сброшены» → выбран
  `general-mixed` за 37.6 с, обход работает. Повторный старт с best=general-mixed — применение за ~10 с.
- Документы обновлены: README, docs/{architecture,formats,testing,manual-smoke}.md, docs/qa/M5-{REPORT,BUGS}.md (§0.2.1);
  релиз GitHub: `v0.2.1` с zip.
## Автономный режим (2026-12-31)

Владелец перевёл Директора в автономный режим: «делай всё по будущему плану по порядку, позже на своё усмотрение можешь
ещё раз запускать доработку плана или создание нового и дальше работать». Текущий стратегический план — `.director/M6_VISION.md`
(готовит субагент-архитектор), после его получения Директор ревизует план, нарезает задачи (M6.x), запускает исполнителей и
QA, принимает/коммитит/релизит по порядку; разрешено самостоятельно запускать субагентов для доработки/обновления плана,
исследований и реализации. Ограничения AGENTS.md сохраняются: секреты не логировать, движки не коммитить (пины/SHA-256/лицензии),
гейты `scripts\check.ps1`, fail-open, автономные действия только в рамках проекта/разрешённых runtime-путей.
## M6 — автономное выполнение плана `.director/M6_VISION.md` (старт 31.12.2026)

План M6+ принят (1360 строк, 13 разделов, 42 задачи, спайки S1–S8). Целевые релизы: M6.0 → 0.3.0, M6.1 → 0.4.0,
M6.2 → 0.5.0, M6.3 → 0.6.0 (условно, после S2 Go), M7.0 → 0.7.0, M7.1 → 1.0.0.
Решения Директора в автономном режиме (по рекомендациям §11): разрешён спайк S2 (WARP/usque в temp, без изменений
системы) и S3/S8 (проверка офлайн-сборки `rustls 0.23.49` + `webpki-roots`; при успехе — использовать для DoH-щита);
системные оптимизации (MTU/TCP/QoS) — только после A/B-замера с авто-откатом; сценарии «Авто/Игры/Стриминг/Telegram/
Работа/Напрямую»; формулировка «Защита включена»; EN-локализация — M7.1; ключ INCY отсутствует (VPN live — после WARP/
фикстуры); публичность репозитория сохраняется. Волна 1 M6.0: T6.0.1 (UI-рефакторинг), T6.0.2+T6.0.3 (диагностика/пробы v2),
спайки S3/S4/S8; далее T6.0.4–T6.0.9.
### M6 — результаты спайков (31.12.2026)
- **S3/S8: Go** — `rustls 0.23.49` + `webpki-roots` собираются офлайн (5 пакетов в lock), ручной DoH на rustls быстрый (cold ~0.1 с, keepalive ~40 мс); `reqwest` офлайн не собрать. → DNS-щит в M6.2 делать на rustls + свой HTTP/1.1 keep-alive (образец в `%LOCALAPPDATA%\Temp\perehod-diag\m6-spikes\doh-spike\`); curl остаётся для проб/скачиваний.
- **S4: Go с ограничениями** — Cloudflare speedtest (10 МБ фикс, без Range/перебора `bytes`) + Cachefly fallback (Range 206); bufferbloat-методика работает (idle/loaded ping); `ping -f -l` доступен без админа; `curl -w %{json}` поддерживается.
- **Замечание:** во время спайка `curl https://www.youtube.com/` под `general-mixed` один раз дал таймаут TLS (ранее пробы/curl были OK) — проверить при live-приёмке 0.3.0 (возможна транзиентная деградация сети).
- Отчёт: `docs/research/m6-spikes-short.md`.
### M6.0 — прогресс (31.12.2026)
- T6.0.1 UI-рефакторинг (`7f25e1f`), T6.0.3+T6.0.2 пробы v2/диагностика (`6da26f9`), спайки S3/S4/S8 (`5086cdf`, `docs/research/m6-spikes-short.md`).
- Гейты после T6.0.3+T6.0.2: `scripts\check.ps1` → ALL CHECKS PASSED, **645 тестов** (было 597).
- Запущены: T6.0.4 сетевые профили v2, T6.0.8 feed v2 (ключи + профильные паки), спайк S2 WARP.
- Решение: для DNS-щита M6.2 одобрены `rustls 0.23.49` + `webpki-roots` (офлайн-кэш, S3 Go); speedtest — Cloudflare 10 МБ + Cachefly fallback.- **S2: Go с ограничениями** — WARP через `usque v5.0.0` работает при активном DPI (YouTube/Discord/Telegram/Instagram/Facebook 200, 53–57 Мбит/с, 100% успешность 6.5 мин); WG-вариант (wgcf+sing-box) handshake не прошёл. Интеграция — T6.3.1 (`engines::warp`, usque, DPAPI, pin+SHA-256); temp-артефакты с ключами — в `%LOCALAPPDATA%\Temp\perehod-diag\m6-spikes\s2-warp\` (не в репо). Отчёт: `docs/research/m6-spike-s2-warp.md`.
### M6.0 — прогресс (31.12.2026, вечер)
- T6.0.4 (`8c5dc42`, сетевые профили v2) и T6.0.8 (`6de6c3e`, feed v2/ключи/паки) приняты и закоммичены. `scripts\check.ps1` → ALL CHECKS PASSED, **691 тест**, 35 наборов (было 645/33).
- Реальный ключ подписи feed: публичный `1d36ed594454439055ec3849c749278a9c1c6ee13667989e3d03a92abaa0a995`, приватный seed хранится вне репо в `%LOCALAPPDATA%\Perehod\keys\feed-ed25519.seed` (не коммитить/не печатать); старые демо-ключи в релиз не входят (тест).
- Осталось по M6.0: T6.0.5 (Health 2.0), T6.0.6 (NetGuard v2 + preflight + защита опасных IPC), T6.0.7 (очередь reapply + Custom Sites 2.0), спайки S1/S5/S6/S7, T6.0.9 (QA + релиз 0.3.0).
### M6.0 — прогресс (31.12.2026, ночь)
- T6.0.5 принят (`Health 2.0`: канарейка, warm standby, NoInternet без штрафа, incidents, backoff); `scripts\check.ps1` → ALL CHECKS PASSED, **712 тестов** (было 691). Коммит в истории git.
- Запущен T6.0.6 (NetGuard v2 + preflight + защита опасных IPC); спайк S1/S7 ещё выполняется (временно переключает DPI off/auto).- **S1/S7/мини-спайки (31.12.2026):** S1 IPv6 Go с ограничениями (рабочего IPv6 в сети владельца нет; `--filter-l3=ipv6` работает, `--wf-l3` — no-op); S7 per-app No-Go на winws2 2.0.0 (v1.0.7), Go с ограничениями на Flowseal main v1.0.9 (не запинен; обновление пина — отдельно); `hostlist-auto` работает. Обнаружен сторонний legacy `winws.exe` (служба `zapret`, `Downloads\f\bin\winws.exe`), остановлен на время спайка (служба STOPPED) — упомянуть владельцу в QA; DPI восстановлен (`mode=auto`, `general-mixed`, YouTube/Discord 200).
### M6.0 — прогресс (01.01.2027)
- T6.0.6 принят и закоммичен (`776dfcb`): NetGuard v2 (DNS/MTU/маршруты/QoS/TCP globals, идемпотентный restore, `run/netguard-snapshot.json`, crash-recovery при старте), preflight чужих VPN/WinDivert (`DiagnosticsResult.preflight_warnings`, toast), защита опасных IPC (`ClientIdentity` из pipe, `SENSITIVE_METHODS`, `Forbidden`). Гейт `scripts\check.ps1` → ALL CHECKS PASSED, **748 тестов** (37 наборов; было 712).
- Спайк S6 (Flowseal main профили + hostlist-auto) запущен; T6.0.7 (ReapplyQueue + Custom Sites 2.0 backend/UI) запущен.
- Документация M6.0 (formats §5.3/§5.4/§9/§10.1, architecture, manual-smoke) обновлена.- **S6 (01.01.2027):** Go с ограничениями — новых профилей в Flowseal main относительно 2.0.0 нет; ALT14/FAKE TLS ALT4 в полном виде ломают Discord, композиции с general-mixed работают, но выигрыша скорости не доказано → фрагменты low-priority в T6.2.2, без новых seed-профилей; `hostlist-auto` No-Go для дефолта (ложно ломает доступные сайты), только opt-in. Отчёт `docs/research/m6-spikes-s6-profiles.md`. Состояние: DPI восстановлен (`mode=auto`, `general-mixed`, YouTube/Discord/example/Twitch 200), legacy `winws.exe` нет, служба `zapret` STOPPED.
### M6.0 — прогресс (01.01.2027, день)
- T6.0.7 принят и закоммичен (`49de488`): `ReapplyQueue` (last wins по типу, приоритет `pending_network_pick`, reapply текущей активной стратегии после любого pick, защита от гонки с сетью), Custom Sites 2.0 (`custom_sites.update/export/import/presets`, лимит 2000 доменов, дубликаты между записями, пресеты с warning, UI inline-редактирование/импорт/экспорт/буфер/пресеты/авто-проба + `diagnose` → подсказка IP-блок/SNI). Гейт `scripts\check.ps1` → ALL CHECKS PASSED, **769 тестов** (37 наборов; было 748).
- Все задачи T6.0.1–T6.0.8 готовы. Идёт спайк S5 (MTU/TCP/QoS A/B + откат), затем — T6.0.9: бамп версии 0.3.0, сборка zip, установка, live-QA, отчёт `docs/qa/M6-REPORT.md`, GitHub release v0.3.0.- **S5 (01.01.2027):** No-Go для MTU/TCP/QoS-оптимизаций (эффекта нет; `autotuninglevel=disabled` −64.5%, `timestamps=disabled` ломает обход Discord); Go только диагностика/сброс к дефолтам (MTU при PMTU<MTU, autotune→normal); Cloudflare `__down` даёт 429 `Retry-After: 3053` после ~10 загрузок → fallback Cachefly + уважение 429. Отчёт `docs/research/m6-spikes-s5.md`. Состояние системы восстановлено (TCP/MTU/маршруты/QoS совпадают со снапшотом, DPI `general-mixed` активен, YouTube/Discord 200). Все спайки S1–S8 закрыты.
### M6.0 завершён — релиз 0.3.0 (01.01.2027)
- T6.0.9 принят: `scripts\check.ps1` → ALL CHECKS PASSED, **771 тест** (37 наборов); zip `dist\perehod-0.3.0-win64.zip` (8.96 МБ); установлен поверх 0.2.1, служба Running, `general-mixed` активен, Telegram-мост работает, трей поднят.
- Live-QA: diagnose (ok_direct / sni_timeout при off), сетевые профили (`np-fe9cb927`, Ethernet 2, миграция истории, rename), канарейка 15→30 с, kill winws2 → восстановление 0.33–1.49 с, второй kill → Direct 4.6 с + `ctl pick` 12 с, инциденты/отчёт без секретов, IPC Forbidden на `custom_sites.import`, Custom Sites 2.0 + ReapplyQueue (схлопывание во время pick), feed CLI keygen/sign.
- Исправлено в QA: B1 standby гасил активный движок (`25f5f0b`), B2 health-лаг после рестарта (`6bb1cbb`), B3 NetGuard Teredo-маршрут (`25f86ae`), B4 метка Ethernet (`8869a52`).
- Отчёт: `docs/qa/M6-REPORT.md`. Не проверено вживую: reboot, UAC-отмена, клики UI/трея, реальная смена Wi‑Fi↔Ethernet/сон, WAN-off, другие сети, INCY/VPN/WARP, чужие VPN/WinDivert.
- Следующий этап: **M6.1 (0.4.0)** — `core::metrics`, пинг-набор, скорость/bufferbloat (S4: Cachefly fallback + 429), PMTU/маршрут/Wi‑Fi, DNS-бенч на rustls (S3), score_v2, движок оптимизации (S5: только диагностика/сброс, без вредных действий), IPC/CLI, вкладка «Оптимизация», новая Главная + сценарии + онбординг.
- Релиз **v0.3.0** опубликован на GitHub: https://github.com/Lirege/perehod/releases/tag/v0.3.0 (asset perehod-0.3.0-win64.zip, 8 964 722 байт, SHA-256 F465830D1F7F1B2269489AEA26C9A20721E6E61F327ABDCA8EAD16AE5E995FA8). Установленная служба: 0.3.0, general-mixed, Telegram Running. Начинаем M6.1 (0.4.0).

### M8 Mobile — план добавлен (01.01.2027)
- Владелец попросил добавить в план Android/iOS-версии и продолжать автономно. Создан `.director/MOBILE_PLAN.md` (архитектура, переиспользование `common`/`core::subscription`, `mobile-core` C ABI, libbox GPLv3, Phase 0 экспорт sing-box JSON, Android 0.8.0, iOS 0.9.0, M9 1.0.0, S9/S10, T8.x, риски, что нужно от владельца). Ссылки добавлены в `PLAN.md` и `M6_VISION.md` §8.
- Окружение: на машине нет JDK/Android SDK/NDK/Go/adb/устройства и нет macOS/Xcode — S9 оценит сборку через CI/установку тулчейна; iOS native — только после Mac/Apple Dev (Phase 0 работает без этого).
- Параллельно продолжается T6.1.1 (метрики M6.1).- **S9/S10 (01.01.2027):** мобильные спайки готовы (`docs/research/mobile-spike.md`). Phase 0 (экспорт sing-box JSON) реализуем сразу после T6.1.x: T8.0.1 `mobile-core` C ABI + мобильный билдер, T8.0.2 `ctl mobile export`/UI. Android-сборка — GitHub Actions `ubuntu-latest` (libbox из тега v1.14.11: Go 1.26.12, gomobile fork, NDK r28, JDK 17) + локальный тулчейн при желании; iOS native — только с Mac/Xcode + Apple Dev (организация). Официальные клиенты SFA/`sing-box MT` импортируют локальный JSON (iPhone владельца покрыт Phase 0).- **T6.1.1 принят (`be8e65d`)**: `common::metrics`/`core::metrics`/`MetricsStore`/IPC `metrics.get_state|history|compare`/`ctl metrics`; `scripts\check.ps1` → ALL CHECKS PASSED, **807 тестов** (было 771). Формулы: перцентили R-7, джиттер mean |Δ|, 24 бакета RTT, bufferbloat A–F (30/60/100/200/400 мс по S4), quality 0..10 (веса 0.35/0.20/0.25/0.20), score_v2 0..1 (0.40/0.25/0.20/0.15), compare-пороги и голоса. Запущены T6.1.2+T6.1.4 (пинг-набор + маршрут/PMTU/Wi‑Fi).- **T6.1.2+T6.1.4 приняты** (`T6.1.2/4`-коммит): `latency-targets.json` (gateway/dns/youtube/discord/twitch/steam + google/cloudflare выкл), `common::ping`/`core::ping` (ICMP→TCP fallback после 2 `Ok(None)`, quick 6×100/1000/9000 мс), `SystemPingBackend`/`SystemPmtuBackend`/`SystemTracerouteBackend`/`wifi_info` в `win::netdiag`, `core::netprobe` (PMTU бинарный поиск, `recommended` только при PMTU<MTU≥1280, tracert parser RU/EN, Wi‑Fi частота→band/channel); `scripts\install.ps1` копирует `latency-targets.json`; `scripts\check.ps1` → ALL CHECKS PASSED, **857 тестов**. Запущены T6.1.3+T6.1.5 (скорость/bufferbloat + DNS-бенч на rustls).- **T6.1.3+T6.1.5 приняты (`e72472a`)**: скорость/bufferbloat (Cloudflare 10 МБ + Cachefly fallback, 429/Retry-After → cooldown, скорость 10 МБ/1.5 с = 53.33 Мбит/с в тесте, grade A–F) и DNS-бенч (3 DoH: google/cloudflare/quad9 + системный, rustls 0.23.49 + webpki-roots 1.0.12 — +5 пакетов lock: rustls, rustls-pki-types, rustls-webpki, subtle, webpki-roots; wire-парсер с compression/циклами, consensus/mismatch/spoof, бюджет 12 с). `scripts\install.ps1` копирует новые seed-файлы. `scripts\check.ps1` → ALL CHECKS PASSED, **926 тестов** (было 857). Следующие: T6.1.6 (score_v2 в подборе), T6.1.7 (оптимизация с откатом), T6.1.8 (IPC/CLI/runtime).- **T6.1.6 принят (`9feda46`)**: `score_v2` кандидата (p50 целевых проб, jitter mean|Δ от p50|, max mbps, stability), выбор из не более 2 прошедших (2-й только при остатке ≥ 7 с), бюджет 20 с с сужением таймаутов проб (500 мс резерв), `history.best_score_v2`, `PickProgress.score_v2`/`PickOutcome.score_v2`. `scripts\check.ps1` → ALL CHECKS PASSED, **937 тестов**. Следующий: runtime замеров (`metrics.run`/события/CLI) → движок оптимизации (T6.1.7) с откатом.- **T6.1.6 принят (`9feda46`, 937 тестов).** Решение по порядку: сначала T6.1.8a (runtime замеров `metrics.run`/события/CLI/отчёт — субагент запущен), затем T6.1.7 (движок оптимизации с валидацией через runtime и авто-откатом), затем optimize.* IPC/CLI и UI. T8.0.1/T8.0.2 (Phase 0 mobile) — после T6.1.x.- **T6.1.8a принят (`52f91dc`)**: `metrics.run` (quick 24 с soft без speed, full 60 с soft со speed/quality, ping/speed/dns/route/ab), события `metrics.progress/result/error`, тема `Metrics`, `get_state.metrics_job`, `speedtest` cooldown 429, CLI `ctl measure/ping/dns bench/optimize measure`, `last_measurements.json` в отчёте; `scripts\check.ps1` → ALL CHECKS PASSED, **966 тестов**. Следующий: T6.1.7 — движок оптимизации (сначала core-типы/планировщик/оценка эффекта, затем daemon-интеграция/IPC/CLI с авто-откатом 120 с).- **T6.1.7a принят (`c8c5ec6`)**: `common::optimize` (9 типов действий, `OptimizeRecord` с `effect_*`, аддитивные исходы `RolledBackTimeout`/`RolledBackByUser`), `core::optimize`: планировщик (QuicPolicy при youtube p50 >500 мс и fake; Mtu только при recommended ≥1280 < iface MTU; TcpDefaults только autotuninglevel≠normal; Strategy при запасе score_v2 ≥10%; без timestamps/rss/qos), оценка эффекта (пинг ≥ max(10%, 3 мс) — исправлено на AND по §5.3; скорость +10% и +1 Мбит/с; качество +10% и +0.3; контроль ≤+5%), `OptimizeEngine` (apply/validate/keep/rollback/tick/recover_pending/restore, 60/120 с). `scripts\check.ps1` → ALL CHECKS PASSED, **1013 тестов**. Запущен T6.1.7b (daemon runtime/действия через NetGuard/QUIC/pick, валидация через metrics quick, store history/pending, авто-откат, crash-recovery, IPC optimize.*/события/тема Optimize, ctl optimize, optimization.json в отчёте).- **T6.1.7b+T6.1.8b приняты (`2ca52b6`)**: daemon-оптимизатор (store `optimization/` 200/30 дн/pending.json; действия QUIC через конфиг+ReapplyQueue, MTU через netsh+NetGuard-снимок с refresh при keep, autotune→normal, Strategy через pick; валидация фоновым quick-замером + анти-плацебо откат; таймер 60/120 с в `optimize_tick`; crash recovery; IPC `optimize.plan/apply/keep/rollback/status` + события `optimize.state`/тема `optimize` + `get_state.optimization`; `ctl optimize plan/apply/keep/rollback/status`; `optimization.json` в отчёте; коды выхода 0/1/2/3/4). `scripts\check.ps1` → ALL CHECKS PASSED, **1039 тестов**. Запущены параллельно: UI T6.1.9 (вкладка «Оптимизация») и mobile Phase 0 T8.0.1/T8.0.2 (`crates/mobile-core` + `ctl mobile export`/IPC).- **T8.0.1+T8.0.2 приняты (`414ae43`)**: Phase 0 для телефонов готов — `crates/mobile-core` (C ABI, мобильный sing-box JSON, офлайн-разбор подписки; GPL-3.0; тесты + `sing-box check` exit 0), IPC `mobile.export_profile` (sensitive; DPAPI-серверы + seed-сервисы + свои сайты), `ctl mobile export [--out] [--force] [--json]` (предупреждение о секретах, `--json` без секретов). Инструкция владельцу: `perehod.exe ctl mobile export --out perehod-mobile.json`, импорт в SFA (Android) / sing-box MT (iOS). UI-кнопка экспорта — добавим в T6.1.10/Настройках. Живой импорт на телефоне — владелец.- **T6.1.9 принят (`55a2645`)**: вкладка «Оптимизация» — 6-й раздел навигации; блоки §5.6 (hero, пинг-таблица со спарклайнами и монитором 60 с, скорость/bufferbloat, DNS, стратегия, резерв, рекомендации с подтверждениями и таймером keep/rollback, история/сравнение, отчёт); Painter-графики (`widgets/chart.rs`), IPC `metrics.*`/`optimize.*`, события/темы; `scripts\check.ps1` → ALL CHECKS PASSED, **1097 тестов** (+58). Запущен T6.1.10a (backend сценариев: `scenarios.json`, config.scenario/previous_scenario, `scenarios.list/preview/apply`, ctl scenario, protected-инвариант, direct↔previous); затем UI новой Главной + онбординг + «Проверка сайтов» + ui-settings v2.- **T6.1.10a принят (1113 тестов)**: сценарии backend — `scenarios.json` (auto/games/streaming/telegram/work/direct с notes/recommendations), `Config.scenario/previous_scenario`, `common::scenario` (preview/apply/protected-инвариант), `daemon::scenarios` (apply с mode/services/quic/telegram/reapply/direct-остановкой, previous-логика, changed-идемпотентность), IPC `scenarios.list/preview/apply` + `get_state.scenario/previous_scenario`, CLI `ctl scenario`; `install.ps1` копирует `scenarios.json`; `scripts\check.ps1` → ALL CHECKS PASSED. Запущен UI: новая Главная, сценарии, компакт 360×132, онбординг, «Проверка сайтов», ui-settings v2 (accent/onboarding), кнопка экспорта для телефона.
### M6.1 завершён — релиз 0.4.0 (01.01.2027)
- T6.1.9–T6.1.11 приняты (`55a2645`, `1f6f609`, `ba6c22d`): вкладка «Оптимизация», новая Главная (hero-тумблер, сценарии с предпросмотром/«Вернуть», чипы, события, компакт 360×132, трей), онбординг 6 шагов, «Проверка сайтов», ui-settings schema 2 (4 акцента, миграция), кнопка «Экспорт для телефона», backend сценариев (`scenarios.json`, `Config.scenario/previous_scenario`, `scenarios.*` IPC, `ctl scenario`), mobile Phase 0 (`crates/mobile-core`, `mobile.export_profile`, `ctl mobile export`).
- T6.1.12 принят: `scripts\check.ps1` → ALL CHECKS PASSED, **1148 тестов** (+377 к 0.3.0); zip `dist\perehod-0.4.0-win64.zip` (~10.3 МБ); установлен поверх 0.3.0, служба Running, `general-mixed`, Telegram работает.
- Live-QA: quick 18.7 с (quality 7.6), full 27.6 с (down 61.68 Мбит/с, up 8.8, bufferbloat +2.33 мс grade A, PMTU rec 1389, trace 10 хопов, quality 7.35); ping 1.1.1.1 p50 30 мс/jitter 0.8/loss 0; DNS-бенч 1.9 с (system 0.3 мс, Google/Cloudflare 31–39 мс, Quad9 505); сценарии (direct 4.5 с, возврат streaming→auto); A/B QUIC (block 8.06/43.43 мс vs fake 7.57/45.68 мс); diagnose ok_direct; report zip 5 файлов без секретов; mobile export без подписки → bad_request.
- Исправлен B5 (ложная «подмена» DNS). Отчёты: `docs/qa/M6-REPORT.md` (M6.1), `docs/qa/M6-METRICS.md`; manual-smoke §10.
- Не проверено вживую: клики/скриншоты UI (156+21 UI-тестов), живое optimize.apply/keep/rollback, экспорт с реальной подпиской/импорт в SFA/SFI, reboot/UAC/Wi-Fi/сон/другие сети.
- Следующий этап: **M6.2 (0.5.0)** — конструктор стратегий/фрагменты, IPv6, DNS-щит на rustls, паспорт сети, per-app/игры, Центр диагностики/Telegram Smart; параллельно M8 Android (0.8.0) / iOS (0.9.0) по `MOBILE_PLAN.md`.
- Релиз **v0.4.0** опубликован: https://github.com/Lirege/perehod/releases/tag/v0.4.0 (asset perehod-0.4.0-win64.zip, 10 789 456 Б, SHA-256 A617DF298B847B0F28D27C2CC0A67CF8A2C91A1E5C1E17A4B87705D49AB25ED4). Установленная служба 0.4.0: auto/general-mixed, Telegram Running. M6.0 и M6.1 завершены (1148 тестов); Phase 0 для Android/iOS готов (mobile-core + ctl mobile export). Дальше по плану: M6.2 (0.5.0) и M8 (Android 0.8.0 / iOS 0.9.0).

- **Hotfix 0.4.1 (01.01.2027):** B6 (P0) — UI зависал при старте при наличии сохранённого замера: self-deadlock на мьютексе модели (if let Some(run_id) = lock_model(..).take_plan_request() + client.send внутри блока → повторный lock в mark_command_sent). Исправлено: IpcClient::send не трогает модель (пометка pending в фоновом IPC-потоке), запрос плана — под отдельным коротким lock. Проверено вживую (tray + окно Responding=True); 1148 тестов; релиз v0.4.1.

- Релиз **v0.4.1** (hotfix B6) опубликован: https://github.com/Lirege/perehod/releases/tag/v0.4.1 (asset perehod-0.4.1-win64.zip, 10 791 963 Б, SHA-256 81F2798053721BB51A486DEF65912533D0F90239DAF0BD84172BC89DF8F6EAF7). Установлено 0.4.1; UI-окно/трей отвечают (проверено вживую). M6.1 закрыт с hotfix-версией 0.4.1.

- **Решение владельца (01.01.2027):** «далее работает до конца автономно и только на втором мониторе» — Директор ведёт M6.2/M8 автономно; любые UI-окна/скриншоты/клики — только на DISPLAY2 (вторичный монитор, координаты -1920..0). Окно 0.4.1 перенесено на DISPLAY2. Начат M6.2: запущен T6.2.1+T6.2.2 (схема/компилятор v2 + библиотека фрагментов).

- **T6.2.1+T6.2.2 приняты (766a21c, 1168 тестов):** схема/компилятор v2 (l3/v6-порядок, ip_ttl/ip6_ttl, app_filter, sld/midhost/tcp_md5/zero256/quic_upgrade, golden 9 профилей без диффа) и 30 фрагментов (FragmentDef, загрузчик/валидатор). Устранён флейк 	imer_auto_rollback_timeout_and_rollback_failure (флаг validation снимается до публикации финального события). Дальше: T6.2.3 (композитор/микро-подбор), T6.2.5 (DNS-щит), T6.2.6 (паспорт), T6.2.9 (UI), релиз 0.5.0.

- **T6.2.3 (ядро) принят (94489e2, 1188 тестов):** common::recipe::StrategyRecipe, core::strategy::{compose_recipe, compose_candidates} (дедуп/конфликты/лимиты 32 фильтров/32 фрагментов, v6→any, fallback на seed), микро-подбор в оркестраторе (рецепт из истории → композиции → seed; pass-гейт + score_v2 + бюджет 20 с), history_version=3 (best_fragments/best_recipe/best_recipe_id/bad_fragments; миграция 2→3 сохраняет best/bad), strategy_fragments/preview/recompose, DpiEngine::register_profile. Осталось: IPC/UI композитора (T6.2.3b/T6.2.9 — set_fragments + egister_profile в CoreDpiEngine, strategy.fragments/preview/recompose IPC, UI состав/предпросмотр), T6.2.5 DNS-щит, T6.2.6 паспорт, T6.2.4 IPv6, T6.2.7/8 (applist на 2.0.0 недоступен, QoS No-Go), T6.2.9 Центр диагностики, QA 0.5.0; M8 Android/iOS.

- **T6.2.3b принят (1201 тест):** композитор подключён к daemon/IPC/CLI/UI — загрузка фрагментов + set_fragments (реальный ValidationContext/fallback), CoreDpiEngine::register_profile, strategy.fragments/preview/recompose (общий pick_job/прогресс), get_state.strategy_composition, ctl strategy fragments|preview|recompose, UI блок стратегии с составом и модалкой-конструктором («Собрать стратегию», предпросмотр/пересборка); исправлен сценарий при активной композиции (подбор при непокрытых сервисах). Дальше: T6.2.5 DNS-щит, T6.2.6 паспорт, T6.2.4 IPv6, T6.2.9 Центр диагностики/Telegram Smart, QA 0.5.0; M8 Android/iOS.

- **T6.2.5 принят (1252 теста):** DNS-щит на rustls — локальный резолвер (UDP+TCP 127.0.0.1, cache TTL 30..3600/LRU 4096, CNAME/EDNS/TC, A/AAAA, AAAA-политика prefer_ipv4_domains), DoH google/cloudflare + fallback система/SERVFAIL, poison-check; daemon: Config.dns_guard, dns.status/enable/disable/flush/poison_check/benchmark (sensitive, тема dns, get_state.dns_guard), NetGuard DNS 127.0.0.1 через pply_interface_dns, un/dns-shield.json, откат при ошибке/disable/shutdown/краш-старте, watchdog ≤5 с + fail-open (3 падения/10 мин), период poison-check 10 мин; CLI ctl dns ...; UI блок DNS (вкл/выкл/подмена/кэш). Не проверено вживую: реальный netsh/порт 53/DoH в сети. Дальше: T6.2.6 паспорт, T6.2.4 IPv6-политика, T6.2.9 Центр диагностики/Telegram Smart, QA 0.5.0; M8.

- **T6.2.6 принят (1285 тестов):** интернет-паспорт — классификация целей (каталог + свои сайты) через diagnose L0–L8 → 15 BlockerClass/вердикты, fast ≤8 целей/45 с, full ≤115 с, сводка/рекомендации; кэш passport/<network_id>.json (3 отчёта, атомарно, битый→None); IPC passport.scan/get/export/invalidate (job perehod-passport, passport.progress/result/error, тема passport, get_state.passport_job), CLI ctl passport scan/show/export, UI секция «Паспорт сети» в Диагностике (сводка, таблица, рекомендации, экспорт txt/json). Не проверено вживую: реальный скан и клики UI. Дальше: T6.2.4 IPv6-политика, T6.2.9 Центр диагностики/Telegram Smart, QA 0.5.0; M8.

- **T8.0.3a принят (каркас Android):** mobile/android/** (Gradle 8.9/AGP 8.7.3/Kotlin 2.0.21/Compose Material3, compileSdk 35, minSdk 26, 4 экрана ru, EncryptedSharedPreferences, JNI C-shim UTF-8↔UTF-16 к C ABI mobile-core, PerehodVpnService + LibboxRuntime/PlatformInterface (libbox v1.14.11), per-app split, fail-open, уведомления) + .github/workflows/android-build.yml (jobs: mobile-core-test, mobile-core-android 3 ABI, libbox-build v1.14.11, libbox-aar, android-apk upload). Локально проверены только C-shim (fake-JNI), bash -n, XML/YAML; Gradle/NDK/Go/libbox/APK не собирались (нет тулчейна) — проверка в CI/устройстве.

- **T6.2.4 принят (1306 тестов):** IPv6-политика uto|system|prefer_ipv4 (через AAAA-политику DNS-щита), детект рабочего IPv6 в NetworkProfile.capabilities.ipv6_working, 2 экспериментальных v6-фрагмента (youtube-ipv6-tls-fake, general-ipv6-tls-fake) с гейтом по рабочему IPv6 (всего 32 фрагмента), IPC ipv6.status/set_policy, get_state.ipv6, CLI ctl ipv6 status|policy, UI статус/переключатель. Устранён deadlock: op_custom_sites_*/op_set_service/op_scenarios_apply больше не берут core синхронно (	ry_sync_ipv6_policy). V6-обход e2e не проверен — в сети владельца IPv6 сломан. Осталось M6.2: T6.2.7/T6.2.8 (applist недоступен на пине 2.0.0, QoS No-Go — осознанные ограничения), T6.2.9 (Центр диагностики UI + Telegram Smart), T6.2.10 QA/релиз 0.5.0; M8 Android (T8.0.3a готов) / iOS.

- **T6.2.9 принят (1330 тестов):** Telegram Smart (health CF-фронтов kws*.pclead.co.uk через curl/TCP 443, кэш 120 с 	elegram_health.json, TelegramSmartStatus/проблемы/подсказки/can_open_link, свой CF-домен: валидация, запись config.json с бэкапом и перезапуск моста с сохранением secret; IPC 	elegram.smart_status/health_check/set_cf_domain; UI карточка/секция «Дополнительно»); Центр диагностики UI (верхняя строка «Проверить всё»/«Собрать отчёт»/«Обновить», «Почему не работает?» сервис/свой сайт/URL/Telegram с diagnose L0–L8, вердиктом/действиями/деталями/«Скопировать для поддержки»/«Показать в отчёте», техблоки движки/NetGuard/пробы/журнал/инциденты/обновления M7). Не проверено вживую: TLS/HTTP probe CF, перезапуск моста с новым доменом, клики UI. Осталось M6.2: T6.2.7/T6.2.8 (applist на 2.0.0 недоступен — обновление пина отдельное решение; QoS S5 No-Go) и **T6.2.10 QA + релиз 0.5.0**; M8 Android (T8.0.3a готов, CI/устройство) / iOS.

- **Релиз 0.5.0 (M6.2) (02.01.2027):** 1330 тестов; zip dist\perehod-0.5.0-win64.zip (11720617 Б, SHA-256 3AABFE4E7FA531E96D3C58030A3464D7282908F1F650119403151E10A38A6B12); установлен поверх 0.4.1, служба Running, general-mixed (score_v2 0.480), Telegram-мост; live-check: ctl ipv6 status → IPv6 сломан (Teredo/global), политика auto→prefer_ipv4; ctl strategy fragments → 32; ctl dns status → off, кэш 0; ctl passport scan --fast → отчёт (сеть Ethernet 2, профиль np-fe9cb927, заметка про отсутствие VPN-подписки). В M6.2 вошли: компилятор/валидатор v2, 32 фрагмента, конструктор стратегий+микроподбор/history v3, композитор IPC/CLI/UI, DNS-щит на rustls (локальный резолвер/кэш/AAAA/poison/NetGuard/watchdog/UI), интернет-паспорт (fast/full, кэш, CLI/UI), IPv6-политика/детект/prefer_ipv4, Telegram Smart (CF-health, свой домен, статусы/подсказки, UI), Центр диагностики UI. Осознанные ограничения: applist (T6.2.7) не работает на пине winws2 2.0.0 (нужно обновление до Flowseal main v1.0.9 — отдельное решение), QoS/игры (T6.2.8) No-Go по S5. Не проверено вживую: реальный DNS-щит (netsh/порт 53), реальные CF-probe/перезапуск моста с новым доменом, клики UI на DISPLAY2, v6-обход (нет v6-сети), Android APK (CI). Дальше: M8 Android CI/устройство (0.8.0) и iOS (0.9.0) по MOBILE_PLAN; M6.3 (WARP) / M7 (обновления) по M6_VISION.

- **M8 Android CI зелёный (02.01.2027):** ветка mobile/android-ci влита в main (ff, коммиты f5d8b35 и др.): GitHub Actions run 53213350147 — 9/9 jobs success (mobile-core host+3 ABI, libbox.aar 3 ABI+merge, JVM-тесты, assembleDebug). APK debug universal: %LOCALAPPDATA%\Temp\perehod-diag\m8-android\apk-final\perehod-android-0.8.0-dev-debug.apk (106 276 269 Б, SHA-256 68cdd76f78ec44e7de738039d6a2bef3650e16e5061c48b93db644c22ae083e2). live-VPN на устройстве не проверен (нет устройства). **T8.1.1 (iOS-каркас+CI) закоммичен:** mobile/ios/** + .github/workflows/ios-build.yml (SwiftUI, Keychain, mobile-core C ABI, PacketTunnelProvider+libbox v1.14.11, XcodeGen, entitlements, README/чек-лист владельцу); компиляция Swift/libbox — только в CI/на Mac. Дальше: T8.0.5 (APK на устройство/релиз 0.8.0), iOS CI/0.9.0; T6.2.7 applist (обновление пина winws2 до main v1.0.9), T6.2.8 QoS No-Go; M6.3 WARP (usque), M7/1.0.
