# Perehod — STATE (Директор)

Обновлено: 2026-12-28

## Этап
M0 — завершён. M1 (код) завершён (T1.1–T1.8). M2 (код) завершён (T2.1–T2.4). M3 — код завершён (T3.1–T3.3, часть
возможностей отложена из-за отсутствия сети: Re:filter/geosite, сетевой updater, LAN-прокси, IPv6-политика).
Ручные проверки M1–M3 — за владельцем (`docs/manual-smoke.md`); итоговая оценка — `.director/EVALUATION.md`.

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
