# Perehod — итоговая оценка результатов (M0–M3)

Дата: 2026-12-28. Режим: автономный (интернет недоступен; реальные загрузки движков, подписка владельца, Telegram
Desktop и сети Билайн/Ростелеком/ТИС Диалог не проверялись — вынесены в `docs/manual-smoke.md`).

## 1. Что сделано

| Этап | Содержание | Статус |
|---|---|---|
| M0 | Планирование, очистка OpenCode, репозиторий, 9 скиллов, скелет Cargo workspace, `scripts/check.ps1`, спайки A (zapret 2.0.0), B (INCY/crypt1/sing-box 1.14.11), C (tg-ws-proxy 1.12.0), 8 seed-профилей, `docs/architecture.md`, `formats.md`, `testing.md`, `THIRD_PARTY.md`, `assets/seed/engines.json` (4 движка, включая wintun 0.14.1) | Готово |
| M1 | `common` (модели/IPC/redaction), `core` (компилятор+валидатор winws2 с golden argv, orchestrator/scoring/policy/health, пробы HTTP/YouTube/Discord/STUN/TCP/DNS), `win` (Job Object, named pipe ACL, DPAPI, NetGuard, user-session launch, Toolhelp32), `engines` (установщик SHA-256 + безопасный zip + post-install zapret, DPI-адаптер), `daemon` (служба Windows + `--console`, IPC, конфиг/логи/report, `--install-engines`), `ui` (egui+tray), `ctl` (CLI), `scripts/install.ps1`/`uninstall.ps1`, `docs/manual-smoke.md` | Код готов; ручная приёмка за владельцем |
| M2 | `core::subscription` (crypt1 AES-256-GCM, парсеры VLESS/VMess/Trojan/SS/Hysteria2/SOCKS/HTTP/WG, WG `.conf`, Xray-outbounds, sing-box config с TUN/DoH/selector/WG endpoint, curl.exe-загрузчик), `win::secrets` (DPAPI SecretStore), `engines::proxy` (`sing-box check`+запуск), `daemon::proxy_runtime` (подписка в DPAPI, метаданные в config/state, hybrid-маршрутизация, fallback DPI→VPN, health-пробы VPN 45 с, откат Failed+Direct), `engines::telegram` + `daemon::telegram_runtime` (portable-данные, копия exe в LocalAppData, постоянный secret, watchdog backoff, CIDR-фолбэк), IPC `proxy.*`/`telegram.*`, UI Telegram + подписка | Код готов; ручная приёмка за владельцем |
| M3 | Каталог 19 сервисов (12 выключенных по умолчанию), QUIC-политика (`apply_quic_policy`, `block_udp443` → `drop`), автопауза античитов (vgc/FACEIT/ESEA, Toolhelp32), `engines::feed` (Ed25519 через ring, A/B-слоты, откат, установка движков из feed), CLI `--apply-feed/--rollback-feed/--install-feed-engines`, `scripts/build-release.ps1`, `docs/INSTALL.md`, `README.md`, обновлённая документация | Код готов; часть возможностей — задел (см. §4) |

## 2. Автотесты и гейты (финальный прогон)

`powershell -ExecutionPolicy Bypass -File scripts\check.ps1` → `ALL CHECKS PASSED` (fmt, clippy `-D warnings`,
`cargo test --workspace`).

| Крат | Тестов | Покрытие ключевого |
|---|---:|---|
| `perehod-common` | 63 | модели, serde round-trip, seed-файлы (8 профилей, engines.json, services.json = seed_services()), IPC-конверт, redaction, 19 seed-сервисов |
| `perehod-core` | 142 | golden argv 8 профилей (51/24/6/15/22/11/17/3 = unit 65 + golden 3 + validate 15 + compiler 6 + orchestrator 22 + probes 11 + subscription 17 + quic_policy 3) |
| `perehod-win` | 62 | DPAPI round-trip, SecretStore (формат PRHD, повреждённые записи), Job Object kill tree, pipe ACL/фрейминг, NetGuard-парсеры, session, mutex, Toolhelp32 |
| `perehod-engines` | 42 | установщик (SHA-256, zip-slip, лимиты, post-install zapret), DPI-адаптер, proxy-адаптер (`check`, stop timeout), telegram-адаптер (5), feed Ed25519/A/B/rollback (6) |
| `perehod-daemon` | 56 | 46 unit (config/store, logging+redaction, report zip без секретов, runtime, proxy_runtime, telegram_runtime, feed_cli, anticheat) + console_smoke 2 (реальный процесс `--console` + IPC) + ipc_pipeline 5 + proxy_pipeline 3 |
| `perehod-ctl` | 17 | 15 unit (разбор команд/форматирование/ошибки) + 2 интеграционных против PipeServer |
| `perehod-ui` | 35 | 28 unit (view_model, model, tray, cli) + 7 интеграционных IPC-клиента (реконнект, команды, классификация подписки) |
| **Итого** | **417** | 0 failed, 0 ignored |

Внешние проверки, выполненные локально:
- `crypt1`: KDF/fingerprint `b6bf7084…c08c`, официальный вектор `incy-link-encoder` расшифрован и повторно
  зашифрован бит-в-бит.
- Сгенерированный конфиг sing-box (VLESS Reality + Hysteria2 + WireGuard endpoint + TUN + DoH + selector)
  прошёл `sing-box.exe 1.14.11 check` (тест `singbox_config_passes_singbox_check_when_available` с
  `PEREHOD_SINGBOX_EXE`).
- Реальные zip zapret/sing-box/wintun имеют ровно один корень, совпадающий с `archive_root` в `engines.json`.
- Скрипты `install.ps1`, `uninstall.ps1`, `build-release.ps1`, `check.ps1` прошли разбор AST PowerShell (0 ошибок);
  `install.ps1`/`uninstall.ps1` не запускались (нет прав администратора/сети).
- `cargo build --release --offline` — успешно (1m57s): `target\release\perehod-{daemon,ui,ctl}.exe`.
- `scripts\build-release.ps1 -SkipCheck` — успешно: `dist\perehod-0.1.0-win64.zip` (10 697 488 байт, 19 записей:
  bin/3 exe, assets/seed с 8 профилями + services.json + engines.json, scripts/2, docs/2, README.md);
  `install.ps1` в архиве находит бинарники в `bin\`.

## 3. Соответствие критериям приёмки PLAN §10

- **M0:** гейты зелёные; спайки с конкретикой (имена файлов/аргументы/хэши/лицензии) — да.
- **M1:** (1) гейты — да; (2) kill winws2 → ≤2 с деградация → рестарт/Direct — логика покрыта тестами
  orchestrator (22) и proxy/health тестами, реальный замер — ручной смоук; (3) kill службы/стоп → Direct, Job
  Object kill-on-close — тесты win + ручной смоук; (4) контрольные пробы/авто-откат при красном контроле — тесты
  orchestrator; (5) сети Билайн/Ростелеком/ТИС Диалог — ручной смоук (не выполнялся, нет сети/доступа);
  (6) никаких `.bat` — компилятор argv + golden-тесты.
- **M2:** VPN-фолбэк, гибридные правила TUN, откат при падении sing-box, Telegram-мост (запуск в user-сессии,
  постоянный secret, watchdog, CIDR-фолбэк), отсутствие секретов в логах/отчётах/конфигах — покрыто
  автотестами; реальная подписка/TUN/wintun/Telegram Desktop — ручной смоук `docs/manual-smoke.md` §3–4.
- **M3:** каталог сервисов, QUIC-политика, античиты-пауза, подписанный feed с A/B-слотами и откатом, установщик и
  релизная сборка — покрыто автотестами; «всё заблокированное» общими списками (Re:filter/geosite) и сетевое
  обновление — не подключены в автономном режиме (см. §4).

## 4. Ограничения и задел (осознанно не сделано в автономном режиме)

1. **Реальные сетевые проверки** (загрузка движков, подписка INCY, Telegram Desktop, TUN+WinDivert, сети
   Билайн/Ростелеком/ТИС Диалог) — требуют интернета и участия владельца; сценарии описаны в
   `docs/manual-smoke.md`.
2. **Re:filter/geosite** — списки не скачивались; каталог сервисов и hostlist-профили Flowseal работают,
   место под общие списки (`data/lists/`) и feed-обновления подготовлено.
3. **Сетевой updater по URL** — механика feed (Ed25519, A/B-слоты, откат, установка движков из feed) готова;
   URL/расписание и `updates.*` через сеть не подключены (`updates.*` честно возвращает `NotAvailable`).
   `FEED_PUBLIC_KEY_HEX` — демо-ключ (тестовый seed), владелец должен заменить его своим публичным ключом.
4. **IPv6-политика и LAN-прокси** — mixed-inbound слушает только `127.0.0.1:2080`; IPv6-фильтры не выделены в
   схему профиля.
5. **Визуальная приёмка UI** (окно, трей, сворачивание, DPI-масштаб) — не выполнялась (GUI не запускался в
   автономном прогоне); сборка `cargo build --release` проверена, логика покрыта тестами view-model/IPC.

## 5. Вердикт

Кодовая часть M0–M3 завершена: 417 автотестов зелёные, `scripts\check.ps1` зелёный, бинарники собираются
(debug/release), установка/удаление/сборка релиза автоматизированы. Проект готов к ручной приёмке владельцем по
`docs/manual-smoke.md` (реальные движки, сети, ключ INCY, Telegram) и к замене демо-ключа feed перед реальным
выпуском обновлений.

## 6. M4 — доводка на живой сети владельца (2026-12-28)

| Критерий DoD | Результат |
|---|---|
| D1 YouTube/Discord через DPI | **Выполнено**: подбор выбирает `general-simple-fake`; YouTube 200, `youtube_video` Ok 25–36 Мбит/с; Discord gateway 200, CDN достижим, STUN Ok; контрольные 200; браузер/клиент — за владельцем (ручное подтверждение) |
| D2 Быстрый/прерываемый подбор | **Выполнено**: 8.4–8.5 с (best из истории первым, ранний останов, 2 прогона); `cancel` 16 мс IPC, откат ~1 с; `mode off` во время/вне подбора; все стратегии за один подбор не помечаются bad; Unknown не штрафует |
| D3 Health/сон/авто-старт без флапов | **Выполнено**: cooldown 300 с, дедуп тостов, сон >90 с — одна немедленная перевалидация, авто-применение best при старте службы (~9 с), `kill winws2` → Direct + восстановление 23.7 с; юнит-тесты с управляемым временем |
| D4 Telegram-мост | **Выполнено (код+live)**: Running в пользовательской сессии (SessionId 1), порт 1443, link/status/disconnect/connect, ссылка стабильна, shutdown отключает мост, осиротевшие процессы чистятся, ошибки понятные; CF-прокси `*.co.uk` проходит через DPI (`list-general-user.txt`); текст/медиа в Telegram Desktop — ждёт проверки владельцем |
| D5 UI | **Выполнено**: 1 экземпляр (2-й запуск <100 мс показывает окно), «by Lirege» в заголовке/сайдбаре/About/README/`--version`, 5 экранов, прогресс-бар+«Отменить подбор», тёмная тема, кириллица, RAM UI ~74.5 МБ WS / 77.4 private (glow); визуальная проверка владельцем — опционально |
| D6 VPN без ключа | **Выполнено**: онбординг/маска в UI, без ключа DPI/Direct работают, фикстурные тесты/`sing-box check`; live с ключом INCY — опционально владельцу |
| D7 Установка/обновление | **Выполнено**: `install.ps1` поверх работающей службы и **из распакованного zip** (exit 0), старые UI/служба останавливаются, ACL `bin\` для Users, `list-general-user.txt` дополняется; `uninstall.ps1` обновлён (реальный запуск удаления не выполнялся); zip 8.06 МБ, 31 запись |
| D8 Секреты | **Выполнено**: DPAPI+ACL, `report` zip (4 файла) без секретов/`TgWsProxy_data`/`proxy.log`, логи службы/UI без `tg://`/секретов; скан репозитория — без секретов (фикстуры в тестах) |
| D9 Гейты | **Выполнено**: `scripts\check.ps1` → ALL CHECKS PASSED; 498 тестов, 0 failed; clippy `-D warnings`; fmt |
| D10 Fail-open/надёжность | **Выполнено**: `mode off`/kill winws2/kill службы — Direct работает; Job Object убивает winws2; shutdown отключает Telegram; NetGuard снапшот до старта; хвосты winws2/Telegram чистятся; битые config/state/seed — тесты; логи с redaction/ротацией |
| D11 Документация/память | **Выполнено**: README (by Lirege, M4), docs/{architecture,formats,INSTALL,manual-smoke,testing}.md обновлены; STATE/DECISIONS/BACKLOG/EVALUATION; коммиты `M4: …` |

Осталось на ручную проверку владельцем (не блокирует готовность): YouTube-видео/Discord (текст+голос) в браузере/клиенте,
Telegram Desktop (подтвердить прокси, отправить текст/медиа), опционально ключ INCY и другие сети (Билайн/Ростелеком/
ТИС Диалог). Версия 0.1.0; P3-фичи (ручной выбор стратегии и т.п.) — опциональный задел в BACKLOG.

**Вердикт M4:** приложение приведено в рабочее, быстрое и удобное состояние для сети владельца: 498 тестов зелёные,
release zip пересобран и проверен установкой из него, DPI/авто-режим/Telegram/UI/установка работают; критические
баги (YouTube-проба, долгий подбор, флапы health, Telegram в SYSTEM-профиле и осиротевшие процессы, CF-прокси `.co.uk`,
single-instance, ACL `bin\`) устранены.

## 7. M5 — Telegram, единый exe, автозапуск, свои сайты, темы, UX/QA (2026-12-28)

| Критерий DoD | Результат |
|---|---|
| D1 Telegram реально работает | **Выполнено**: мост автозапускается (`enabled=true`, `pool_size=0`); синтетический MTProto-клиент (CF WS + H2 медиа) и реальный Telegram Desktop 7.5.4 portable (вход владельца) подключены через мост+DPI: `stats: total=9 active=5 cf=8`, UI «Telegram подключён · активных соединений · через Cloudflare» + статистика; уведомление «не подключался» жёлтым до первого клиента; отправка текста/медиа в UI Telegram — за владельцем (в его сессии клиент уже синхронизировал данные через мост, 8+ МБ) |
| D2 Один exe | **Выполнено**: `crates/perehod` (GUI-subsystem): UI, `--tray`, `--service`, `daemon`, `ctl` + сокращения, `service`, `autostart`; в `bin\` zip и `C:\ProgramData\Perehod\bin\` только `perehod.exe`; `sc qc` → `"…\perehod.exe" --service`; старые exe удалены установщиком; `daemon --version`, `ctl hello`, `--help` проверены |
| D3 Автозапуск по умолчанию | **Выполнено**: `HKCU Run\Perehod` = `"C:\ProgramData\Perehod\bin\perehod.exe" --tray`; `--tray` — 1 процесс UI, окно скрыто; повторный запуск показывает окно (single-instance); тумблер в настройках выкл/вкл меняет реестр; после рестарта службы и `--tray` DPI/Telegram поднимаются без команд; реальная перезагрузка ПК не выполнялась (проверено симуляцией stop/start + `--tray`) |
| D4 Свои сайты и приложения | **Выполнено (без редактирования)**: добавить/выключить/включить/проверить/удалить; `custom-sites.json`, sync-блок hostlist с сохранением `co.uk`; protected-домены отклоняются; пере-применение DPI; живой тест `patreon.com` (SNI-блок → доступен после добавления), тумблер и удаление работают; редактирование существующей записи не реализовано |
| D5 Темы | **Выполнено**: Тёмная/Светлая/Системная, живое применение, `ui-settings.json`, синхронизация заголовка окна; проверено на 125% масштабе (100% — не проверялось); контраст светлой темы визуально читаем |
| D6 Все видимые элементы работают | **Выполнено**: QUIC-сегмент реально меняет `quic_policy` (+пере-применение, `--lua-desync=drop`), автозапуск — реальный тумблер реестра, «Остановить/Перезапустить/Запустить службу…» работают через `ShellExecuteW("runas")`, «Выйти из приложения» поясняет фоновую службу, VPN-маршрут и контрольный тумблер disabled с подсказками; тосты (исправлен баг M5-BUG-01), «Остановить обход» с подтверждением (fail-open проверен) |
| D7 UX/UI | **Выполнено**: без техножаргона на основных экранах; состояния загрузки/ошибки/пустого списка; подтверждения; тосты с автоскрытием/очисткой; карточка «Служба недоступна» с «Повторить подключение»/«Запустить службу…»; адаптивный сайдбар <900 pt (в коде, вживую не проверялся); Esc, AccessKit-имена/роли и фокус-обводка (в коде; скринридер не проверялся) |
| D8 Telegram UX | **Выполнено**: статус моста, подключить/отключить, «Показать ссылку» (ссылка только по кнопке), «Скопировать ссылку» (toast), «Открыть в Telegram» с проверкой обработчика/поиском exe/тостом при ошибке, индикатор клиента по безопасной статистике, пошаговая инструкция; ручной ввод параметров прокси в UI не добавлялся (ссылка/копирование) |
| D9 QA | **Выполнено**: `docs/qa/M5-REPORT.md` (78 строк кейсов A–H: 38 PASS, 17 PASS с замечанием, 22 NOT RUN, 1 BLOCKED; P0 29/33: 4 NOT RUN — трей-меню, полная reboot-симуляция, перезагрузка, kill winws2), `docs/qa/M5-BUGS.md` (M5-BUG-01…09); исправлены баги тостов, «Выкл»→«Авто», заголовка окна; невыполненные вживую кейсы явно помечены (трей-меню, UAC-отмена, смена темы Windows, uninstall, 100% масштаб) |
| D10 Гейты и релиз | **Выполнено**: `scripts\check.ps1` → ALL CHECKS PASSED (595 тестов, 0 failed); версия 0.2.0; `dist\perehod-0.2.0-win64.zip` (7.79 МБ, 29 записей); установка из zip поверх 0.1.0 (один exe, служба, Run, хеш совпал) проверена; `uninstall.ps1` вживую не запускался |
| D11 Секреты | **Выполнено**: в логах/UI нет секретов; `export_report` редактирует `Secret: ••••`, `tg://proxy?••••`; `proxy.log`/`TgWsProxy_data` как файлы в отчёт не входят (в `daemon.log` остаётся только текстовая строка пути `Log file: …\TgWsProxy_data\proxy.log`); `ui-settings.json` без секретов |
| D12 Документация и память | **Выполнено**: обновлены README, `docs/{INSTALL,manual-smoke,architecture,testing,formats}.md`, `docs/qa/M5-*`, `.director/{STATE,DECISIONS,BACKLOG,EVALUATION}.md`; коммиты `M5: …`; пуш выполнен в https://github.com/Lirege/perehod (публичный, ветка main, релиз v0.2.0 с zip) |

**Вердикт M5:** приложение в состоянии 0.2.0: один `perehod.exe`, автозапуск в трей, живой Telegram-обход
(CF WS + H2 медиа через мост и DPI), свои сайты/приложения, темы, рабочий QUIC, управление службой из UI, fail-open;
критические баги, найденные живым прогоном (невидимые тосты, «Выкл»→«Авто» без движка, тёмный заголовок в светлой теме),
исправлены и покрыты тестами. Открытые мелочи (подсказка NetGuard, редактирование своих записей, трей-меню/UAC-отмена
вживую) — в BACKLOG (T5.10), готовность не блокируют. Репозиторий опубликован: https://github.com/Lirege/perehod (публичный), релиз v0.2.0.
## 8. M5.1 (0.2.1) — устойчивость автоподбора YouTube/Discord (2026-12-29)

| Критерий | Результат |
|---|---|
| YouTube и Discord одновременно | **Выполнено**: профиль `general-mixed` (list-google правило от fake-tls-auto + общее правило от alt3) проходит youtube web/video (~36 Мбит/с), discord gateway/cdn/voice, twitch; полный подбор выбирает его (score 0.927) |
| Нет «отравления» истории | **Выполнено**: пометки «плохая» фиксируются только при успешном выборе; при неуспехе streak откатываются; пустой eligible → авто-сброс bad; health не штрафует стратегию при недоступном Direct; тесты + живая симуляция (все 9 bad → самолечение) |
| Автоподъём обхода при старте службы | **Выполнено**: `auto_start_on_boot`: best из истории или полный подбор; провал best → автоматический полный подбор; живой прогон: best=general-mixed ~10 с, без best/с отравленной историей — 37.6 с до DPI |
| Гейты и релиз | **Выполнено**: `scripts\check.ps1` → ALL CHECKS PASSED, 597 тестов; `dist\perehod-0.2.1-win64.zip`; установка из zip (хеш совпал); GitHub release v0.2.1 |

**Вердикт M5.1:** постоянные ошибки подбора YouTube/Discord устранены: добавлен совместный профиль `general-mixed`,
история стратегий стала самовосстанавливающейся, а служба сама запускает полный подбор при старте/провале лучшей
стратегии. Проверено на живой сети владельца; ручные проверки (VPN по подписке INCY, другие сети) — за владельцем.