# Perehod — автономный план доводки до 100% (M4)

Составлен: 2026-12-28, Главный планировщик (режим persistent). Единственный файл, который меняет планировщик, —
этот. План — рабочий документ Директора на многочасовую автономную сессию; по нему Директор пишет брифы,
запускает исполнителей, принимает работу, коммитит и ведёт `.director/*`.

---

## 1. Видение и Definition of Done (DoD)

**Видение.** Perehod — «включил и забыл» для владельца и друзей: нативное лёгкое окно (by Lirege), один
экземпляр, понятный русский интерфейс; обход DPI (winws2) реально открывает YouTube и Discord на сети владельца
и подбирается за десятки секунд с возможностью отмены; Telegram-мост стартует из службы в сессии пользователя
и работает; VPN-фолбэк по подписке INCY либо честно не активен (без ключа), либо прозрачно настраивается; при
любом сбое интернет остаётся напрямую (fail-open); секреты — только в DPAPI; установка/обновление — двойной клик.

**DoD «100% рабочее, быстрое, красивое, удобное» (измеримые критерии):**

| # | Критерий | Метрика / проверка |
|---|---|---|
| D1 | YouTube и Discord реально открываются через DPI на машине владельца | `perehod-ctl pick` выбирает `general-simple-fake`; через активный winws2: YouTube watch 200, InnerTube-видео Range 206 ≥ 2 Мбит/с, Discord gateway 200 JSON, Discord CDN 200, STUN OK; контрольные (opencode/github/yandex/gosuslugi/steam) 200; браузер/клиент владельца — подтверждение YouTube-видео и Discord (текст+голос) |
| D2 | Подбор быстрый и прерываемый | успешный подбор ≤ 30 с (цель ≤ 20 с), полный неуспешный ≤ 90 с (цель ≤ 60 с), отмена `cancel_pick`/`SetMode(off)` ≤ 3 с, UI не блокируется; все 8 стратегий НЕ помечаются «плохими» за один подбор; при `Unknown` пробы стратегия не штрафуется |
| D3 | Авто-режим и health не флапают | `health` 45 с, видео каждый 3-й цикл; 2 провала подряд до смены; cooldown переподбора; при смене сети/сне — останов, Direct, перевалидация; логи/тосты без спама |
| D4 | Telegram-мост стартует и работает | `TgWsProxy_windows.exe` запущен из службы в пользовательской сессии (SessionId > 0), порт 1443 слушается, `telegram.connect/status/link/disconnect` работают, ссылка постоянна после `Restart-Service perehod-daemon`, текст/медиа в Telegram Desktop (проверка владельца), watchdog/backoff, понятные русские ошибки, в логах/отчётах нет `secret`/`tg://proxy` |
| D5 | UI без дублей, понятный, с прогрессом | ровно один процесс `perehod-ui.exe` (второй запуск поднимает окно первого); заголовок/About/трей «by Lirege»; экраны Статус/Сервисы/Telegram/Диагностика/Настройки; прогресс подбора (кандидат N/M, проба, отмена); «Служба не запущена» с понятным действием; старт UI ≤ 1 с, RAM службы+UI ≤ 80 МБ; кириллица без кракозябр; скриншоты владельцу |
| D6 | VPN-фолбэк безопасен без ключа и готов к ключу | онбординг подписки в UI; без ключа DPI/Direct работают, `proxy`-маршруты → Failed+Direct; импорт/refresh/remove покрыты фикстурами; `sing-box check` на фикстурном конфиге; подсказка «вставьте ключ INCY»; секреты не утекают |
| D7 | Установка/обновление с двойного клика | `install.cmd` поверх старой версии: закрывает старые UI, останавливает службу, заменяет exe, ставит/запускает службу, открывает ОДИН UI; `uninstall.cmd` чистит службу/процессы; офлайн-сборка `cargo build --release --offline`; `dist\perehod-<ver>-win64.zip` пересобран и проверен по составу и установкой |
| D8 | Секреты защищены | `secrets\*.bin` только DPAPI+ACL; в `git`, логах, `export_report`, UI-масках, отчётах, чате нет ключа INCY, uuid/паролей, `secret`/`tg://proxy`, `incy://crypt1/…`; автотест redaction + ручной скан |
| D9 | Гейты и автотесты зелёные | `scripts\check.ps1` → ALL CHECKS PASSED (fmt, clippy -D warnings, test --workspace; ~420+ тестов), без `todo!`/заглушек/отключённых тестов |
| D10 | Надёжность/fail-open | kill winws2 → ≤ 5 с деградация → рестарт/следующий/Direct; kill/stop службы → winws2 умирает по Job Object, NetGuard чистит timestamps/WinDivert; битый config/seed → дефолты+notice; интернет напрямую не пропадает ни в одном сценарии; отчёт/логи с ротацией |
| D11 | Документация и память | `README.md` (by Lirege), `docs/{architecture,formats,INSTALL,manual-smoke,THIRD_PARTY}.md` актуальны; `.director/{STATE,DECISIONS,BACKLOG}.md` обновлены; все принятые задачи закоммичены атомарными коммитами `M4: …` |

---

## 2. Соответствие мастер-промту и скиллам (как ведётся работа)

Прочитаны: `.director/MASTER.md`, `AGENTS.md`, `.opencode/skills/{perehod-context,dir-brief,dir-accept,dir-memory,
exec-rust,exec-probes,exec-engines,exec-win-core,exec-ui}/SKILL.md`.

Что из них заложено в план и обязательно к исполнению:

- **MASTER.md**: Директор планирует, пишет самодостаточные брифы, запускает субагентов `general` в фоне, сам
  проверяет `git diff` и запускает гейты, выносит вердикт «Принято / На доработку», коммитит (только относящееся
  к задаче), ведёт `.director/*`, отвечает владельцу. Исполнитель не коммитит, не трогает `.director/`,
  `.opencode/skills/*`, `AGENTS.md`. Исключение текущей сессии (согласовано заданием): Директор лично ведёт
  `crates/core/src/probes/**` и тесты проб — зафиксировать в `DECISIONS.md` и `STATE.md`.
  Ручные/сетевые/админ-проверки — в `docs/manual-smoke.md`, не выдавать за проверенные без доказательств.
- **dir-brief**: каждый бриф начинается с `Ты — ИСПОЛНИТЕЛЬ проекта Perehod.` и содержит: контекст (2–4 предл.),
  «Прочитай сначала» (AGENTS.md + конкретные `exec-*` + файлы), задачу с контрактами/именами,
  «Границы» (свои файлы; не трогать; можно/нельзя зависимости — в офлайне новые крейты ЗАПРЕЩЕНЫ),
  «Проверка» (команды и ожидаемый результат), «Отчёт» (файлы, вывод команд, что проверено/нет, риски),
  «Стоп-условие» (вопрос Директору при нехватке данных/блокере). Одна задача = один результат = одна проверка.
  Для доработок — тот же исполнитель по `sessionID` с конкретными замечаниями (файл:строка).
- **dir-accept**: при приёмке Директор сам смотрит `git status`/`git diff` (только ожидаемые файлы, нет секретов,
  нет чужих кратов/`.director`), сам запускает `scripts\check.ps1`, ищет антипаттерны (`todo!()`,
  `unimplemented!()`, заглушки, `unwrap()/expect()` в проде без обоснования, `#[ignore]` без причины,
  отключённые тесты, хардкод путей вне `%ProgramData%\Perehod`/`%LocalAppData%\Perehod`, лишние зависимости),
  проверяет осмысленность тестов и честность отчёта. Вердикт: **Принято** (коммит + память),
  **На доработку** (список замечаний) или **Нужна проверка владельца** (шаги в manual-smoke, статус «код готов,
  ждёт ручной проверки»; не коммитить как «проверено в бою»).
- **dir-memory**: после каждого значимого шага Директор обновляет:
  `STATE.md` (этап/дата, «Сделано» 3–7 строк, «В работе / запущенные исполнители» — кто, что, где смотреть,
  «Следующий шаг» 1–3 пункта, «Ждём от владельца», факты окружения); `DECISIONS.md` (значимые решения: дата,
  решение, причина/альтернативы — например, переход пробы YouTube на InnerTube ANDROID_VR, версия истории сети,
  контракт прогресса подбора, политика auto на старте); `BACKLOG.md` (таблица `ID | Этап | Задача | Зависит от |
  Статус | Примечание`, новые задачи T4.1–T4.12, статусы Todo/В работе/На приёмке/Готово/Блокер).
  Секреты в память не пишутся — только «ключ сохранён в DPAPI».
- **exec-rust**: `thiserror` в библиотеках, `anyhow` в бинарях; никаких `unwrap()/expect()` в прод-коде без
  доказанного инварианта; `todo!`/заглушки запрещены; у любой сетевой операции таймаут; `tracing` без секретов;
  новые крейты только с разрешения Директора (в офлайне — только уже имеющиеся зависимости workspace);
  `cargo fmt`, `clippy --workspace --all-targets -- -D warnings`, тесты; сетевые/админ-тесты — `#[ignore]` с
  причиной или manual.
- **exec-probes**: `http` OK при статусе ≤ 499; `youtube_video` — реальный Range 2 МиБ, pass ≥ 2.0 Мбит/с,
  degraded 0.5–2.0, fail < 0.5/таймаут; `discord_gateway` + `udp_stun`; контрольные (protected) обязательны;
  красный контроль = немедленный откат; 3 прогона → в плане сокращаем осторожно (см. P1.2) с сохранением
  «моргающие не выигрывают»; 2 провала подряд → «плохая для сети» (но не за один подбор и не при `Unknown`);
  пробы без переиспользования соединений, с лимитом параллельности; mock-транспорт в тестах.
  Уточнение плана (внести в скилл после принятия): `Unknown` (проба устарела/не смогла извлечь URL) не делает
  стратегию «плохой» и не считается провалом цели; классификация `Unknown` → предупреждение в UI/лог.
- **exec-engines**: движки не модифицируем и не коммитим; версии/URL/SHA-256 — в `assets/seed/engines.json` и
  `docs/THIRD_PARTY.md`; запуск через адаптеры в Job Object (`CREATE_NO_WINDOW`, kill-on-close); готовность —
  процесс жив + признак; teardown идемпотентен; никаких raw-команд из сети/UI; подписка/секреты только DPAPI;
  лицензии рядом с движками.
- **exec-win-core**: служба — единственный владелец привилегированных действий; IPC `\\.\pipe\perehod-daemon-v1`,
  JSON-lines ≤ 1 МиБ, конверт `{v,id,kind,method,params}`, секреты обратно не отдаются; NetGuard-снапшот ДО
  включения движка, восстановление на всех выходах, «грязный старт» чистит только своё; ACL
  `%ProgramData%\Perehod\` = SYSTEM+Administrators; никаких листенеров кроме localhost; тесты без админа.
  Примечание: в скилле устаревшее имя службы `PerehodDaemon`/`--install` — фактически код/скрипты используют
  `perehod-daemon`; после стабилизации Директор поправит скилл.
- **exec-ui**: egui/eframe + tray-icon, non-admin, **single instance** (мьютекс + named event показа окна),
  русский UI, тёмная тема по умолчанию, цвета статуса (зелёный/жёлтый/серый/красный), закрытие в трей, выход
  через трей, секреты только маской, без хардкода путей, только согласованные зависимости, прогресс подбора на
  Статусе, скриншоты/описание в отчёт.
- **Загрузка внешних ассетов** (разрешена владельцем): только с проверкой лицензии, запись в `docs/THIRD_PARTY.md`
  и коммит ассета (шрифт/иконки), без бинарей движков; в приоритете обойтись встроенными ресурсами egui.
- **Безопасность**: секреты не попадают в код, доки, тесты, логи, отчёты, брифы и чат; в тестах — фикстуры.
  Никаких изменений сети машины без нужды; тестовые запуски winws2 — только в рамках live-проверки владельца.

---

## 3. Карта текущего состояния и рисков

**Уже сделано (M0–M3, коммиты до `8ef91ff`):** 7 крейтов, 417 тестов, `check.ps1` зелёный; движки zapret 2.0.0,
sing-box 1.14.11 + wintun 0.14.1, tg-ws-proxy 1.12.0; служба `perehod-daemon` установлена; seed 8 профилей;
подписка/DPAPI/sing-box-конфиг; Telegram-адаптер/рантайм; feed/установщик/релиз.

**В работе прямо сейчас (не трогать чужие файлы до приёмки):**

| Поток | Файлы | Суть | Статус |
|---|---|---|---|
| UI-агент | `crates/ui/**` (+ `Cargo.lock`/`Cargo.toml` ui) | полный редизайн egui, темы, брендинг «by Lirege», single-instance (мьютекс `Local\PerehodUi` + событие `Local\PerehodUiShow`), окно/трей | в работе; в дереве уже большие правки `app.rs` (+2281), новые `theme.rs`, `single_instance.rs` |
| Оркестратор-агент | `crates/core/src/orchestrator.rs`, `crates/core/tests/orchestrator.rs`, `crates/daemon/src/app.rs`, `crates/daemon/src/ipc_handler.rs`, `crates/daemon/tests/**` | ранний выход в подборе, cancel-token (`pick_and_enable_strategy_cancellable`), `SetMode(off)` не ждёт, NetGuard-снапшот до старта движка, короче подбор, не помечать стратегии «плохими» преждевременно | в работе (в `orchestrator.rs` уже есть cancel/ранний выход) |
| Скрипты-агент | `scripts/**`, `install.cmd`, `uninstall.cmd` | остановка старых UI/службы при обновлении, корректные install/uninstall | в работе (в дереве пока без изменений) |
| Telegram-агент | `crates/win/src/session.rs`, `crates/daemon/src/telegram_runtime.rs`, `crates/engines/src/telegram.rs`, `crates/common/src/error.rs`, `crates/daemon/tests/proxy_pipeline.rs`, `crates/win/src/{lib.rs,Cargo.toml}` | `active_user_profile_dir()` (WTSQueryUserToken+GetUserProfileDirectoryW), `TelegramRuntime::for_runtime(...)`, понятные ошибки, предпроверка движка без создания секрета | **ЗАВЕРШЁН**, ждёт приёмки/коммита; осталась 1 строка в `daemon/src/app.rs`: `TelegramRuntime::for_runtime(&paths, config.telegram.port, !options.console)` — вносит Директор ПОСЛЕ оркестратор-агента |
| Директор | `crates/core/src/probes/**`, тесты проб; `crates/core/examples/probe_debug.rs` (untracked) | проба `youtube_video` → InnerTube `youtubei/v1/player` (клиент ANDROID_VR) даёт прямые URL `formats[].url`; HTML watch-страница даёт только `signatureCipher` без `sig` → 403. Вручную: Range 206, 2 МиБ за ~0.57 с через `general-simple-fake` | в работе |

**Живые данные владельца (учитывать):**
- Windows 10/11 x64; служба `perehod-daemon` в `C:\ProgramData\Perehod\bin` (ACL SYSTEM+Admins); движки стоят;
  домашняя сеть: шлюз 192.168.0.1, DNS 192.168.0.1 (в `state.json` fingerprint
  `route:0.0.0.0/0 via 192.168.0.1 (if 13, metric 0)|dns:192.168.0.1`).
- Провайдер: напрямую YouTube и Discord API недоступны (таймауты), GitHub/Яндекс/остальное работают.
- Матрица 8 профилей (свежая `matrix.txt`): **только `general-simple-fake`** дал одновременно YouTube 200 и
  Discord 200 (+ GitHub 200); `general`/`general-alt2`/`general-alt3` — только Discord; `general-alt`/
  `general-fake-tls-auto`/`general-fake-tls-auto-alt` — только YouTube; `general-simple-fake-alt` в этом прогоне
  не прошёл ни YouTube, ни Discord (только GitHub). (`general-simple-fake-alt` не считать гарантированно рабочим.)
- `state.json` «испорчен» старыми подборами: у youtube в `bad_strategies` все 8 профилей, у discord — 2
  (`general-fake-tls-auto-alt`, `general-simple-fake-alt`). Нужна миграция/сброс (P0.3), иначе автоподбор
  пропускает рабочие стратегии.
- Установленный `config.json`: mode=auto, youtube enabled, telegram.enabled=true, port 1443; подписка INCY не
  настроена. `daemon.log`: Telegram падал `process_exited: код -1` (SYSTEM-профиль) — исправлено в коде, нужна
  пересборка/переустановка и live-проверка. В `diag` последние пробы — таймауты youtube/discord, контрольные OK.
- В системе плодились 3 копии `perehod-ui.exe` (нет single-instance) — исправляется UI-агентом.
- Диагностика: `C:\Users\gents\AppData\Local\Temp\perehod-diag\` (`daemon.log` (UTF-8, в консоли PowerShell может
  выглядеть кракозябрами из-за кодовой страницы), `config.json`, `state.json`, `matrix.txt`, `tree.txt`, скрипты
  ручных прогонов). `C:\ProgramData\Perehod` из обычного shell не читается (ACL) — только elevated/через службу/IPC.
- Сборка офлайн: `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`; `cargo build --release --offline`.
  Гейты: `powershell -ExecutionPolicy Bypass -File scripts\check.ps1`.

**Узкие места:** (1) проба youtube → ложные «плохие» стратегии; (2) долгий подбор (8×3×все пробы) и блокировка
ядра/UI; (3) NetGuard-снапшот после старта; (4) Telegram в SYSTEM-профиле; (5) single-instance/UI; (6) обновление
поверх запущенных UI/службы; (7) нет ключа INCY для live-проверки VPN.

**Внешние факторы:** DPI-стратегии зависят от сети/провайдера (Билайн, Ростелеком, ТИС Диалог); InnerTube/
YouTube могут менять клиентов/требовать PO token; Flowseal может выпустить новую версию winws2 (API Lua);
tg-ws-proxy зависит от WS/CF-эндпоинтов и PyInstaller (AV/SmartScreen); UAC/антивирус/WinDivert; TUN+WinDivert
конфликт (без ключа не проверить живьём); egui 0.38/wgpu (RAM, масштаб DPI, шрифты кириллицы); офлайн-кэш крейтов
(новые зависимости недоступны); ограниченное время и асинхронность владельца для ручных проверок.

---

## 4. Фазы (P0 → P3)

Обозначения: **[Д]** — Директор; **[И:имя]** — исполнитель-субагент `general` (или follow-up существующего по
`sessionID`). Каждая задача кода = отдельный бриф по `dir-brief`, приёмка по `dir-accept`, коммит `M4: …` +
обновление памяти по `dir-memory`. Оценки времени — «активные» (без ожидания ответов владельца).

### P0 — «Реально работающий обход» (≈ 1 ч 30 мин – 1 ч 50 мин)

**Цель:** YouTube и Discord проходят через DPI на сети владельца; подбор выбирает `general-simple-fake` за
разумное время, не блокирует, не помечает всё «плохим»; NetGuard снимается до старта; Telegram-код принят и
собран; служба/UI обновлены поверх старой установки.

#### T4.1 [Д] Проба `youtube_video` через InnerTube (0:00–0:40)
- **Файлы:** `crates/core/src/probes/{youtube.rs,engine.rs,mod.rs,transport.rs}`, `crates/core/tests/probes.rs`,
  при необходимости `crates/core/src/probes/curl.rs`; `crates/core/examples/probe_debug.rs` (решить: оставить
  как dev-инструмент без хардкода путей/секретов или удалить до коммита); `docs/formats.md` §4 (описание пробы),
  `docs/research/` при желании. Не трогать `orchestrator.rs`, `daemon/**`, `ui/**` (чужие потоки).
- **Реализация:**
  1. `POST https://www.youtube.com/youtubei/v1/player` (JSON, `Content-Type: application/json`), тело:
     `{"context":{"client":{"clientName":"ANDROID_VR","clientVersion":"1.60.19","androidSdkVersion":32,"osName":"Android","osVersion":"12","hl":"en","gl":"US"}},"videoId":"dQw4w9WgXcQ","contentCheckOk":true,"racyCheckOk":true}`
     (clientVersion держать константой, обновляемой при 400/403; при необходимости `?key=` не нужен — проверить
     фактическим запросом). UA клиента ANDROID_VR, `Accept: application/json`, таймаут запроса 5–6 с.
  2. Разобрать JSON (`serde_json::Value`): `streamingData.formats[]` и `adaptiveFormats[]`. Брать только элементы
     с прямым полем `url` (строка `https://…/videoplayback?…` с параметром `sig`/валидным URL); **никогда** не
     использовать `signatureCipher`/`cipher` (там нет подписи → 403). Приоритет: `mimeType` начинается с
     `video/mp4`, затем `audio/mp4`; проверить наличие `contentLength` > 0, но брать не больше 2 МиБ Range.
     Если `streamingData` нет / `playabilityStatus.status != "OK"` → **`Unknown`** (проба устарела/API изменился),
     НЕ `Fail` (иначе стратегии массово помечаются плохими). Если `url` есть у нескольких форматов — при 403/410
     на первом URL пробовать следующий (до 2–3 кандидатов).
  3. Range-запрос: `Range: bytes=0-2097151` к выбранному URL (без cookies; UA как у клиента или браузерный —
     проверить вручную), таймаут скачивания 15 с (2 МиБ на 2 Мбит/с = 8.4 с — не резать на 10 с; суммарный
     бюджет пробы ≤ 20 с, `timeout_ms` в `assets/seed/services.json` для `youtube_video` поднять до 15000–20000
     и синхронизировать с `common/tests/seed_files.rs` и `docs/formats.md`). Успех: HTTP 200/206, скачано
     ≥ 1 МиБ (или все 2 МиБ/Content-Length), скорость ≥ min_mbps (2.0) → `Ok{mbps}`; 0.5–2.0 → `Throttled`?
     (по exec-probes: <min_mbps → `Throttled`, т.е. Fail/класс Throttled; сохранить существующее поведение);
     таймаут/обрыв → `Timeout`; 403/410/4xx → `Http`; DNS/TLS — соответствующие классы.
  4. Оставить fallback-клиенты (`ANDROID`, `IOS`, `WEB_EMBEDDED_PLAYER`/`TVHTML5_SIMPLY_EMBEDDED_PLAYER`) на
     случай поломки ANDROID_VR: пробовать по очереди только при `Unknown`/HTTP 400; список клиентов — константы
     с комментарием. Старый HTML-парсер `extract_videoplayback_url` можно оставить как вспомогательный (только
     для прямых `url`), но основным сделать InnerTube. Никаких секретов/зашитых путей.
- **Тесты (mock-транспорт, без сети):** фикстура ANDROID_VR JSON с `formats[].url` → Ok; фикстура только с
  `signatureCipher` → `Unknown`; JSON `playabilityStatus=ERROR` → `Unknown`; 403 на все URL → Fail Http; 403 на
  первом, 206 на втором формате → Ok; медленный поток → Throttled; таймаут → Timeout; проверка Range-заголовка
  и лимита 2 МиБ; тест, что `parse` не берёт `signatureCipher`. Обновить существующие тесты `crates/core/tests/probes.rs`.
- **Проверка:** `$env:Path=...; cargo test -p perehod-core --offline`; `scripts\check.ps1`; затем ручной прогон
  примера против поднятого winws2 со стратегией `general-simple-fake` (Директор; см. T4.5) — `Ok`, mbps ≥ 2,
  время ≤ 3 с.
- **При провале:** если ANDROID_VR вернёт 400/403/без `streamingData` — перебрать `ANDROID`/`IOS`/`TVHTML5`;
  если все клиенты не дают прямых URL — временно вернуть `Unknown` с понятным сообщением, зафиксировать в
  DECISIONS, искать альтернативу (другой тестовый ролик/клиент) и не блокировать P0.2–P0.6; стратегии не штрафуются.

#### T4.2 [Д] Усиление Discord-пробы (0:25–0:45, параллельно с T4.1 после фиксации контракта)
- **Файлы:** `crates/core/src/probes/engine.rs`, `crates/core/tests/probes.rs`, `assets/seed/services.json`,
  `crates/common/tests/seed_files.rs` (если проверяет состав), `docs/formats.md` §2/§4.
- **Что:** (а) `discord_gateway`: успех только если HTTP 200, тело — JSON-объект с полем `url` строкой,
  начинающейся с `wss://` (HTML-заглушка провайдера/капча → `Fail{Http}` с классом Http, не Ok); таймаут
  `timeout_ms` 4000–5000. (б) добавить в `src/services.json` для `discord` лёгкую http-пробу CDN
  `https://cdn.discordapp.com/` (name `cdn`, timeout_ms 4000) — покрывает статику/медиа; можно также
  `https://discord.com/api/v9/gateway` оставить как gateway. (в) `udp_stun` оставить `stun.l.google.com:19302`
  (проверка UDP/голоса; в профилях Discord Voice — L7 `discord,stun`); при желании вторая STUN-цель
  `stun.discord.media:3478` как fallback (если резолвится; не обязателен). WSS-апгрейд не обязателен: реальный
  голос/текст всё равно проверяется владельцем в клиенте (manual-smoke); зафиксировать это в DECISIONS.
- **Тесты:** gateway HTML 200 → Fail Http; JSON без url / с `http://` → Fail Http; валидный JSON → Ok;
  `seed_services` тест (19+ проб) зелёный; mock http-проба CDN.
- **Приёмка:** live под DPI `general-simple-fake` — gateway 200 JSON, CDN 200, STUN Ok; без DPI (Direct) —
  gateway/CDN таймаут (ожидаемо для провайдера владельца).
- **При провале:** если CDN не нужен/ломает тесты — оставить только gateway+JSON-валидацию; зафиксировать.

#### T4.3 [Д] Сброс «испорченной» истории стратегий (0:45–0:55)
- **Файлы:** `crates/common/src/state.rs`, `crates/core/src/orchestrator.rs` (ТОЛЬКО после приёмки оркестратор-агента
  или согласовать с ним; альтернатива — сделать в `daemon` при загрузке state), `crates/core/tests/orchestrator.rs`,
  `crates/common` тесты сериализации, `docs/formats.md` §5.
- **Что:** добавить в `state.json` поле `network.history_version: u32` (serde default 0) или `probe_revision = 2`
  на сеть. При загрузке/инициализации истории: если версия < 2 → очистить `bad_strategies` у всех сервисов
  (сохранив `best_strategy`), выставить 2, залогировать notice «история стратегий сброшена после обновления проб»;
  при версии 2 — не трогать. Так лечится текущий `state.json` владельца (8 плохих у youtube, 2 у discord).
  Дополнительно: `perehod-ctl` команда `history reset` (опционально, если дёшево) или задокументировать ручной
  сброс в `manual-smoke.md`.
- **Тесты:** миграция старого state (v1, version 0) → bad пуст, best сохранён, version=2; повторная загрузка не
  сбрасывает новые bad; сериализация обратно совместима.
- **Приёмка:** после установки в `state.json` (через `perehod-ctl diag`/отчёт или elevated-копию) bad пуст;
  подбор реально стартует с рабочих стратегий.
- **При провале:** fallback — удалить `C:\ProgramData\Perehod\state.json` elevated-командой (с бэкапом) перед
  запуском; код-миграцию всё равно оставить для пользователей.

#### T4.4 [Д] Приёмка in-flight потоков и Telegram-строки (1:00–1:25, по мере готовности)
- **Telegram-агент** (уже завершён): принять по dir-accept — `git diff` по его файлам (`win/session.rs`,
  `win/src/{lib,Cargo.toml}`, `daemon/telegram_runtime.rs`, `engines/telegram.rs`, `common/error.rs`,
  `daemon/tests/proxy_pipeline.rs`), прогнать `scripts\check.ps1`, проверить отсутствие секретов/заглушек и
  осмысленность тестов; закоммитить `M4: telegram runtime in user session via for_runtime`.
- **Оркестратор-агент:** принять `crates/core/src/orchestrator.rs` + `tests/orchestrator.rs` + `daemon/src/{app.rs,
  ipc_handler.rs}` + `daemon/tests/**`: ранний выход, cancel-token, `SetMode(off)` без ожидания, NetGuard-снапшот
  до старта движка, короче подбор, преждевременная пометка bad; проверить тесты на отмену/снапшот/ранний выход;
  затем **внести одну строку** `TelegramRuntime::for_runtime(&paths, config.telegram.port, !options.console)` в
  `crates/daemon/src/app.rs`, убедиться, что `active_user_profile_dir` используется для `--console` (не service)
  корректно; `check.ps1`; коммит `M4: orchestrator fast/cancellable pick, NetGuard before engine, telegram for_runtime`.
- **Скрипты-агент:** принять `scripts/**`, `install.cmd`, `uninstall.cmd`: остановка старых `perehod-ui.exe`,
  остановка службы и ожидание завершения, замена exe, запуск службы, запуск одного UI; AST-разбор скриптов
  (`[System.Management.Automation.Language.Parser]::ParseFile`), проверка кодировки UTF-8 с BOM; коммит
  `M4: robust install/uninstall (stop old UI/service on upgrade)`.
- **UI-агент:** принять `crates/ui/**`: проверить границы (только ui + Cargo.lock/ui Cargo.toml), тесты, отсутствие
  новых тяжёлых зависимостей (в офлайне), single-instance через `perehod_win::SingleInstance` + событие, брендинг
  «by Lirege», тесты view-model; коммит `M4: UI redesign, single instance, by Lirege`.
- **Если замечания** — вернуть тому же исполнителю по `sessionID` с конкретными `файл:строка`; не коммитить
  частично. Если агент не отвечает/упал по лимиту модели — Директор фиксирует в STATE и доводит правки сам или
  новым брифом.
- **Память:** обновить `STATE.md` (кто принят/закоммичен), `BACKLOG.md` (T4.1–T4.4), `DECISIONS.md`.
- **При провале:** не мержить сломанное; откатить (`git checkout -- <файлы>`) только свои изменения, чужие
  сохранить; при конфликте в `app.rs` — приоритет оркестратор-агенту, строку Telegram вносит Директор после.

#### T4.5 [Д] Сборка, переустановка и live-приёмка DPI (1:25–1:55)
- **Последовательность:**
  1. `$env:Path="$env:USERPROFILE\.cargo\bin;$env:Path"; powershell -ExecutionPolicy Bypass -File scripts\check.ps1`
     → `ALL CHECKS PASSED`.
  2. `cargo build --release --offline` (без сети).
  3. Обновление поверх установленной версии: `install.cmd`/`scripts\install.ps1` (elevated; если UAC-окно —
     попросить владельца один раз нажать «Да»; либо elevated-шелл Директора). Проверить: служба `Running`,
     `AUTO_START`; процессов `perehod-ui.exe` ровно 1; старый winws2/sing-box не висят; `config.json`/`state.json`
     сохранены; seed обновлён; движки не перекачаны.
  4. Live DPI: `perehod-ctl hello`; `perehod-ctl mode auto`; `perehod-ctl pick --timeout 120` (замерить время
     `Measure-Command`); `perehod-ctl status` → youtube/discord `DPI (general-simple-fake)` (или лучшая
     прошедшая); `perehod-ctl diag` → пробы YouTube (видео) OK с mbps, Discord gateway/CDN/STUN OK, контрольные OK;
     в логе: NetGuard-снапшот залогирован ДО старта winws2; нет «все стратегии плохие».
  5. Проверки через активный DPI (curl.exe, без печати секретов):
     `curl.exe -sS -o NUL --max-time 8 -w "%{http_code} %{time_total}\n" https://www.youtube.com/` → 200;
     InnerTube/видео — пробой/примером (Range 206); `https://discord.com/api/v9/gateway` → 200 JSON;
     `https://cdn.discordapp.com/` → 200; контрольные `https://github.com/`, `https://ya.ru/`, `https://opencode.ai/`,
     `https://www.gosuslugi.ru/`, `https://store.steampowered.com/` → 200.
     **Без DPI** (`mode off`): те же контрольные 200, YouTube/Discord — таймаут (ожидаемо).
  6. Отмена и `off`: запустить `pick` в фоне и `perehod-ctl mode off` → ≤ 3 с возврат, winws2 нет; отдельно
     `mode off` при активной стратегии → `winws2.exe` завершён, `sc query WinDivert` не показывает нашу службу
     (или состояние как до), `netsh interface tcp show global` — timestamps восстановлены, интернет напрямую OK.
  7. Попросить владельца (не блокируясь): открыть YouTube (видео играет) и Discord (текст/голос) в браузере/клиенте
     при активном обходе; зафиксировать в `manual-smoke.md`/STATE как «ждём подтверждения».
- **Критерии приёмки (CP0):** (D1) live-пробы и curl зелёные; (D2) время подбора/отмены в целях; (D3) история не
  испорчена; NetGuard до старта; Telegram собран; гейты зелёные.
- **При провале:** (а) проба YouTube снова не OK — смотреть `diag`/лог, повторить InnerTube-запрос вручную
  (`probe_debug`), проверить, что winws2 реально запущен с нужным профилем и не упал (лог stderr движка);
  (б) стратегия не выбирается — проверить `state.json` после миграции, порядок кандидатов, что `general-simple-fake`
  не в bad; (в) интернет пропал после `off` — немедленно `mode off`, остановить службу, elevated-проверка
  WinDivert/timestamps, восстановить NetGuard; при необходимости `git revert` коммита и переустановка прошлой
  сборки (`dist\perehod-0.1.0-win64.zip`).

---

### P0/P1 — «Telegram-мост» (≈ 45–60 мин; начинать сразу после T4.5)

**T4.6 [Д; при необходимости И:telegram follow-up] Live-проверка и доводка Telegram**
- **Файлы (только при найдённых багах):** `crates/daemon/src/telegram_runtime.rs`, `crates/engines/src/telegram.rs`,
  `crates/win/src/session.rs`, `crates/daemon/src/app.rs`, `crates/daemon/tests/**`, `docs/manual-smoke.md`.
- **Шаги:**
  1. В логе службы после старта нет `process_exited -1`; `config.telegram.enabled=true` → автозапуск моста.
  2. `perehod-ctl telegram status` → `Running`; `Get-Process TgWsProxy_windows | Select-Object Id,SessionId,Path`
     → SessionId совпадает с интерактивной сессией владельца (не 0), путь =
     `%LocalAppData%\Perehod\tg-ws-proxy\TgWsProxy_windows.exe`; `netstat -ano | findstr :1443` — LISTENING
     на 127.0.0.1:1443; в `%LocalAppData%\Perehod\tg-ws-proxy\TgWsProxy_data\` есть `config.json`, `proxy.log`,
     маркеры `.first_run_done_mtproto`, `.ipv6_warned`; модальных окон первого запуска нет.
  3. `perehod-ctl telegram link` / UI «Показать ссылку» → `tg://proxy?...` (НЕ выводить в чат/логи/отчёты);
     UI «Открыть в Telegram» открывает ссылку в Telegram Desktop; владелец подтверждает прокси и отправляет
     текст/медиа (фото/файл) — попросить владельца проверить (асинхронно; до ответа статус «ждёт проверки»).
  4. `Restart-Service perehod-daemon` → ссылка та же (постоянный secret из DPAPI), мост перезапущен, статус
     Running; `telegram disconnect` → процесс завершён, порт свободен, статус Stopped; `telegram connect` снова OK.
  5. Kill `TgWsProxy_windows.exe` при Running → watchdog: `Degraded` → перезапуск с backoff 1/2/5/10/20 с ≤ 5
     попыток → `Failed` с понятной причиной; DPI/интернет не затронуты (fail-open).
  6. Понятные ошибки: остановить движок/занять порт 1443/убить процесс — UI/`telegram status` показывают русскую
     причину (`EngineNotInstalled`, `PortBusy`, `SessionUnavailable`, `StartTimeout`, `ProcessExited` с
     redacted-хвостом); `telegram.link` при Stopped → ошибка, не секрет.
  7. Безопасность: `Select-String` по `logs\daemon.log`, `reports\*.zip`, `ui.log` на `tg://proxy`, `dd[0-9a-f]{32}`,
     `secret` — пусто; `TgWsProxy_data` в отчёт не попадает.
  8. CIDR-фолбэк Telegram через proxy-outbound: без подписки не активен (проверить логами/тестами
     `proxy_pipeline`), с фикстурой — unit-тесты; живьём с ключом INCY — только если владелец даст ключ (не блокер).
- **Критерии приёмки:** процесс в пользовательской сессии, порт слушается, login-flow работает, ссылка стабильна,
  watchdog/ошибки понятны, секретов нет. Обновить `manual-smoke.md` §4 фактическими шагами/результатами.
- **При провале:** если запуск из службы в сессии всё ещё падает — смотреть `active_user_profile_dir` (ошибки
  WTSQueryUserToken/GetUserProfileDirectoryW, несколько сессий, RDP), добавить fallback: запуск копии процесса
  UI-процессом по IPC-сигналу от службы (спроектировать отдельным брифом, не ломая watchdog) или понятный
  `Degraded` с инструкцией; зафиксировать в DECISIONS; DPI не трогать.

---

### P1 — «Авто-режим, производительность, UI, VPN-онбординг» (≈ 2 ч)

#### T4.7 [И:fast-pick; затем И:ui follow-up] Быстрый автоподбор + прогресс + отмена (1:55–2:50)
- **Порядок и владение:** контракт IPC (`common/src/ipc.rs`) → оркестратор/daemon → UI-агент follow-up по
  `sessionID` (только `crates/ui/**`). Не запускать одновременно с другими писателями этих файлов.
- **Часть A — оркестратор/daemon (бриф `general`, скиллы `exec-rust`, `exec-probes`, `exec-win-core`):**
  - Файлы: `crates/common/src/ipc.rs`, `crates/core/src/orchestrator.rs`, `crates/core/tests/orchestrator.rs`,
    `crates/core/src/scoring.rs`, `crates/daemon/src/{app.rs,ipc_handler.rs}`, `crates/daemon/tests/**`,
    `crates/ctl/src/lib.rs` (при добавлении команды), `docs/formats.md` §9.
  - Candidate ordering: приоритет `best_strategy` из истории текущей сети → известные «широкие» профили
    (например, `general-simple-fake` первым среди равных — допустимо через порядок seed-профилей/эвристику
    `for_services` с `youtube`+`discord`, зафиксировать в DECISIONS) → остальные; `bad_strategies` пропускать.
  - Ранний останов: если кандидат прошёл все целевые+контрольные пробы в первом прогоне без «моргания» и с
    score ≥ порога (или после 2 прогонов), не перебирать остальных кандидатов (ранжирование «лучшего» заменяем
    на «первый надёжно прошедший»); лимит времени подбора (например, 75 с) с graceful завершением.
    Число прогонов: 2 вместо 3 (решение: при первом прогоне с зелёными пробами — 2-й подтверждающий; если 1-й
    провален — не тратить 2-й/3-й, кандидат не проходит; «моргающий» = провал подтверждающего — не выигрывает).
    Уточнить/обновить `exec-probes` (Директор) и `docs/formats.md`.
  - `Unknown`-семантика: в `scoring::probe_pass`/`evaluate_candidate` различать `Fail` и `Unknown`: `Unknown`
    не passes, но НЕ инкрементит счётчик провалов и не помечает стратегию плохой; кандидат с `Unknown` не
    выбирается, если есть прошедший; в событие/лог — «проба youtube_video недоступна (Unknown)».
  - Cancel: `cancel_pick {}` → `{ok:true}` (отменяет активный подбор, НЕ меняет режим); `set_mode(off|dpi)`
    во время подбора тоже отменяет и возвращается ≤ 3 с (не ждёт конца подбора); `pick_strategy` возвращает
    `job_id` сразу; события `pick_progress`.
  - Контракт прогресса (аддитивно, `serde(default, skip_serializing_if)`): в `GetStateResult` добавить
    `pick: Option<PickProgress>`; `PickProgress { job_id, state: "running"|"done"|"cancelled"|"failed",
    candidate_id: Option<String>, candidate_index: usize, candidate_total: usize, run: u8, runs_total: u8,
    probe_name: Option<String>, started_at: String, message: Option<String> }` (поля snake_case; протокол v=1,
    старые UI без поля работают). Событие `evt` `pick_progress` (topic `state` или новый `pick` в `SubscribeTopic`
    — решить и описать в formats.md; проще topic `state` + отдельный event kind). UI-модель обновляет прогресс.
  - Тесты: порядок кандидатов (best first, bad skip); ранний выход (после первого прошедшего остальные не
    стартуют — mock-движок считает запуски); unknown не штрафует и не ломает выбор; cancel на каждом этапе
    (до кандидата, во время пробы, после прогона) → движок остановлен, bad не записаны, состояние откатано;
    `set_mode(off)` во время pick ≤ разумный таймаут; прогресс в `get_state` и событиях; лимит времени; сериализация
    обратной совместимости (JSON без `pick` парсится).
  - Проверка: `scripts\check.ps1`; live: подбор ≤ 30 с (цель ≤ 20 с), отмена ≤ 3 с, полный прогон «все
    проваливаются» (можно временно ограничить кандидатов/сетью) ≤ 90 с; `perehod-ctl pick` в фоне + `mode off`.
- **Часть B — UI (бриф follow-up UI-агенту, `exec-ui`):** файлы `crates/ui/**`. Показ прогресса на «Статусе»:
  прогресс-бар/шаги (кандидат N/M, имя стратегии, проба), кнопка «Отменить подбор» (`cancel_pick`), понятные
  статусы «Подбираем…», «Отменено», «Не удалось подобрать — работаем напрямую», тост по завершении без спама;
  `UiModel` хранит `pick_progress`; тесты view-model/модели; скриншот.
- **Приёмка:** контракт в `docs/formats.md` §9; тесты; live-метрики; UI показывает прогресс/отмену.
- **При провале:** если ранний выход/2 прогона дают «моргание» на живой сети — вернуть 3 прогона для
  подтверждающего этапа (оставить ранний выход по провалу) и/или останов после 2 прошедших; зафиксировать.

#### T4.8 [И:health/network, скиллы `exec-rust`, `exec-probes`, `exec-win-core`] Health, сеть, сон, авто-старт (2:20–3:00)
- **Файлы:** `crates/core/src/orchestrator.rs`, `crates/core/tests/orchestrator.rs`, `crates/daemon/src/app.rs`,
  `crates/daemon/tests/**`, при необходимости `crates/win/src/netguard.rs`/`session.rs` (аккуратно, отдельный бриф),
  `docs/architecture.md` §4/§6/§7, `docs/formats.md`.
- **Задачи:**
  1. Health 45 с (как есть), видео каждый 3-й цикл; при провале — 1 ретрай, классификация; для смены стратегии/
     ре-подбора — 2 провала подряд и cooldown (например, 5 мин на сеть/сервис), чтобы не флапать; счётчик
     неудачных ре-подборов с backoff; тосты дедуплицируются (не чаще 1 раза в N сек на одну причину).
  2. Смена сети (fingerprint): останов движка, Direct, перевалидация; в режиме `auto`, если обход был активен и
     в истории новой сети есть `best_strategy` — автоматически применить её (с проверкой контрольных; при провале
     — не запускать полный перебор без спроса, показать «Подобрать» в UI); если истории нет — Direct + подсказка.
  3. Сон/resume: при скачке времени/смене fingerprint — останов, перепроверка Direct, перевалидация; не считать
     время сна провалами проб.
  4. Старт службы: если `mode=auto` и в истории текущей сети есть рабочий `best_strategy` — применить его
     автоматически (быстро, без перебора); иначе — Off/Direct (не запускать WinDivert внезапно при загрузке).
     Зафиксировать в DECISIONS. `last_mode` персистить.
  5. «Грязный старт»: при старте службы — NetGuard-очистка (WinDivert-службы, появившиеся после нашего снапшота,
     timestamps), проба Direct; при плохом Direct — SafeMode с уведомлением; проверить, что leftover `winws2.exe`
     от прошлого краха не остаётся (kill по имени+пути только нашего движка).
  6. Автопауза античитов: оставить (5 с, force_direct + toast), проверить, что после завершения античита обход
     сам не включается.
- **Тесты:** health-циклы с управляемым временем (2 провала, cooldown, ретрай, дедуп тостов); сеть/сон/старт
  с historical best; dirty start (мок NetGuard); автостарт best без подбора. Live: `Stop-Process` winws2,
  `Restart-Service`, смена адаптера (если возможно — отключить/включить Wi-Fi или сменить метрику; иначе
  эмуляция смены fingerprint тестом), dummy-античит (`notepad.exe` → копия `vgc.exe` в temp, запустить, увидеть
  force_direct + toast, закрыть).
- **Приёмка:** тесты + live без потери интернета; логи без спама.
- **При провале:** откатить отдельные спорные пункты (авто-применение при старте/сети можно оставить выключенным
  флагом конфига), зафиксировать в DECISIONS.

#### T4.9 [Д + И:ui follow-up] Приёмка UI/UX, «by Lirege», онбординг VPN (3:00–3:45)
- **Файлы:** `crates/ui/**` (UI-агент), `docs/manual-smoke.md`, `README.md` (Д), `docs/formats.md` (если меняется
  IPC/модель). Зависит от T4.4 (приёмка UI-агента) и T4.7B (прогресс).
- **Проверка UI (Директор, по скриншотам/описанию UI-агента + ручной запуск):**
  - Один процесс: `Start-Process perehod-ui.exe` дважды → `Get-Process perehod-ui` = 1; второй запуск поднимает
    окно (событие `Local\PerehodUiShow`).
  - Заголовок окна/About/трей/иконка: «Perehod — обход DPI» + «by Lirege» (без перебора: в шапке/About/README);
    ошибок кодировки нет; шрифт кириллицы читается; масштаб 100%/125%/150% (если возможно).
  - Экраны: **Статус** (крупный статус, режим Авто/Только DPI/Выкл, активная стратегия, «Подобрать и включить»/
    «Стоп»/«Отменить подбор», прогресс, активные маршруты, здоровье, карточка «Служба не запущена» с действием);
    **Сервисы** (поиск/группы по умолчанию/каталог, тумблеры, маршрут, статус пробы, «Проверить»);
    **Telegram** (статус, Подключить/Отключить, Показать ссылку/Открыть в Telegram, мастер/подсказки, что звонки
    не входят); **Диагностика** (пробы/классификации, журнал, «Собрать отчёт» + путь/открыть папку, версии
    движков); **Настройки** (подписка с маской + импорт/обновить/удалить, онбординг при отсутствии ключа: «Ключ
    INCY не настроен — DPI работает без VPN; вставьте ключ…», QUIC, автозапуск UI, пауза, обновления — честно
    «не подключено/демо-ключ», About).
  - Трей: иконка-цвет статуса, меню (Открыть, Пауза 30/60, Выкл, Выход), закрытие окна → трей, выход только через
    трей; тосты не спамят; ввод подписки — password-поле, ключ не остаётся в логах/консоли.
  - Производительность: запуск ≤ 1 с; RAM (Служба+UI) ≤ 80 МБ (проверить `Get-Process`); в покое CPU ~0;
    отрисовка без рывков (egui/wgpu); файл лога UI `%LocalAppData%\Perehod\logs\ui.log` (если ещё нет — добавить
    в бриф UI-агенту, ротация/без секретов).
  - VPN-онбординг: без ключа `subscription.configured=false` — карточка/подсказка; тесты импорта с фикстурами
    (`incy://crypt1/` тест-вектор, share-ссылки, JSON) без реального ключа; `proxy refresh/remove` без сети
    возвращают понятные ошибки; с фикстурным конфигом `sing-box check` зелёный; при отсутствии/падении
    sing-box proxy-сервисы → Failed+Direct; DPI не зависит от VPN. Реальный ключ — опционально от владельца.
  - Попросить владельца посмотреть окно/скриншоты (не блокируясь).
- **Приёмка:** скриншоты всех вкладок + отчёт UI-агента + чек-лист выше; тесты UI/`check.ps1`; замечания —
  follow-up UI-агенту.
- **При провале:** критические баги (падение, дубли окон, кракозябры) — блокер P1, чинить до P2; косметика —
  в BACKLOG/P3.

---

### P2 — «Надёжность, крайние случаи, установка, релиз, документация» (≈ 2 ч 15 мин)

#### T4.10 [И:reliability, скиллы `exec-rust`, `exec-win-core`, `exec-probes`; live — Д] Крайние случаи и устойчивость (3:45–5:00)
- **Файлы:** `crates/daemon/tests/**`, `crates/core/tests/**`, `crates/daemon/src/{app.rs,report.rs,logging.rs,
  config.rs,state.rs}` (если баги), `crates/win/src/netguard.rs` (только при необходимости), `crates/core/src/
  orchestrator.rs` (после T4.7/T4.8 — согласовать окно), `docs/manual-smoke.md`, `docs/architecture.md`.
- **Сценарии (тесты + где возможно live):**
  1. Kill `winws2.exe` при активной стратегии → ≤ 5 с health замечает, перезапуск/следующий/Direct; обычный
     интернет не пропадает; нет вечного цикла рестартов (backoff/счётчик).
  2. Kill/stop службы при активном DPI: `Stop-Service` graceful → движки остановлены, NetGuard восстановлен;
     `Stop-Process -Force` daemon → Job Object убивает winws2; при следующем старте «грязный старт» чистит
     остатки, Direct работает.
  3. Kill/зависание sing-box (если есть подписка/фикстура) и tg-ws-proxy → откат/Degraded, DPI жив.
  4. Смена сети/сон/пробуждение: fingerprint меняется → движок стоп, Direct, перевалидация; история по новой сети
     отдельная; возврат в старую сеть — best из истории.
  5. Нет прав/не admin (`--console` под обычным пользователем): понятная ошибка запуска движка → Failed+Direct,
     UI показывает причину; служба не установлена → UI предлагает установить/запустить (без падения).
  6. Битый seed/config/state: отсутствует профиль/невалидный JSON профиля → пропуск с предупреждением, остальное
     работает; повреждённый `config.json`/`state.json` → бэкап `*.corrupt-<ts>` + дефолты + notice в UI/лог; нет
     каталога движка/старая версия → `EngineNotInstalled` → Failed+Direct.
  7. Гонки/зависания IPC: параллельные команды `pick`/`mode`/`probe`/`telegram.connect` — без deadlock (мьютекс
     ядра не держится во время сети/долгих операций); таймауты на все ожидания; отмена всегда освобождает.
  8. NetGuard/безопасность сети: `hosts` не меняется; чужие WinDivert-службы/процессы не трогаем; restore
     timestamps к снапшоту; проверка после каждого сценария (`sc query WinDivert`, `netsh interface tcp show global`,
     `tasklist | findstr winws2`).
  9. Логи/отчёты: ротация 5×10 МБ; нет секретов (автотест + скан установленных логов/zip); в отчёте есть версии,
     пробы, NetGuard-сводка, хвост лога; нет `TgWsProxy_data`, `secrets`, `run\sing-box*.json`; понятные сообщения
     об ошибках на русском; rate-limit повторяющихся предупреждений.
  10. Feed/updater: НЕ менять демо-ключ и не выдумывать ключ; `updates.check/apply` остаются `NotAvailable` (или
      честный ответ), в UI/README пометить «обновления движков: скоро/нужен ключ подписи»; проверить, что
      `--apply-feed`/`--rollback-feed` тесты зелёные.
- **Приёмка:** новые тесты/сценарии зелёные; live-протокол kill/restart/сеть/битый конфиг (на копии данных/
  `--console` с dev-путями, чтобы не ломать установку) с выводами в отчёт; отчёт без секретов проверен.
- **При провале:** критичные баги (зависание IPC, потеря Direct) — фиксить немедленно отдельным брифом до релиза;
  остальное — в BACKLOG с пометкой.

#### T4.11 [Д + И:scripts follow-up] Установка/обновление/release/docs/брендинг (5:00–6:15)
- **Файлы:** `scripts/{install,uninstall,build-release,check,prepare-offline-engines}.ps1`, `install.cmd`,
  `uninstall.cmd`, `README.md`, `docs/{INSTALL,manual-smoke,THIRD_PARTY,architecture,formats}.md`, `Cargo.toml`
  (версия workspace, например 0.2.0 — решение Директора), `.director/*`. Зависит от приёмки скриптов-агента (T4.4).
- **Задачи:**
  1. Проверить/допринять скрипты: обновление поверх старой версии — остановить все `perehod-ui.exe` (в т.ч. из
     `%ProgramData%\Perehod\bin`), остановить/удалить старую службу при необходимости, остановить висящие
     `winws2.exe`/`sing-box.exe`/`TgWsProxy_windows.exe` (только свои пути), подождать освобождения файлов,
     скопировать бинарники/seed, зарегистрировать/запустить службу, открыть ОДИН UI; ошибки — понятные, код
     возврата; идемпотентность; UAC self-elevation; `-NoUi/-NoStart/-SkipTelegram/-ForceDownload/-NoElevate/-Pause`.
     `uninstall`: остановить UI/службу/движки, снять службу, удалить bin/seed/движки (данные — по `-RemoveData`),
     понятный отчёт.
  2. Проверить офлайн: `cargo build --release --offline`; `build-release.ps1` (полный, с гейтами) → zip
     `dist\perehod-<ver>-win64.zip`; состав: `install.cmd`, `uninstall.cmd`, `bin\3 exe`, `assets\seed\**`,
     `scripts\{install,uninstall,prepare-offline-engines}.ps1`, `README.md`, `docs\{INSTALL,THIRD_PARTY,manual-smoke?}.md`;
     распаковать в temp и убедиться, что `install.ps1` находит `bin\` и seed; обновить при необходимости
     `build-release.ps1` (включать manual-smoke/README-актуальность, чистить stage).
  3. Проверить установку из zip поверх текущей установки (elevated; UAC — владелец один раз): один UI, служба
     Running, конфиг/подписка/история сохранены, DPI работает после обновления. При возможности — контролируемый
     цикл `uninstall.ps1` (без `-RemoveData`) → `install.cmd` (проверка чистой установки поверх сохранённых
     данных); полное удаление с `-RemoveData` — только если владелец разрешит/не жалко данных (не обязательно).
  4. Брендинг «by Lirege»: `README.md` (заголовок/подпись), `docs/INSTALL.md`/`manual-smoke.md` (подпись), UI
     About/заголовок (сделано UI-агентом), не приписывать себе авторство чужих движков (лицензии в THIRD_PARTY).
  5. Документация: `formats.md` (новые поля IPC/состояния, проба YouTube, история), `architecture.md` (Telegram
     for_runtime, прогресс подбора, auto-старт), `manual-smoke.md` (обновлённые шаги: pick ≤ N с, отмена, NetGuard,
     Telegram, InnerTube-проба, сети), `README.md` (статус M4, by Lirege, установка), `THIRD_PARTY.md` (если
     добавлялись ассеты — лицензия/пин; движки без изменений, но проверить, что версии/хэши совпадают с
     `engines.json`). Проверить ссылки/кодировку.
  6. Если добавлялись внешние ассеты (шрифт/иконки) — зафиксировать источник/лицензию/SHA-256 в THIRD_PARTY.md и
     в коммите; если нет — отметить.
- **Приёмка:** zip пересобран, состав/размер проверены, установка поверх прошла, документация соответствует коду
  (`git grep` на устаревшие имена/цифры), `check.ps1` зелёный, коммит `M4: release 0.2.0, install/upgrade, docs, by Lirege`.
- **При провале:** install поверх не работает — не публиковать zip, чинить скрипты (бриф scripts-агенту/Директор);
  временный обход — elevated-ручная замена exe, но zip не считать готовым.

---

### P3 — «Фичи сверх базы» (только после P0–P2; 6:15–8:00+, по остатку времени)

Идеи (польза/трудоёмкость), выбирать 1–3 самых дешёвых и полезных; каждая — отдельный бриф/коммит:

| Идея | Польза | Трудоёмкость | Где |
|---|---|---|---|
| Ручной выбор стратегии (список seed-профилей, «Применить») | Высокая: если автоподбор ошибся/сеть странная | Средняя | IPC `apply_strategy`/расширение `pick_strategy {strategy_id}`; `orchestrator.rs`, `ipc.rs`, UI Статус/Диагностика |
| Быстрое вкл/выкл обхода из трея + горячая клавиша (Ctrl+Alt+P) | Высокая: «выключить обход» в 1 клик | Средняя | `crates/ui` (tray, глобальный хоткей через `RegisterHotKey` или только трей), IPC `set_mode(off/dpi)` |
| Метрики и история проверок (последние N проб по сервисам, mbps/латентность, время последней проверки) | Средняя | Низкая–средняя | `common`/`daemon` (история ProbeRecord уже есть), UI Диагностика |
| Кнопка «Пожаловаться: сайт не открывается» (ввод домена → разовая проба/диагностика, добавить в отчёт) | Средняя | Средняя | UI + IPC `probe_url` (только http/tcp) + redaction |
| Мастер первого запуска (служба/движки/подбор/подписка/Telegram) | Высокая для друзей | Средняя | UI (онбординг-оверлей на основе `get_state`/connection), без новых IPC |
| Автозапуск UI при входе (тумблер в Настройках, HKCU Run) | Средняя | Низкая | daemon/config + `win`/`ui` (уже есть `autostart_ui` в конфиге) |
| Резервная стратегия: при деградации активной переключаться на вторую лучшую без полного перебора | Высокая | Средняя | `core::orchestrator` (хранить топ-2), тесты |
| Тёмная/светлая тема | Низкая–средняя | Низкая | `crates/ui/theme.rs` |
| Экспорт отчёта в 1 клик из трея/Диагностики + «Открыть папку» | Средняя | Низкая | UI (IPC `export_report` уже есть) |
| Автообновление через feed | Высокая, но нужен ключ подписи | Большая | Отложить до решения владельца (демо-ключ не трогать) |

---

## 5. План по времени (timeline)

| Время | Блок | Ответственный | Контрольная точка |
|---|---|---|---|
| 0:00–0:15 | Первые действия: проверка in-flight статусов, старт T4.1 (YouTube InnerTube), подготовка Discord-пробы | Д | — |
| 0:15–0:45 | T4.1 YouTube-проба + тесты (‖ UI/оркестратор/скрипты-агенты завершают работу) | Д | — |
| 0:45–1:00 | T4.2 Discord-проба/T4.3 миграция истории; приёмка первых завершившихся агентов | Д | — |
| 1:00–1:25 | T4.4 приёмка всех in-flight результатов, Telegram-строка, `check.ps1`, коммиты | Д | **CP-A**: все потоки приняты, тесты зелёные |
| 1:25–1:55 | T4.5 сборка/переустановка, live DPI (pick/пробы/curl/NetGuard/отмена) | Д | **CP0**: обход реально работает |
| 1:55–2:40 | T4.6 Telegram live-проверка + фиксы; параллельно старт T4.7A (fast-pick/IPC) если Telegram не требует рук | Д / И | **CP1a**: Telegram Running в сессии юзера |
| 2:40–3:20 | T4.7B UI прогресс; T4.8 health/сеть/сон/авто-старт | И:ui, И:health | **CP1b**: быстрый подбор + прогресс |
| 3:20–4:00 | T4.9 приёмка UI/UX, «by Lirege», VPN-онбординг, скриншоты | Д | **CP1**: UI и авто-режим приняты |
| 4:00–5:15 | T4.10 надёжность/крайние случаи (тесты + live kill/restart/сеть/битые данные), багфиксы | И:reliability + Д | **CP2a**: сценарии fail-open пройдены |
| 5:15–6:15 | T4.11 установка/обновление/release zip/docs/брендинг | Д + И:scripts | **CP2**: zip пересобран и установлен |
| 6:15–6:45 | Буфер: ручные проверки владельца (браузер YouTube/Discord, Telegram Desktop), дозапросы | Д/владелец | — |
| 6:45–8:15 | P3: 1–3 фичи по остатку времени (с приоритетом: ручной выбор стратегии, быстрый тумблер/трей, метрики) | И/Д | **CP3** |
| 8:15–9:00 | Финальная приёмка: DoD-чек-лист, финальный `check.ps1`, release zip, память, итоговый отчёт владельцу | Д | **FIN** |

**Контрольные точки и правила остановки/отката:**
- **CP0 (обход не работает)** — не переходить к P1-фичам; максимум усилий в пробу/подбор/NetGuard. Откат: предыдущий
  рабочий релиз `dist\perehod-0.1.0-win64.zip` + `install.cmd`; `perehod-ctl mode off`.
- **CP1/CP2** — при регрессе: `git revert`/`git checkout` только коммита виновника (коммиты атомарные), пересборка,
  переустановка; не оставлять сломанный zip.
- **Rollback безопасности сети:** если после любого действия пропал прямой интернет — `perehod-ctl mode off`,
  `Stop-Service perehod-daemon`, elevated: `taskkill /IM winws2.exe /F`, `sc query WinDivert` (только наши),
  `netsh interface tcp set global timestamps=...` по снапшоту, проверить `curl https://github.com/`; при
  неясности — `uninstall.ps1` (без RemoveData) и сообщить владельцу.
- **Коммиты:** только после приёмки (dir-accept); атомарно по задачам; перед коммитом `git status` (никаких чужих
  файлов/секретов/артефактов), `git diff --check`; сообщения `M4: <суть>`; в конце — обновить STATE/DECISIONS/BACKLOG.
- **Не коммитить:** `dist/`, `target/`, скачанные движки, временные скрипты/логи, `crates/core/examples/probe_debug.rs`
  без решения, `.corrupt`-бэкапы.

---

## 6. Параллелизация и владение файлами

| Поток | Кто | Файлы (владелец) | Когда | Не трогает |
|---|---|---|---|---|
| Пробы/история (P0) | **Директор** | `crates/core/src/probes/**`, `crates/core/tests/probes.rs`, `crates/core/examples/probe_debug.rs` (решить), `crates/common/src/state.rs`, `assets/seed/services.json` (+ `common/tests/seed_files.rs`), `crates/core/src/scoring.rs` | сейчас | `orchestrator.rs` (до приёмки оркестратор-агента), `daemon/app.rs` (до приёмки), `ui/**`, `scripts/**` |
| UI-агент (текущий) | И:ui | `crates/ui/**`, `crates/ui/Cargo.toml`, `Cargo.lock` (только ui-зависимости) | сейчас, завершает | все остальные |
| Оркестратор-агент (текущий) | И:orchestrator | `crates/core/src/orchestrator.rs`, `crates/core/tests/orchestrator.rs`, `crates/daemon/src/app.rs`, `crates/daemon/src/ipc_handler.rs`, `crates/daemon/tests/**` | сейчас, завершает | `probes/**`, `ui/**`, `scripts/**` |
| Скрипты-агент (текущий) | И:scripts | `scripts/**`, `install.cmd`, `uninstall.cmd` | сейчас | Rust-крейты |
| Telegram (готов) | И:telegram | `crates/win/src/session.rs`, `win/src/{lib,Cargo.toml}`, `daemon/src/telegram_runtime.rs`, `engines/src/telegram.rs`, `common/src/error.rs`, `daemon/tests/proxy_pipeline.rs` | принят в T4.4; 1 строка в `app.rs` — Директор после оркестратора | — |
| Fast-pick/IPC (P1) | И:fast-pick | `common/src/ipc.rs`, `core/src/orchestrator.rs`, `core/tests/orchestrator.rs`, `core/src/scoring.rs` (после Директора), `daemon/src/{app.rs,ipc_handler.rs}`, `daemon/tests/**`, `ctl/src/lib.rs` (если нужно) | после приёмки оркестратор-агента и T4.8 согласовать; один писатель | `probes/**`, `ui/**` |
| UI follow-up (P1) | И:ui (тот же sessionID) | `crates/ui/**` | после коммита IPC-контракта T4.7A | всё остальное |
| Health/network (P1) | И:health | `core/src/orchestrator.rs` (+ тесты), `daemon/src/app.rs`, `daemon/tests/**` | строго последовательно с fast-pick (не одновременно!): сначала fast-pick, потом health, либо один агент делает оба этапа по очереди | `probes/**`, `ui/**` |
| Reliability (P2) | И:reliability | `daemon/tests/**`, `core/tests/**`, `daemon/src/{report.rs,logging.rs,config.rs,state.rs}` (баги), `win/src/netguard.rs` (по согласованию) | после P1 | `ui/**`, `scripts/**` |
| Release/docs (P2) | Д + И:scripts | `scripts/**`, `install.cmd`, `uninstall.cmd`, `README.md`, `docs/**`, `Cargo.toml` (версия) | после P2-тестов | крейты кода (кроме доков/версии) |
| Память/коммиты/приёмка | **Директор** | `.director/**`, git-коммиты, `docs/manual-smoke.md` | постоянно | — |

**Правила параллелизации:**
- Не более одного писателя на файл/крейт одновременно. Пересечение (`orchestrator.rs`, `daemon/app.rs`,
  `common/ipc.rs`, `scoring.rs`) — только последовательно: дождаться приёмки/коммита предыдущего.
- Пока идут агенты, Директор работает только в своих файлах (`probes/**`, `state.rs`, `services.json`, доки,
  `.director/**`) или делает read-only проверки/скрипты.
- Read-only спайки (`explore`) и ручной анализ логов — в любой момент, ничего не меняют.
- Мержит/коммитит только Директор; исполнитель не коммитит. При конфликте git — Директор разрешает вручную,
  сохраняя обе логические части, и прогоняет гейты.
- Порядок коммитов: T4.1 → T4.2 → T4.3 → Telegram-агент → Оркестратор-агент + Telegram-строка → Скрипты-агент →
  UI-агент → сборка/установка (без коммита dist) → T4.7A → T4.7B → T4.8 → T4.9 → T4.10 → T4.11 → P3 → финал.
- При падении субагента по лимиту модели/ECONNRESET — Директор либо доводит задачу сам (с фиксацией в STATE),
  либо перезапускает нового исполнителя с тем же брифом и контекстом.

---

## 7. Матрица проверок

### 7.1 Автоматические гейты (после каждой принятой задачи)
```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
powershell -ExecutionPolicy Bypass -File scripts\check.ps1          # fmt + clippy -D warnings + test --workspace -> ALL CHECKS PASSED
cargo build --release --offline                                      # офлайн-сборка
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1   # полный релиз (с гейтами) -> dist\perehod-<ver>-win64.zip
```
- Целевые тесты: `cargo test -p perehod-core --offline probes`, `... orchestrator`, `cargo test -p perehod-daemon --offline`,
  `cargo test -p perehod-ui --offline`, `cargo test -p perehod-common --offline seed_files`.
- AST-проверка скриптов (PowerShell Parser) + проверка BOM/UTF-8.
- `git diff --check`; `git status --short` — только ожидаемые файлы.

### 7.2 Live-проверки DPI/NetGuard (машина владельца, elevated где нужно)
| Что | Команда/шаг | Ожидаемо |
|---|---|---|
| Служба | `sc query perehod-daemon`, `sc qc perehod-daemon`, `sc qfailure perehod-daemon` | Running, AUTO_START, restart-политика |
| IPC | `& "$env:ProgramData\Perehod\bin\perehod-ctl.exe" hello` | версия, service=true |
| Режим/подбор | `perehod-ctl mode auto`; `Measure-Command { perehod-ctl pick --timeout 120 }` | успех ≤ 30 с (цель ≤ 20 с), нет «all bad» |
| Статус | `perehod-ctl status` | youtube/discord `DPI (general-simple-fake)`; контрольные Direct |
| Диагностика | `perehod-ctl diag` | пробы OK с классами/mbps; NetGuard-сводка; в логе снапшот ДО старта winws2 |
| Отмена | `perehod-ctl pick` в фоне → `perehod-ctl mode off` (или `cancel_pick`) | ≤ 3 с; winws2 нет; маршруты откатаны; bad не записаны |
| DPI ON | `curl.exe -sS -o NUL --max-time 8 -w "%{http_code} %{time_total}\n" https://www.youtube.com/` и gateway/CDN/контрольные | 200/JSON; YouTube-видео Range 206 ≥ 2 Мбит/с; контрольные 200 |
| DPI OFF | `perehod-ctl mode off`; те же curl | контрольные 200; YouTube/Discord таймаут (ожидаемо); `tasklist | findstr winws2` пусто; `sc query WinDivert`; `netsh interface tcp show global` (timestamps как до) |
| Kill движка | при активном DPI `taskkill /IM winws2.exe /F` | ≤ 5 с: рестарт/следующий/Direct; интернет не пропадает |
| Kill службы | `Stop-Process -Id (Get-Process perehod-daemon).Id -Force` при активном DPI | winws2 убит Job Object; после старта службы — чистый Direct, остатки убраны |
| Смена сети/сон | переключить Wi-Fi/адаптер (или `--console` с эмуляцией fingerprint); сон/пробуждение | стоп движка, Direct, перевалидация; история по новой сети |
| Античит | скопировать `notepad.exe`→`%TEMP%\vgc.exe`, запустить при активном DPI, закрыть | force_direct + toast; после закрытия сам не включается |
| Битые данные | на копии (`daemon --console --data-dir <temp>`): испортить config/state/профиль | дефолты + notice, остальное работает |
| Память/скорость UI | `Get-Process perehod-ui,perehod-daemon | Select Name,WorkingSet64`; время запуска UI | ≤ 80 МБ суммарно; старт ≤ 1 с |

### 7.3 Telegram-мост
```powershell
& "$env:ProgramData\Perehod\bin\perehod-ctl.exe" telegram status
Get-Process TgWsProxy_windows | Select-Object Id,SessionId,Path
netstat -ano | findstr :1443
Get-ChildItem "$env:LOCALAPPDATA\Perehod\tg-ws-proxy\TgWsProxy_data"
& "$env:ProgramData\Perehod\bin\perehod-ctl.exe" telegram connect   # / disconnect / link (ссылку не в чат!)
```
- SessionId > 0 (сессия пользователя), LISTENING 127.0.0.1:1443, файлы `config.json`, `proxy.log`, маркеры на месте;
  ссылка открывается в Telegram Desktop (владелец): текст + медиа; `Restart-Service perehod-daemon` — ссылка та же;
  kill процесса → watchdog/backoff → Failed после 5 попыток; DPI не затронут; секретов в логах/отчёте нет.
- При наличии ключа INCY (опционально, по желанию владельца, не в чат): CIDR Telegram идёт через proxy-outbound,
  проверить `sing-box`-конфиг/логи; без ключа — только тесты.

### 7.4 Установка/обновление/релиз
- `install.cmd` (UAC) поверх установленной версии → ровно 1 `perehod-ui.exe`, старые закрыты, служба перезапущена,
  конфиг/state/секреты/движки на месте, подбор работает; лог установки без ошибок.
- `build-release.ps1` → zip; распаковка в temp: наличие всех файлов (см. T4.11), `install.cmd`/`uninstall.cmd` в
  корне; размер ~10–12 МБ; запуск `install.ps1` из распакованного zip с `-NoElevate` под не-админом → понятный
  отказ (smoke).
- `uninstall.ps1` (контролируемо, без `-RemoveData`): служба снята, UI/движки остановлены, данные сохранены;
  повторная установка возвращает всё.
- Офлайн: `cargo build --release --offline` и установка без интернета (кэш движков) — при возможности.

### 7.5 Секреты и отчёты
- Скан установленных логов и отчёта: `Select-String` по `dd[0-9a-f]{32}`, `ee[0-9a-f]{32}`, `tg://proxy`,
  `incy://crypt1/`, `signatureCipher`, `uuid`, `password`, `secret` (с учётом benign вхождений — проверять
  контекст) — ничего секретного.
- Распаковать `report-*.zip` в temp: нет `secrets\*`, `TgWsProxy_data`, `config.json`/`proxy.log` tg-ws-proxy,
  `run\sing-box*.json`; есть state/config/services/probes/логи с redaction.
- Репозиторий: `git grep -n -E "incy://crypt1/[A-Za-z0-9_-]{20,}|dd[0-9a-f]{32}|tg://proxy\?"` — пусто (кроме
  тестовых фикстур/тест-вектора, помеченных как фикстуры); секреты не в `.director/*`.
- В чат/отчёты владельцу не выводить ссылку `tg://`, ключ INCY, uuid; ссылку показывать только в UI.

### 7.6 UI (ручная приёмка Директором и владельцем)
- Скриншоты 5 вкладок + окно «Служба не запущена»/онбординг + прогресс подбора; проверить кириллицу, контраст,
  отсутствие обрезки текста, масштаб 100/125/150%; запуск второго экземпляра → 1 процесс + окно поднято; закрытие
  в трей; выход через трей; трей-меню (Открыть, Пауза 30/60, Выкл, Выход); тосты; поля подписки не светят ключ.

### 7.7 Другие сети (Билайн, Ростелеком, ТИС Диалог)
- С текущей машины доступна только домашняя сеть. Попросить владельца (асинхронно): на другой сети/мобильной
  точке доступа (Билайн и т.п.) запустить UI → «Подобрать и включить», дождаться завершения, открыть YouTube и
  Discord, сделать `perehod-ctl diag` и `report` (без секретов) и прислать: сеть/ISP, выбранную стратегию, время
  подбора, результат (OK/FAIL), хвост `diag`; при FAIL — что выбрал Direct/фолбэк. Директор проверяет, что
  подбор не зависает, не помечает всё bad, fail-open работает; при необходимости добавляет профиль/подсказку
  `isp_hints`. Без ответа владельца эти сети помечаются «ждёт ручной проверки» (не блокируют DoD для домашней сети).

---

## 8. Риски и неизвестные

| Риск | Вероятность | Влияние | Митигация |
|---|---|---|---|
| InnerTube/ANDROID_VR изменит ответ (400/403/PO token/без `streamingData`) | Средняя | Высокое (P0) | Fallback-клиенты (ANDROID/IOS/TVHTML5), `Unknown` вместо `Fail`, живой пример `probe_debug`, быстрый фикс клиента; не штрафовать стратегии |
| YouTube watch HTML даёт только `signatureCipher` → 403 | Уже случилось | Высокое | Никогда не брать `signatureCipher`; использовать только прямые `streamingData.*.url` |
| Пробы зелёные, а реальный Discord/YouTube в клиенте не работает (CDN/голос/WSS) | Средняя | Среднее | Добавить CDN-пробу; ручная проверка владельцем в браузере/Discord Desktop; при провале — расширить пробы (WSS-апгрейд/voice) |
| `general-simple-fake` — единственный рабочий на этой сети; на других сетях иначе | Высокая | Среднее | Ранний выход/перебор остальных, история по сети, ручные проверки на 2–3 сетях; `general-simple-fake-alt` не считать рабочим без проверки |
| Повторное «отравление» истории (bad_strategies) | Средняя | Высокое | `Unknown` не штрафует, не более 1 провала за подбор, 2 подряд для bad, миграция history_version, ручной сброс через `ctl`/доки |
| Flowseal выпустит новую версию winws2/Lua (несовместимый API) | Низкая–средняя | Среднее | Pinned 2.0.0 + SHA-256; не обновлять вслепую; новые версии — только через feed после ручной проверки |
| tg-ws-proxy зависит от WS/CF, PyInstaller ловится AV; сессия пользователя | Средняя | Среднее | Запуск через `for_runtime`/WTS, понятные ошибки, watchdog, fail-open; ручная проверка владельцем; альтернативный ассет `_windows_7_64bit` в THIRD_PARTY (не менять пин без решения) |
| UAC/антивирус/SmartScreen блокируют установку/WinDivert | Средняя | Среднее | Понятные сообщения, исключения в доках, UAC-подтверждение владельцем; не обходить защиту |
| Нет ключа INCY — VPN/TUN+WinDivert не проверить живьём | Высокая | Среднее | Фикстуры, `sing-box check`, unit/integration тесты, онбординг; при получении ключа — отдельный live-смоук; fail-open при ошибках |
| Офлайн-сборка: новые зависимости недоступны | Высокая | Среднее | Только существующие workspace-крейты; фиксировать в брифах; кэш крейтов не чистить |
| egui 0.38/wgpu: RAM, DPI-масштаб, кириллица, кракозябры | Средняя | Среднее | Проверка на реальном окне, скриншоты, шрифт (встроенный или ассет с лицензией), лимит RAM; при проблемах — облегчение рендера |
| Конфликты параллельных агентов / падение субагента по лимиту | Средняя | Среднее | Один писатель на файл, последовательные пересечения, атомарные коммиты, Директор доводит/перезапускает |
| Владелец недоступен для ручных проверок (браузер, Telegram, другие сети, UAC) | Высокая | Низкое–среднее | Автоматизировать всё, что можно; UAC — один раз; собрать список шагов и проверять асинхронно; не блокировать остальные фазы |
| Время (многочасовой прогон, переключение контекста) | Средняя | Среднее | Таймлайн с буфером, приоритет P0→P1→P2, P3 по остатку; фиксировать состояние в STATE для продолжения |
| PowerShell-консоль показывает кракозябры (OEM-кодировка) | Высокая | Низкое | Не считать порчей файлов; проверять файлы через `read`/UTF-8; для вывода — `[Console]::OutputEncoding=[Text.Encoding]::UTF8` |

---

## 9. Чек-лист финальной приёмки (отмечает Директор до завершения работы)

- [ ] `scripts\check.ps1` → ALL CHECKS PASSED; тестов ≥ 430; 0 ignored/заглушек; clippy 0 warnings.
- [ ] `cargo build --release --offline` успешен.
- [ ] Проба `youtube_video` (InnerTube ANDROID_VR) проходит на живой сети через DPI: Range 206, ≥ 2 Мбит/с, есть
      тесты на фикстуры/Unknown/fallback.
- [ ] Discord: gateway 200 JSON, CDN 200, STUN OK через DPI; без DPI — таймаут (ожидаемо); тесты валидации.
- [ ] `state.json` вылечен (bad_strategies пуст/актуален), история версионирована; автоподбор выбирает
      `general-simple-fake` без перебора всех 8 и без ложных bad.
- [ ] Подбор: успех ≤ 30 с, отмена/`mode off` ≤ 3 с, прогресс в UI, `cancel_pick` работает; `pick_progress` в
      `get_state`/событиях, обратная совместимость JSON.
- [ ] NetGuard-снапшот до старта движка; `mode off`/kill движка/kill службы → чисто, Direct работает, WinDivert/
      timestamps восстановлены; dirty-start чистит остатки.
- [ ] Telegram: процесс в пользовательской сессии, порт 1443, connect/status/link/disconnect, ссылка стабильна
      после рестарта службы, watchdog/backoff, понятные ошибки; владелец подтвердил текст/медиа (или статус
      «ждёт проверки» честно зафиксирован).
- [ ] UI: один экземпляр (второй запуск поднимает окно), «by Lirege» (заголовок/About/README), 5 экранов,
      прогресс/отмена, онбординг VPN, трей, закрытие в трей, RAM ≤ 80 МБ, скриншоты проверены владельцем/Директором.
- [ ] VPN без ключа: DPI работает, proxy→Failed+Direct, онбординг и фикстурные тесты; `updates.*` честно
      NotAvailable (демо-ключ не тронут, помечено в UI/README).
- [ ] Health/сеть/сон: 2 провала до смены, cooldown, без спама тостов; смена сети/сон → Direct + перевалидация;
      авто-применение best из истории по решению; античит-пауза работает.
- [ ] Крайние случаи (T4.10) проверены: битые config/state/seed, нет прав, гонки IPC, логи/ротация/redaction.
- [ ] Секреты: скан логов/отчётов/репо/чата пуст; `report` zip без секретов и чужих данных.
- [ ] Установка поверх старой версии: 1 UI, служба Running, конфиг/подписка/движки сохранены, DPI работает.
- [ ] `dist\perehod-<ver>-win64.zip` пересобран, состав проверен, README/INSTALL/manual-smoke/THIRD_PARTY/architecture/
      formats актуальны, бренд «by Lirege» везде уместен, лицензии движков/ассетов сохранены.
- [ ] `.director/STATE.md`, `DECISIONS.md`, `BACKLOG.md` обновлены; все принятые задачи закоммичены (`M4: …`);
      `git status` чист (кроме намеренных runtime-артефактов вне git).
- [ ] Владельцу передан краткий итог: что сделано, чем доказано, что осталось на ручную проверку (браузер YouTube/
      Discord, Telegram Desktop, другие сети, опционально ключ INCY).
- [ ] **Особое указание владельца:** по завершении всех работ выключить ПК командой (`shutdown /s /t 30`) —
      только после финального отчёта, коммитов, обновления памяти и сохранения всех файлов; в финальном
      сообщении предупредить владельца о выключении.

---

## 10. Первые действия прямо сейчас (15–20 минут)

1. **Директор — T4.1 (немедленно):** дописать в `crates/core/src/probes/youtube.rs` InnerTube-запрос
   (`POST youtubei/v1/player`, ANDROID_VR) + разбор `streamingData.formats/adaptiveFormats` только с `url` +
   Range 2 МиБ/таймауты/`Unknown`; фикстуры и тесты в `probes.rs`; `cargo test -p perehod-core --offline probes`;
   оформить `services.json` timeout_ms и `docs/formats.md`; проверить примером против winws2 `general-simple-fake`.
2. **Директор — T4.2/T4.3 (следом, 10–15 мин):** JSON-валидация Discord gateway + CDN-проба в `services.json`;
   `history_version` миграция в `common/src/state.rs` (+ тесты) — пока не трогая `orchestrator.rs` (он у агента);
   если миграцию нужно встроить в orchestrator — подготовить патч и внести сразу после приёмки оркестратор-агента.
3. **Приёмка in-flight по мере прихода результатов:** Telegram-агент (готов) → коммит; оркестратор-агент →
   приёмка, `check.ps1`, строка `TelegramRuntime::for_runtime(...)` в `daemon/src/app.rs`, коммит; скрипты-агент →
   приёмка + AST/UTF-8, коммит; UI-агент → приёмка (границы/тесты/single-instance/«by Lirege»), коммит. Обновить
   `STATE.md`/`BACKLOG.md` (T4.1–T4.6) и `DECISIONS.md` (исключение про пробы, InnerTube, история, прогресс/ранний
   выход).
4. **Сборка/установка/live (T4.5):** `check.ps1` → `cargo build --release --offline` → `install.cmd`/`install.ps1`
   (один UAC от владельца, если нужно) → `perehod-ctl pick` (замерить время) → `status`/`diag` → curl YouTube/
   Discord/контрольные через DPI → `mode off` → проверка NetGuard/отсутствия winws2 → `telegram status`.
5. **Параллельно (не блокируясь):** написать владельцу короткое сообщение: что запущено/принято, попросить один
   раз подтвердить UAC (если окно), затем проверить YouTube-видео и Discord (текст+голос) в браузере/клиенте, а
   после T4.6 — Telegram Desktop (текст+медиа). Никаких блокирующих вопросов.

---

## 11. Открытые вопросы владельцу

Блокирующих нет — план исполняется автономно. Неблокирующие (можно отвечать по ходу, не останавливая работу):

1. **Ключ INCY для live-проверки VPN** (опционально): если готовы вставить его позже в UI «Настройки → Подписка»
   (не в чат!), сможем живьём проверить TUN/sing-box и CIDR Telegram; без ключа ограничиваемся фикстурами и
   `sing-box check`, fail-open гарантирован.
2. **Ручные подтверждения** (когда будет удобно): (а) UAC при переустановке — один раз; (б) YouTube-видео и Discord
   (текст + голос) в браузере/клиенте при активном обходе; (в) Telegram Desktop: подтвердить прокси, отправить
   текст/медиа; (г) по возможности — проверка на другой сети/мобильной точке (Билайн/Ростелеком/ТИС Диалог) с
   `perehod-ctl report`.
3. **Брендинг** (допущение, не вопрос): «by Lirege» ставим в заголовок окна/About/трей и подпись README/доков;
   авторство чужих движков не присваиваем, лицензии сохраняем. Если нужен другой формат подписи — поправим одной
   правкой.
