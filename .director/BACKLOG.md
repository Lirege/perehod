# Perehod — бэклог

Статусы: Todo / В работе / На приёмке / Готово / Блокер. Задачи берутся сверху вниз с учётом зависимостей.

| ID | Этап | Задача | Зависит от | Статус | Примечание |
|---|---|---|---|---|---|
| T0.1 | M0 | Тулчейн + скелет Cargo workspace, `scripts/check.ps1`, `.gitignore`, `rust-toolchain.toml` | — | Готово | принято, `check.ps1` зелёный |
| T0.2 | M0 | Бутстрап репозитория: AGENTS.md, `.director/*`, скиллы, git init, очистка OpenCode | — | Готово | Директор |
| T0.3 | M0 | Spike A: zapret/Flowseal (winws2, пресеты, аргументы, teardown, лицензия) → `docs/research/zapret.md` | T0.1 (файлы) | Готово | принято; pin 2.0.0, схема StrategyProfile, валидатор |
| T0.4 | M0 | Spike B: INCY-подписка → sing-box → `docs/research/incy.md` | T0.1 (файлы) | Готово | принято; crypt1 декодируется, sing-box v1.14.11, pin/решения |
| T0.5 | M0 | Spike C: tg-ws-proxy → `docs/research/tg-ws-proxy.md` | T0.1 (файлы) | Готово | принято; v1.12.0, SHA-256, контракт адаптера |
| T0.6 | M0 | `docs/architecture.md` + `docs/formats.md` + `docs/testing.md` из PLAN | T0.1 | Готово | Директор (субагент упал по лимиту модели); сведено из PLAN/DECISIONS/research |
| T0.7 | M0 | Seed-профили M1 из пресетов Flowseal (ipset off) | T0.3 | Готово | принято; 8 профилей + SCHEMA-NOTES, сверка с bat 2.0.0 |
| T0.8 | M0 | `docs/THIRD_PARTY.md` (лицензии и пины движков/списков) + `assets/seed/engines.json` | T0.3–T0.5 | Готово | Директор; wintun 0.14.1 проверен локально, пины 4 движков |
| T1.1 | M1 | `common`: модели, форматы, IPC-сообщения + тесты | T0.6 | Готово | принято; 63 теста, +`assets/seed/services.json` (Директор) |
| T1.2 | M1 | `win`: job supervisor, pipe-сервер, NetGuard, DPAPI, NLM-события | T1.1 | Готово | принято; 58 тестов; NLM-события не реализованы (polling сети в daemon) |
| T1.3 | M1 | `core`: state machine, policy, classifier, scoring (mock-движки) | T1.1 | Готово | принято; 70 тестов core (22 orchestrator), gate ждёт T1.2 |
| T1.3d | M1 | `core::dpi`: валидатор `StrategyProfile` + компилятор argv winws2 + golden-тесты | T1.1 | Готово | принято; 24 теста, 8 golden argv |
| T1.4 | M1 | `engines::dpi`: супервизор winws2 + установщик движков (SHA-256) | T1.1, T1.3d | Готово | принято; 27 тестов; `zip` 9.10.1; job-обёртка — в T1.6 |
| T1.5 | M1 | `core::probes`: http, youtube_video, discord_gateway, udp_stun, классификатор | T1.1 | Готово | принято; curl.exe-транспорт, mock-тесты, 97 тестов core |
| T1.6 | M1 | `daemon`: служба + `--console`, конфиг, логи, wire всего | T1.2–T1.5 | Готово | принято; 38 тестов (+smoke процесса), fix busy-loop в win/pipe |
| T1.7 | M1 | `ui`: egui + tray (Статус, Сервисы, Диагностика), IPC-клиент | T1.1 | Готово | принято; 34 теста, eframe 0.38 (wgpu), визуально не проверено |
| T1.8 | M1 | `ctl`, `scripts/install.ps1`, `docs/manual-smoke.md`, приёмка M1 с владельцем | T1.6, T1.7 | Готово (код) / ждёт ручной приёмки | 17 тестов ctl; `--install-engines`; install/uninstall.ps1 (AST ok); manual-smoke.md |
| T2.1 | M2 | Proxy-адаптер sing-box + подписка INCY → outbounds + тесты | T1.6, T0.4 | Готово | core::subscription, win::secrets, engines::proxy, RuntimeProxy + IPC/UI; 17+5+3 тестов |
| T2.2 | M2 | Hybrid-маршрутизация (TUN, правила, DoH) + fallback DPI→VPN | T2.1 | Готово | конфиг sing-box проверен `sing-box check` 1.14.11; proxy health 45с; откат Failed+Direct |
| T2.3 | M2 | Telegram-адаптер tg-ws-proxy + UI-карточка + фолбэк по CIDR | T1.6, T0.5 | Готово | engines::telegram (5 тестов), daemon telegram_runtime, IPC, UI кнопки/ссылка, CIDR через proxy |
| T2.4 | M2 | Приёмка M2 (VPN-фолбэк, Telegram, откаты) | T2.1–T2.3 | Готово (код) / ждёт ручной приёмки | автотесты зелёные; ручные шаги — `docs/manual-smoke.md` §3–4 |
| T3.1 | M3 | Каталог сервисов + общие списки (Re:filter/geosite), QUIC, IPv6 | T2.4 | Готово (частично) | каталог 19 сервисов; QUIC `apply_quic_policy` + 3 теста; античиты (Toolhelp32 + tick + тест); Re:filter/geosite и IPv6-политика — задел (нет сети) |
| T3.2 | M3 | Feed/updater (Ed25519, A/B-слоты, откат), установщик для друзей | T2.4 | Готово (частично) | `engines::feed` (Ed25519 ring, A/B, rollback, 6 тестов) + CLI `--apply-feed/--rollback-feed/--install-feed-engines` (2 теста) + `build-release.ps1` + `INSTALL.md`; сетевой URL/расписание не подключены; ключ feed — демо |
| T3.3 | M3 | Полировка UI, античиты-пауза, LAN-прокси (опц.), релиз для своих | T3.1, T3.2 | Готово (частично) | UI: Telegram + импорт подписки; README/INSTALL/скрипты; LAN-прокси не включён (mixed только 127.0.0.1:2080); визуальная приёмка UI — за владельцем |

## M4 — доводка (план `.director/AUTONOMOUS_PLAN.md`)

| ID | Этап | Задача | Зависит от | Статус | Примечание |
|---|---|---|---|---|---|
| T4.1 | M4 | Проба `youtube_video` через InnerTube ANDROID_VR + fallback, Unknown, тесты | — | Готово | `d82bdbb`, `6b55660`; живой Ok 25–36 Мбит/с |
| T4.2 | M4 | Discord: gateway wss-валидация, CDN-проба, STUN; тесты | — | Готово | `d82bdbb`; живой 200/200/Ok |
| T4.3 | M4 | Миграция `history_version=2` (сброс bad_strategies) | — | Готово | `f84f8a5`; живой notice в логе |
| T4.4 | M4 | Приёмка in-flight (Telegram, оркестратор, скрипты, UI) + Telegram-строка в app.rs | T4.1-T4.3 | Готово | коммиты `38edff2`, `2819754`, `8060b95`, `b112da4` |
| T4.5 | M4 | Сборка/переустановка/живая приёмка DPI, NetGuard, отмена | T4.4 | Готово (код+live); ручное — за владельцем | подбор 8.5 с; YouTube/Discord/контрольные через DPI; `mode off`/Direct ещё проверить |
| T4.6 | M4 | Telegram live: сессия пользователя, порт, ссылка, watchdog, ошибки, секреты | T4.5 | Готово (live) / ждёт Telegram Desktop владельца | `620d785`, `d5b4352`; мост Running, disconnect/connect чисто; CF-прокси через `co.uk` |
| T4.7 | M4 | Fast-pick + прогресс/отмена: IPC + UI | T4.4 | Готово | `6b55660` (IPC/оркестратор/ctl) + `57ea50b` (UI прогресс-бар, «Отменить подбор», поллинг); живой подбор 8.5 с, отмена 16 мс/откат ~1 с |
| T4.8 | M4 | Health/сеть/сон/авто-старт best/грязный старт | T4.7A | Готово | `a24dde6`; живой рестарт службы: авто-применение best за ~9 с, stop чистит Telegram/winws2, kill winws2 → восстановление 23.7 с при работающем Direct |
| T4.9 | M4 | Приёмка UI/UX, «by Lirege», онбординг VPN, скриншоты | T4.7B | Готово (живые скриншоты, single-instance, RAM glow) | ждёт визуального подтверждения владельцем (не блокер) |
| T4.10 | M4 | Надёжность/крайние случаи (kill движка/службы, битые данные, логи/redaction) | T4.9 | Готово (live: kill winws2, stop/start службы, очистка хвостов; unit: битые данные/сеть/античит/redaction) | отчёт без секретов проверен; NetGuard restore проверен |
| T4.11 | M4 | Релиз-архив, zip, install/uninstall, docs, брендинг «by Lirege» | T4.10 | В работе (финальная сборка zip/переустановка) | версия оставлена 0.1.0; `build-release.ps1` offline |
| T4.12 | M4 | P3-фичи по остатку (ручной выбор стратегии/трей-тумблер/метрики и т.п.) | T4.11 | Опционально | решить по остатку времени; приоритет — стабильность |

## M5 — Telegram, единый exe, автозапуск, свои сайты, темы, UX/QA (план `.director/M5_PLAN.md`)

| ID | Этап | Задача | Зависит от | Статус | Примечание |
|---|---|---|---|---|---|
| T5.1 | M5 | Telegram: `enabled=true`, `pool_size=0`, статистика клиента `client_stats/client_seen`, retry `SessionUnavailable`, живое подтверждение | — | Готово | Синтетический MTProto + реальный Telegram Desktop 7.5.4 (CF/H2, `stats.total=9`, UI «Telegram подключён») |
| T5.2 | M5 | Единый `perehod.exe`: UI/`--tray`/`--service`/`daemon`/`ctl`, `service`, `autostart`, сокращения ctl; версия 0.2.0 | T5.1 | Готово | `crates/perehod`; `entry.rs`/`runner.rs`; zip `perehod-0.2.0-win64.zip` (один exe) |
| T5.3 | M5 | Установка/автозапуск: один exe, удаление старых, HKCU Run `Perehod` = `"…\perehod.exe" --tray`, `-NoAutostart`, `uninstall.ps1` чистит Run | T5.2 | Готово | Установка из zip поверх 0.1.0 проверена; `uninstall.ps1` вживую не запускался |
| T5.4 | M5 | Свои сайты/приложения: IPC, `custom-sites.json`, sync-блок hostlist, UI-форма/список/тумблер/проверка/удаление | T5.2 | Готово | Живой тест `patreon.com` (SNI-блок → доступен), выкл/вкл, удаление; редактирование записи не реализовано |
| T5.5 | M5 | QUIC-политика: `set_quic_policy` + `get_state.quic_policy` + UI-сегмент + пере-применение | — | Готово | Живой тест `block_udp443` → `--lua-desync=drop` в winws2 |
| T5.6 | M5 | Темы Dark/Light/System, `ui-settings.json`, синхронизация темы заголовка окна | T5.2 | Готово | Проверено кликами/скриншотами (125% масштаб) |
| T5.7 | M5 | Кнопки/UX: управление службой через UAC, «Остановить обход» с подтверждением, «Повторить подключение», спиннеры, подтверждения, AccessKit, скрытый старт/трей | T5.2 | Готово | Живые проверки restart/stop/start службы, fail-open, `--tray`; трей-меню не прокликивалось |
| T5.8 | M5 | Живой QA и исправление багов | T5.1–T5.7 | Готово | Исправлены: тосты (M5-BUG-01), «Выкл»→«Авто» (M5-BUG-02), заголовок окна (M5-BUG-03); `docs/qa/M5-REPORT.md`, `M5-BUGS.md` |
| T5.9 | M5 | Документация, память, релиз, пуш на GitHub | T5.8 | Готово | Документы и QA обновлены (`docs/qa/M5-*`, 595 тестов); репозиторий https://github.com/Lirege/perehod (публичный, main), релиз v0.2.0 с zip |
| T5.10 | M5 | Follow-up (мелкое): подсказка NetGuard в «Диагностике» при отсутствии снапшота; редактирование своих записей; живой тест трея/системной темы | — | Todo | Не блокирует готовность M5 || T5.11 | M5.1 | Устойчивость автоподбора: `general-mixed`, защита истории от отравления, авто-старт полного подбора при отсутствии/провале best; релиз 0.2.1 | T5.8 | Готово | 597 тестов; живой прогон 0.2.1 и симуляция отравленной истории (восстановление 37.6 с); GitHub release v0.2.1 |
## M6.0 «Надёжность и диагностика» (0.3.0) — план `.director/M6_VISION.md` §8

| ID | Задача | Зависит | Статус | Примечание |
|---|---|---|---|---|
| T6.0.1 | UI-рефакторинг: `app.rs` → `panels/*` + `widgets/*` без изменения поведения | — | Готово | `7f25e1f`: 4287 → 751 строка; 89 unit + 13 integration зелёные |
| T6.0.2 | `win::netdiag` + `core::diagnose` + CLI `diagnose` | T6.0.3 | Готово | `6da26f9`: L0–L8, `BlockerClass`, IPC `diagnose`, `ctl diagnose`, 17 фикстур; live — в 0.3.0 |
| T6.0.3 | Пробы v2: тайминги `curl -w`, `family`, `HttpResponse.timings` | — | Готово | `6da26f9`: `ProbeFamily`, `HttpTimings`, `ProbeResult::Ok.timings`; 645 тестов, `check.ps1` зелёный |
| T6.0.4 | Сетевые профили v2 (SSID/шлюз/DNS/MTU/iface, watcher ≤ 5 с) | T6.0.2 | Готово | `8c5dc42`: `network-profiles.json` v2, watcher 3 с + debounce 1 с, миграция истории, `network_profiles`/`network_rename_profile` IPC; +18 тестов |
| T6.0.5 | Health 2.0, canary 15 с, warm standby, black box (`incidents/`) | T6.0.4 | Готово | канарейка tcp_connect 5/15/30/60 с + ретрай 2 с, NoInternet-пауза без штрафа, warm standby (переключение ≤10 с), `incidents/*.json` (≤20, ≤64 КиБ, redaction), backoff 300→600→1200, поля `health.*`; +21 тест (712 всего) |
| T6.0.6 | NetGuard v2 + preflight-конфликты (чужие VPN/WinDivert) + защита опасных IPC | T6.0.2 | Готово | `776dfcb`: NetSnapshot v2 + restore (DNS/MTU/routes/QoS/TCP), `netguard-snapshot.json` crash-recovery, preflight (`preflight_warnings`), `Forbidden` для 8 опасных методов; 748 тестов, `check.ps1` зелёный |
| T6.0.7 | Очередь reapply + Custom Sites 2.0 (update/import/export, UI после T6.0.1) | — | Готово | `49de488`: `ReapplyQueue` (last wins, приоритет сети, после pick), `custom_sites.update/import/export/presets`, лимит 2000 доменов, UI inline-редактирование/импорт/экспорт/пресеты/подсказка IP-блок; 769 тестов |
| T6.0.8 | Feed v2: Ed25519 ключи, профильные паки (фундамент) | — | Готово | `6de6c3e`: реальный Ed25519-ключ (приватный seed — `%LOCALAPPDATA%\Perehod\keys\feed-ed25519.seed`), `--feed-keygen/--sign-feed/--apply-profile-pack/--rollback-profile-pack`, `FeedPayload` v2 + `ProfilePackStore` A/B, `load_seed` мержит активный пак |
| T6.0.9 | QA и релиз 0.3.0 | T6.0.1–T6.0.8 | Готово | релиз 0.3.0 (771 тест), live-QA на сети владельца, `docs/qa/M6-REPORT.md`, 4 бага найдены/исправлены (B1–B4), GitHub release v0.3.0 |
| S1 | Спайк: IPv6-обход winws2 | — | Готово | Go с ограничениями: в сети владельца IPv6 не работает; `--filter-l3=ipv6` ок, `--wf-l3` no-op; `docs/research/m6-spikes-ipv6-applist.md` |
| S2 | Спайк: Cloudflare WARP (usque/WG) в сети владельца | — | Готово | Go с ограничениями: usque v5.0.0 socks QUIC 53–57 Мбит/с, 100% за 6.5 мин, Instagram/Facebook 200; WG handshake не прошёл; `docs/research/m6-spike-s2-warp.md` |
| S3/S4/S8 | Спайки: rustls офлайн, speedtest-эндпоинты, curl-тайминги | — | Готово | `docs/research/m6-spikes-short.md`: S3 Go (rustls 0.23.49+webpki-roots офлайн, DoH p50 34–119 мс), S4 Go с ограничениями (Cloudflare 10MB 39–56 Мбит/с + Cachefly fallback), S8 Go с ограничениями (reqwest офлайн нет) |
| S5 | Спайк: MTU/TCP/QoS эффект (A/B, откат) | — | Готово | No-Go для оптимизаций (эффекта нет; autotune disabled −64.5%, timestamps=disabled ломает Discord); Go только диагностика/сброс (MTU при PMTU<MTU, autotune→normal); CF __down 429 Retry-After 3053 → Cachefly fallback; `docs/research/m6-spikes-s5.md` |
| S6 | Спайк: новые профили Flowseal main + `hostlist-auto` | — | Готово | Go с ограничениями: новых профилей в main нет, ALT14/ALT4 ломают Discord (только фрагменты low-priority в T6.2.2), `hostlist-auto` No-Go для дефолта (ложно ломает сайты); `docs/research/m6-spikes-s6-profiles.md` |
| S7 | Спайк: per-app фильтрация winws2 (`--applist`) | — | Готово | No-Go на 2.0.0 (v1.0.7); работает на Flowseal main v1.0.9 (exclude/only, CPU ~1%, +7–12 мс); `docs/research/m6-spikes-ipv6-applist.md` |
## M6.1 «Оптимизация пинга и интернета + новая Главная» (0.4.0) — план `.director/M6_VISION.md` §8

| ID | Задача | Зависит | Статус | Примечание |
|---|---|---|---|---|
| T6.1.1 | `core::metrics` + хранилище (JSONL/latest/baselines) + IPC `metrics.get_state/history/compare` | — | Готово | `be8e65d`: типы `common::metrics`, формулы (R-7, джиттер, 24 бакета, grade A–F, quality 0..10, score_v2, compare), `MetricsStore` (2 МиБ×.1/.2, ≤500, 90 дн, компактация), IPC+`ctl metrics`; 807 тестов |
| T6.1.2 | Пинг-набор (ICMP/TCP/HTTP, 8–12 замеров, v4/v6, gateway, свои цели) | T6.0.2, T6.1.1 | Готово | `ping-runtime` backends: seed `latency-targets.json`, `common::ping`/`core::ping`/`SystemPingBackend`, fallback ICMP→TCP, quick-бюджет 9 с; +тесты (857 всего) |
| T6.1.3 | Скорость и bufferbloat (curl -w, Cloudflare 10MB + Cachefly fallback, 429/Retry-After, idle/loaded) | T6.1.1, S4 | Готово | `e72472a`: seed `speedtest-endpoints.json`, `common::speed`/`core::speed`/`SystemSpeedtestBackend`, 429→cooldown+Cachefly, quick 1MB/4s, bufferbloat grade; +тесты (926 всего) |
| T6.1.4 | Маршрут, PMTU, Wi‑Fi (traceroute, PMTU binary search, MTU, signal/band/channel, read-only) | T6.0.2 | Готово | `netprobe`: `run_mtu_probe` (рекомендация только при PMTU<MTU), `tracert` парсер RU/EN, `wifi_info` (signal/band/channel/link); live — в QA |
| T6.1.5 | DNS-бенчмарк (системный vs DoH на rustls+webpki-roots; p50, успех, подмена; без изменений системы) | T6.1.1, S3 | Готово | `e72472a`: seed `dns-providers.json`, wire-парсер, `DohClient` (rustls 0.23.49+webpki-roots 1.0.12, keep-alive), `run_dns_benchmark` (mismatch/spoof/бюджет 12 с); +5 пакетов lock |
| T6.1.6 | Качество стратегии v2 (pass + RTT/джиттер/throughput, 2-й кандидат в бюджете, score_v2, pick ≤ 20 с) | T6.1.2, T6.1.3 | Готово | `9feda46`: `candidate_score_v2`, топ-2 прошедших, порог 7 с, бюджет 20 с с clamp таймаутов, `best_score_v2`/`PickProgress.score_v2`; 937 тестов |
| T6.1.7 | Движок оптимизации (proposal/plan/apply/keep/rollback, 120 с авто-откат; S5: только диагностика/сброс, MTU при PMTU<MTU, QUIC/стратегия) | T6.0.6, T6.1.4, T6.1.6 | Готово | `c8c5ec6`+`2ca52b6`: core планировщик/эффект/engine + daemon runtime/actions/валидация quick/авто-откат/таймер 60/120 с/crash-recovery/optimize store/`ctl optimize`; 1039 тестов |
| T6.1.8 | IPC/CLI оптимизации и метрик (`metrics.run`+события+runtime, `optimize.*`, `ctl measure/ping/dns bench/optimize`) | T6.1.1–T6.1.7 | Готово | `52f91dc` (runtime замеров/CLI) + `2ca52b6` (`optimize.*`/события/`ctl optimize plan/apply/keep/rollback/status`); 1039 тестов |
| T6.1.9 | UI-вкладка «Оптимизация» (сводка, пинг/скорость/DNS/стратегия/серверы/рекомендации/история, Painter-графики) | T6.0.1, T6.1.8 | Готово | `55a2645`: 6-й раздел, все блоки §5.6, Painter-графики, apply/keep/rollback/таймер, история/compare, монитор 60 с; +58 тестов (1097) |
| T6.1.10 | Новая Главная + сценарии v1 (`scenarios.json`, подтверждение, маппинг) + компакт 360×132 | T6.0.1, T6.1.8 | Готово | `1f6f609`+`ba6c22d`: backend сценариев (preview/apply/protected/direct-return), UI hero-тумблер, чипы сценариев/сервисов, лента событий, компакт 360×132, трей «Проверить связь/YouTube» |
| T6.1.11 | Онбординг + «Проверка сайтов» + `ui-settings` v2 (accent/onboarding/compact) | T6.1.10, T6.0.2 | Готово | `1f6f609`: мастер 6 шагов (diagnose, сценарий, первый запуск, Telegram), «Проверка сайтов» на Главной/Диагностике, ui-settings schema 2 + 4 акцента + миграция, кнопка «Экспорт для телефона» |
| T6.1.12 | QA и релиз 0.4.0 (A/B цифры, `docs/qa/M6-REPORT.md`, zip 0.4.0) | T6.1.1–T6.1.11 | Готово | 1148 тестов; live-QA 0.4.0; `docs/qa/M6-METRICS.md` + `M6-REPORT.md`; исправлен B5 (ложная «подмена DNS»); GitHub release v0.4.0; hotfix 0.4.1 (B6 UI deadlock при старте) |
## M8 «Mobile» — Android/iOS (дополнение владельца 31.12.2026) — план `.director/MOBILE_PLAN.md`

| ID | Задача | Зависит | Статус | Примечание |
|---|---|---|---|---|
| S9 | Спайк: mobile-core/libbox/сборка/FFI | — | Готово | Go с ограничениями: libbox только из тега (Go 1.26.12, gomobile fork, NDK r28, JDK 17); Phase 0 Go (шаблон JSON проверен sing-box 1.14.11); mobile-core C ABI прототип ок; Android — CI ubuntu / локально тулчейн; `docs/research/mobile-spike.md` |
| S10 | Спайк/исследование: iOS, сторы, GPL/лицензии | — | Готово | Mac+Xcode, Apple Dev как организация (5.4 VPN, 99 $/год), entitlement packet-tunnel-provider, App Groups; каналы TestFlight/Ad Hoc/самосборка; GPLv3/App Store — юр. оценка; чек-лист в `docs/research/mobile-spike.md` |
| T8.0.1 | `crates/mobile-core` + C ABI (INCY/crypt1 → sing-box JSON) | S9 | Готово | `414ae43`: мобильный билдер (шаблон прошёл `sing-box check`), офлайн-разбор подписки (`incy_key`/`response`/`links`/`singbox_json`), C ABI 6 функций, GPL-3.0; 15 тестов; +`parse_subscription_response` в core |
| T8.0.2 | Экспорт для телефона (Windows): `ctl mobile export` / IPC / UI | T8.0.1 | Готово | `414ae43`: IPC `mobile.export_profile` (sensitive, DPAPI-подписка + seed + свои сайты), `ctl mobile export [--out] [--force] [--json]`; UI-кнопка — позже (T6.1.10/Настройки); живой импорт в SFA/SFI — владелец |
| T8.0.3 | Android-приложение: каркас/UI/хранение секрета | S9, T8.0.1 | Готово | T8.0.3a (каркас+CI) + Android CI зелёный (run 53213350147, 9 jobs success): setup-android@v4, generic Result; APK debug universal 101 МиБ (SHA-256 68cdd76f…83e2) в `%LOCALAPPDATA%\Temp\perehod-diag\m8-android\apk-final\`; живой VPN на устройстве — T8.0.5 |
| T8.0.4 | Android `VpnService` + libbox, маршруты, fail-open, per-app | T8.0.3, S9 | Todo | libbox pinned v1.14.11 (GPLv3) |
| T8.0.5 | Android QA и релиз **0.8.0** (`v0.8.0-android`) | T8.0.4 | Todo | APK в GitHub Releases, `docs/qa/MOBILE-REPORT.md`; живой тест — владелец/устройство |
| T8.1.1 | iOS-приложение: SwiftUI + NetworkExtension + libbox, CI unsigned | S10, T8.0.1, T8.0.2 | Готово (исходники+CI) | `mobile/ios/**` (SwiftUI 4 экрана, Keychain, mobile-core C ABI, PacketTunnelProvider+LibboxBridge, NETunnelProviderManager, XcodeGen, entitlements, README), `.github/workflows/ios-build.yml` (macos-15: mobile-core xcframework, libbox-xcframework v1.14.11, ios-unsigned); локально не компилировалось (нет Mac/Xcode) — проверка в CI/на Mac; T8.1.2 — после Apple Dev |
| T8.1.2 | iOS QA и релиз **0.9.0** (`v0.9.0-ios`) | T8.1.1, Apple Dev | Todo | TestFlight/sideload/App Store — решение владельца |
| T8.2.1 | Паритет 1.0 (WARP, полный туннель, диагностика, EN) | M6.3, T8.0, T8.1 | Todo | M9 / 1.0.0 multi-platform |
## M6.2 «Умный обход: конструктор, IPv6, DNS-щит, паспорт» (0.5.0) — план `.director/M6_VISION.md` §8

| ID | Задача | Зависит | Статус | Примечание |
|---|---|---|---|---|
| T6.2.1 | Схема/компилятор/валидатор v2 (`l3`, `app_filter`, `ip_ttl`/`ip6_ttl`, golden argv) | S1/S7, T6.0.3 | Готово | `9101570`: l3→`--filter-l3` (v6 раньше any), ip_ttl/ip6_ttl, app_filter (exclude/only/unknown), sld/midhost/tcp_md5/zero256/quic_upgrade; golden 9 профилей без диффа; applist только в компиляторе (на 2.0.0 runtime заблокирован) |
| T6.2.2 | Библиотека фрагментов `assets/seed/fragments/*.json` (9 профилей + курируемые main) | T6.2.1, S6 | Готово | 30 фрагментов (`FragmentDef`, provenance/priority/tags), загрузчик `core::fragments`, все валидны/компилируемы; +20 тестов (1168) |
| T6.2.3 | Конструктор стратегий + микро-подбор (`strategy/*`, `compose_recipe`, `history_version=3`, preview/recompose, бюджет ≤20 с) | T6.2.2, T6.1.6, T6.0.5 | Готово | `94489e2` (ядро) + T6.2.3b: daemon init фрагментов/`register_profile`, IPC `strategy.fragments/preview/recompose`, `get_state.strategy_composition`, `ctl strategy`, UI состав/конструктор/предпросмотр; 1201 тест |
| T6.2.4 | IPv6 end-to-end (v6-фрагменты, family-пробы, `prefer_ipv4`, UI-статус) | T6.2.1, S1, T6.2.5 | Готово | 1306 тестов: `ipv6_policy` (auto/system/prefer_ipv4), детект `ipv6_working`, AAAA-хук DNS-щита, 2 экспериментальных v6-фрагмента (гейт по рабочему IPv6), `ipv6.status/set_policy` IPC, `ctl ipv6`, UI статус/политика; фикс deadlock (`try_sync_ipv6_policy`); v6-обход e2e не проверен (нет v6-сети) |
| T6.2.5 | DNS-щит (DoH rustls, локальный резолвер, кэш, fallback, poison-check, AAAA-политика, NetGuard, watchdog, `dns.*`, UI) | T6.0.6, S3 | Готово | 1252 теста: `DnsShield` (UDP/TCP 127.0.0.1, кэш 30..3600/LRU, AAAA-политика, DoH→DoH→система, poison bogus/mismatch), `Config.dns_guard`, `dns.*` IPC (sensitive), `netsh` DNS/откат/краш-восстановление/watchdog fail-open, события `dns.state`/тема `dns`, `ctl dns`, UI блок DNS; live — Директор |
| T6.2.6 | Интернет-паспорт (`passport.scan`, классификация, кэш по профилю, CLI/UI) | T6.0.2, T6.0.4, T6.2.3 | Готово | 1285 тестов: `common/core::passport` (каталог+свои сайты, fast ≤45 с/full ≤115 с, сводка/рекомендации, txt-экспорт), кэш `passport/<network_id>.json` (3 отчёта), `passport.scan/get/export/invalidate` + события/тема, `ctl passport scan/show/export`, UI «Паспорт сети» в Диагностике; live — Директор |
| T6.2.7 | Per-app обход (`app_filter`, процессы) | T6.2.1, S7 | Todo | S7: No-Go на пине 2.0.0 (v1.0.7), работает только на Flowseal main v1.0.9 — обновление пина отдельным решением; при 2.0.0 фича не включается |
| T6.2.8 | Игровой режим + QoS (эксперим.) | T6.2.7, T6.1.7, S5 | Todo | S5: QoS No-Go (только диагностика) |
| T6.2.9 | Центр диагностики UI + Telegram Smart | T6.0.2, T6.2.5, T6.2.6, T6.2.3 | Готово | 1330 тестов: `telegram_health` (CF-фронты kws*.домен, curl/TCP, кэш 120 с, `TelegramSmartStatus`/тексты §6.7), свой CF-домен (валидация, config.json+бэкап+перезапуск моста с сохранением secret), IPC `telegram.smart_status/health_check/set_cf_domain`, `diagnostics.incidents_recent`; UI Telegram (статусы/health/домен) и Центр диагностики («Проверить всё», «Почему не работает?» с diagnose L0–L8/действиями/деталями/копированием, техблоки, инциденты, обновления M7) |
| T6.2.10 | QA и релиз 0.5.0 | T6.2.1–T6.2.9 | Готово | 1330 тестов; live-QA 0.5.0 (IPv6 сломан→prefer_ipv4, DNS-щит, 32 фрагмента, паспорт fast, Telegram Smart); релиз v0.5.0; T6.2.7/8 ограничены S7/S5 |