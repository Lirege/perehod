# Perehod — финальный план проекта

Дата: 27.12.2026. Рабочее название: **Perehod** («Переход»). Канон: `C:\Users\gents\dev\perehod`.
Статус: план заморожен; следующий шаг — M0 в build-режиме (Директор + исполнители).

## 0. Ответы владельца (зафиксировано)

| Вопрос | Ответ | Что из этого следует |
|---|---|---|
| VPN | Куплен ключ INCY, вставлен в INCY | Свои VPS на старте не нужны. Приложение поддерживает импорт подписки INCY (и стандартных подписок/ссылок); sing-box использует её как VPN-фолбэк. INCY не встраиваем и не модифицируем. |
| ISP для проверок | Билайн, Ростелеком, ТИС Диалог | Целевые сети для seed-профилей и ручных проверок; автоподбор остаётся универсальным. |
| Telegram | Только текст/медиа на ПК (без звонков и телефона); взять готовый обход с GitHub | Модуль = управляемый компонент `tg-ws-proxy` (Flowseal) как внешний процесс + ссылка `tg://`; фолбэк — маршрут CIDR Telegram через подписку. |
| Стек | Rust, полный вайбкод, Директор + ИИ-исполнители | Один язык: служба, UI (egui), CLI. Код пишут исполнители; Директор ведёт, проверяет, принимает. |
| ОС | Windows 10/11 x64 | WinDivert/winws2, wintun, именованные каналы, служба Windows. |
| Открытость | Open source «для своих», непубличный, из чужих наработок | Лицензии чужих компонентов сохраняем, бинари не коммитим; публичной рекламы/продажи нет. |
| Покрытие | Всё, что не работает в РФ, по максимуму | Каталог сервисов + общие списки (Flowseal general, Re:filter, geosite) + автоподбор; VPN-фолбэк для IP-блоков. |
| Сроки | Без жёстких дат; этапы с приёмкой | M0 → M3, каждая задача с критериями приёмки и доказательствами. |

## 0.1. Окружение и очистка (первый шаг в build)

- Канон проекта: `C:\Users\gents\dev\perehod` (отдельная папка; не `C:\cs2` и не OneDrive).
- Из глобального конфига OpenCode (`C:\Users\gents\.config\opencode`) удаляется всё, что относится к прошлому
  проекту FocusPilotRPG/CS2/Tasker: `assistant\`, `skills\focuspilot-context`, `skills\fp-*`, `agents\assistant.md`,
  `tasker-agent-token`, `opencode.json.bak-tasker`, MCP-сервер `tasker` в `opencode.json`, старый `AGENTS.md`.
  Вместо них — новый глобальный `AGENTS.md` (Директор Perehod). `service.json` и MCP `browse` не трогаются.
- Скрипт очистки: `C:\Users\gents\.opencode\plan\perehod\cleanup.ps1` (запускается один раз при бутстрапе).
- На машине уже есть `C:\zapret` (дистрибутив Flowseal: `general*.bat`, `bin`, `lists`) — живой образец для Spike A.
  Также в `C:\` есть `C:\Happ` (сторонний клиент) — не трогаем.
- Rust-тулчейн (`C:\Users\gents\.cargo`, `C:\Users\gents\.rustup`) присутствует; проверить `rustc/cargo` и MSVC-линкер в T0.1.

## 1. Продукт

**Perehod** — лёгкое нативное Windows-приложение, которое для каждого сервиса/потока само выбирает маршрут
(напрямую → обход DPI → VPN-узел из подписки → Telegram-мост), проверяет реальную работоспособность
и при любом сбое возвращает Direct так, чтобы обычный интернет не ломался.

**Не-цели:** свой VPN-протокол и свои серверы (на старте), мобильные ОС, macOS/Linux, публичный коммерческий сервис,
замена/форк движков zapret или sing-box.

## 2. Ключевые инварианты

1. **Fail-open.** Любая авария обхода (падение движка, плохая стратегия, смена сети, сон) → возврат в Direct.
   Интернет не должен умирать никогда.
2. **Opt-in по сервисам.** Обход только для выбранных сервисов/списков. Широкие ipset-фильтры
   (Cloudflare/Google/AWS и т.п.) по умолчанию выключены; hostlist-first.
3. **Транзакции.** Снапшот → стоп старого → проверка чистоты → старт нового → готовность → пробы → коммит/откат.
4. **Честные пробы.** Проверяем сценарий (видео с googlevideo, gateway/голос Discord, контрольные сервисы),
   а не HTTP 200. Стратегия не может стать активной при красной контрольной пробе.
5. **DPI-режим самодостаточен.** Обход DPI работает без VPN/подписки/Telegram. Падение прокси-движка не ломает DPI.
6. **Никаких .bat.** Стратегия = версионированный JSON-профиль; аргументы движка генерирует адаптер.
7. **Секреты** (ключ/подписка INCY и пр.) — только в DPAPI-хранилище на машине пользователя; не в git, логах, отчётах, чатах.
8. **Наблюдаемость.** У каждого решения есть причина в событии/логе и в UI. Телеметрии нет.

## 3. Архитектура

```
UI perehod-ui.exe (не-admin: egui + tray)
   │  named pipe \\.\pipe\perehod-daemon-v1 (JSON-lines, ACL)
   ▼
perehod-daemon.exe — служба Windows (SYSTEM) / --console для разработки
 ├─ Orchestrator / Policy / State Machine   (perehod-core: чистая логика, без WinAPI)
 ├─ Probe Engine + Health Monitor           (perehod-core::probes)
 ├─ NetGuard                                (perehod-win: снапшот сети, restore, SafeMode)
 ├─ Supervisors (job objects)               (perehod-win)
 ├─ DPI adapter   → winws2.exe (zapret)     (perehod-engines::dpi)
 ├─ Proxy adapter → sing-box.exe            (perehod-engines::proxy)
 ├─ Telegram adapter → tg-ws-proxy          (perehod-engines::telegram)
 └─ ConfigStore (DPAPI) · Logs · Feed/Updater (позже)
```

### Режимы трафика

| Режим | Этап | Как идёт трафик |
|---|---|---|
| Direct / Off | M1 | напрямую; ничего не запущено |
| DPI | M1 | winws2 (WinDivert) маскирует пакеты только по hostlist/узким ipset целевых сервисов |
| Proxy (TUN) | M2 | sing-box TUN: proxy-сервисы → outbound подписки; DPI-сервисы → direct (их пакеты по-прежнему видит WinDivert); protected/RU → direct; DNS через sing-box (DoH) |
| Telegram | M2 | tg-ws-proxy: локальный мост + ссылка `tg://`; фолбэк — CIDR Telegram через proxy-outbound |
| Hybrid | M2 | всё вместе; TUN не перехватывает DPI-цели (sing-box rule → direct outbound) |

Примечание M2: если тест покажет конфликт TUN+WinDivert — переходим на include-routes (TUN только для
proxy-целей) через `route.routes`/ручные маршруты; решение принимается по результатам спайка.

## 4. Репозиторий и краты

```
C:\Users\gents\dev\perehod\
  AGENTS.md  Cargo.toml  rust-toolchain.toml  .gitignore
  crates/
    common/     # модели данных, IPC-сообщения, константы, коды ошибок
    core/       # policy, state machine, scoring, classifier, компилятор winws2-аргументов, конфиг sing-box, probes
    win/        # служба, pipe-транспорт, job supervisor, NetGuard, DPAPI, NLM-события, single instance, autostart
    engines/    # адаптеры dpi/proxy/telegram, feed/updater
    daemon/     # bin perehod-daemon.exe (служба + --console)
    ui/         # bin perehod-ui.exe (egui + tray-icon)
    ctl/        # bin perehod-ctl.exe (status/start/stop/probe/report)
  assets/       # icon.ico, seed/services/*.json, seed/profiles/*.json, seed/feed.json
  scripts/      # install.ps1 uninstall.ps1 check.ps1 dev-run.ps1
  docs/         # architecture.md ipc.md formats.md testing.md manual-smoke.md research/*.md THIRD_PARTY.md
  .director/    # MASTER.md PLAN.md STATE.md DECISIONS.md BACKLOG.md (в git)
  .opencode/skills/  # perehod-context, dir-*, exec-*
```

Зависимости (стартовый набор, новые — только с согласия Директора): `tokio`, `serde`, `serde_json`,
`windows`, `windows-service`, `tracing`, `tracing-appender`, `thiserror`, `anyhow`, `sha2`, `hex`,
`reqwest` (rustls, без системного OpenSSL), `ed25519-dalek`, `eframe`/`egui`, `tray-icon`, `image`.
Пути к бинарям движков — `%ProgramData%\Perehod\engines\<name>\<version>\...` (dev-override в конфиге).

## 5. Контракты и форматы

### 5.1 ServiceDef (feed/services.json)
```json
{
  "id": "youtube",
  "title": "YouTube",
  "enabled_default": true,
  "domains": ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com"],
  "ips": [],
  "ports": [443, 80],
  "probes": [
    {"kind": "http", "name": "web", "url": "https://www.youtube.com/", "timeout_ms": 4000},
    {"kind": "youtube_video", "name": "video", "timeout_ms": 10000, "min_mbps": 2.0}
  ],
  "policy": {"prefer": "dpi", "proxy_fallback": true, "protected": false}
}
```
Protected-сервисы (по умолчанию: OpenCode `opencode.ai`, GitHub, Yandex, Госуслуги, Steam) имеют
`"protected": true` и никогда не попадают под desync; их пробы обязательны для любой активной стратегии.

### 5.2 StrategyProfile (seed/profiles/*.json)
```json
{
  "id": "general-tcp-fake-split",
  "engine": "winws2",
  "title": "General: fake+split (hostlist)",
  "for_services": ["youtube", "discord", "general"],
  "isp_hints": ["beeline", "rostelecom", "tis-dialog"],
  "filters": [
    {"proto": "tcp", "ports": [80, 443], "hostlist": "list-general.txt",
     "desync": ["fake", "split2"], "opts": {"autottl": 2, "fooling": "md5sig", "repeats": 8}}
  ],
  "raw_args": null
}
```
Точная схема `filters`/`opts` и компиляция в аргументы winws2 — по результату Spike A (docs/research/zapret.md).
`raw_args` — только для отладки/спайков, в feed запрещён. Валидатор запрещает профили без hostlist-фильтров
для целевых сервисов и любые фильтры на protected-домены.

### 5.3 Пробы
```
ProbeResult = Ok { latency_ms, mbps: Option<f32> } | Fail { class, latency_ms } | Unknown
class = Dns | TcpReset | Timeout | Tls | Http | Throttled | Udp | Engine
```
Виды: `http` (GET, TLS-хендшейк + HTTP-ответ ≤ 499), `youtube_video` (получить videoplayback URL тестового
ролика и скачать Range 2 МиБ; порог pass ≥ 2.0 Мбит/с, degraded 0.5–2.0, fail < 0.5/таймаут),
`discord_gateway` (GET `https://discord.com/api/v9/gateway` + опционально WSS-апгрейд), `udp_stun` (STUN binding),
`tcp_connect`, внутренний `dns`. Таймауты: connect 3 с, total 8 с; пробы без переиспользования соединений.

Оценка стратегии-кандидата: 3 прогона; допуск — все целевые и все контрольные пробы зелёные;
score = 0.5·pass_rate + 0.3·min(1, mbps/10) + 0.2·(1 − min(1, latency_ms/1000)); выбирается максимум,
«моргающие» (провал в одном из 3) не выигрывают. Два провала подряд на цели → стратегия помечается
«плохая для этой сети», берётся следующая; DPI-кандидаты кончились → proxy-фолбэк для сервиса, иначе Failed + Direct.

### 5.4 Состояние и IPC
```
CoreState: Off | Active | Paused {until, reason} | SafeMode
ServiceRuntime: Disabled | Direct | Probing | Dpi{strategy_id} | Proxy{group} | TelegramBridge | Degraded | Failed{reason}
```
Pipe `\\.\pipe\perehod-daemon-v1`, JSON-lines (≤ 1 МиБ), конверт `{v:1, id, kind:"cmd"|"resp"|"evt", method, params}`.
Методы: `hello`, `get_state`, `subscribe(topics)`, `set_mode{auto|dpi|off}`, `set_service{id, enabled, route}`,
`pick_strategy{services}`, `probe_service{id}`, `pause{minutes}`, `telegram.*`, `proxy.import_subscription{secret}`,
`get_diagnostics`, `export_report`, `updates.*`. События: `state`, `service_status`, `probe_result`, `log`, `toast`.
Секреты по IPC обратно не отдаются (только факт наличия/маска).

### 5.5 Пути и конфиг
`%ProgramData%\Perehod\` (ACL SYSTEM+Administrators): `config.json`, `state.json`, `engines\`, `data\lists\`, `logs\`, `reports\`.
UI-логи: `%LocalAppData%\Perehod\logs\`. Конфиг версионируется (`config_version`), миграции идемпотентны.

## 6. Логика работы

- **Транзакция переключения:** снапшот (маршрут по умолчанию, DNS, процессы движков, состояние WinDivert) →
  остановка старого (kill job object, ожидание завершения) → проверка чистоты → старт нового → готовность
  (процесс жив + первый контрольный ответ) → целевые+контрольные пробы → коммит либо откат. Всё пишется в журнал.
- **Health Monitor:** каждые 45 с лёгкие пробы активных целей и контрольные; `youtube_video` — каждый 3-й цикл;
  провал → немедленный ретрай → классификация → действие по таблице (ре-подбор, фолбэк, Direct). 2 провала контроля
  подряд → немедленный откат стратегии и SafeMode-проверка Direct.
- **NetGuard:** снапшот сети до включения; восстановление на всех путях выхода; при «грязном» старте после
  падения — очистка и проба Direct; если Direct плох — SafeMode (всё выключено, DNS сброшен на DHCP, уведомление).
- **Смена сети/сон:** событие NLM/питания → пауза проверок → перевалидация; профили привязаны к отпечатку сети
  (OUI шлюза + подсеть + DNS + MTU).
- **Античиты/игры:** список процессов (vgc, faceit, ESEA и т.п.) → автопауза с уведомлением.
- **Сопутствующий ущерб (кейс OpenCode):** причина — широкие ipset на 443 и/или агрессивный desync.
  Лечится: ipset по умолчанию off; обязательные контрольные пробы; немедленный откат при красном контроле;
  мини-проба сервиса по жалобе пользователя.
- **QUIC:** для DPI-целей либо fake-QUIC (как в zapret-пресетах), либо блок UDP/443 с переходом на TCP — по профилю;
  переключатель в настройках.

## 7. Внешние компоненты (не коммитим; версии+URL+SHA-256 в seed/feed; лицензии в THIRD_PARTY.md)

| Компонент | Роль | Спайк/этап |
|---|---|---|
| zapret (Flowseal/zapret-discord-youtube: winws2.exe, lua, lists) | DPI-движок | Spike A: состав релиза, аргументы запуска, .bat-пресеты → профили, service/teardown, лицензия |
| sing-box.exe + wintun.dll | proxy/TUN, VLESS Reality/Hysteria2/TUIC | Spike B (подписка INCY) + M2 (TUN, конфиг, правила) |
| INCY (внешний клиент, ключ пользователя) | источник подписки | Spike B: docs.incy.cc (subscription-format, share-links, full-xray-config, deep-links), incy-link-encoder (`incy://crypt1/`): как получить и распарсить подписку; HWID-риски; запасной вариант — INCY как внешний клиент |
| tg-ws-proxy (Flowseal) | Telegram-мост (текст/медиа) | Spike C: запуск, порт, как отдаёт `tg://`-ссылку, зависимости, артефакты, SHA-256, лицензия |
| Списки: Flowseal lists, Re:filter (~81 тыс.), geosite/geoip | покрытие «всего, что заблокировано» | Spike E (M3): источники, обновление, лицензии |

## 8. UI (perehod-ui.exe, egui + tray-icon, русский)

Экраны: **Статус** (крупный статус, режим Авто/Только DPI/Выкл, «Подобрать и включить», активные маршруты сервисов,
здоровье, кнопка Стоп) · **Сервисы** (карточки: тумблер, маршрут Авто/DPI/VPN/Direct, статус пробы, «Проверить») ·
**Telegram** (кнопка «Подключить», ссылка/QR, статус моста) · **Диагностика** (последние пробы и классификации,
журнал, «Собрать отчёт») · **Настройки** (подписка с маской, контрольные сервисы, QUIC, автозапуск, пауза, обновления).
Трей: иконка-статус (зелёный/жёлтый/серый/красный), меню (Открыть, Пауза 30/60 мин, Выкл, Выход).
UI не требует админа; при отсутствии службы — кнопка «Установить/Запустить службу» (UAC).

## 9. Нефункциональные требования

- Старт UI ≤ 1 с; idle RAM служба+UI ≤ 80 МБ (без движков); без Python/Electron/WebView.
- Все сетевые операции — с таймаутами; блокирующие вызовы не в async-потоке; логи через `tracing`.
- Логи: `%ProgramData%\Perehod\logs\` (5×10 МБ), UI — `%LocalAppData%\Perehod\logs\`.
- Отчёт «плохо работает»: zip (диагностика + хвост логов + конфиг без секретов).
- Гейты для любой задачи: `scripts/check.ps1` = `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
- Обновления (M3): HTTPS-манифест (JSON) с Ed25519-подписью, версии+SHA-256, A/B-слоты, авто-откат при плохих пробах.
- Никакой телеметрии; сеть — только для проб, загрузки движков/списков/подписки.

## 10. Этапы и приёмка

### M0 — Bootstrap и спайки
- Проверен тулчейн (rustc/cargo/MSVC link.exe/git), `cargo test` на скелете проходит; создан репозиторий и workspace.
- Установлены AGENTS.md, `.director/*`, `.opencode/skills/*`.
- Spike A, B, C → `docs/research/*.md` (пин версий, URL, SHA-256, примеры CLI, лицензии, риски).
- **Приёмка:** `scripts/check.ps1` зелёный; спайки содержат конкретику (имена файлов/аргументы/хэши), а не пересказ README.

### M1 — Ядро DPI (MVP)
- `common` (модели, IPC), `core` (state machine, policy, scoring, classifier, компилятор winws2, probes),
  `win` (pipe, job supervisor, NetGuard, DPAPI, NLM), `engines::dpi` (winws2), `daemon` (служба + `--console`),
  `ui` (Статус, Сервисы, Диагностика), `ctl`, `scripts/install.ps1`.
- Автоподбор: «Подобрать и включить» перебирает кандидатов из seed-профилей (источник — пресеты Flowseal, сконвертированные
  Спайком A; ipset off), гоняет пробы 3×, коммитит лучшего, историю хранит по отпечатку сети.
- **Приёмка:** (1) гейты зелёные; (2) убийство winws2 → ≤ 2 с деградация → рестарт или Direct, интернет не пропадает > 5 с;
  (3) kill службы/стоп при активном DPI → фильтры сняты, Direct OK; (4) контрольные пробы зелёные при активной стратегии,
  красный контроль → авто-откат; (5) на сетях Билайн/Ростелеком/ТИС Диалог (ручная проверка с владельцем) YouTube и Discord
  работают через автоподбор либо честно фиксируется «DPI не помог»; (6) никаких ручных .bat.

### M2 — VPN-фолбэк (подписка INCY) и Telegram
- Импорт подписки в UI (URL / INCY-ключ), парсер → outbounds sing-box; TUN + правила (DPI-цели → direct, proxy-цели → outbound,
  protected → direct), DoH; супервизор sing-box; режим маршрута сервиса VPN/Auto (DPI→VPN-фолбэк); падение sing-box → откат в DPI/Direct.
- Telegram: адаптер tg-ws-proxy (скачивание по pinned URL+SHA-256, запуск, извлечение `tg://`, открытие Telegram, watchdog,
  статус в UI); фолбэк — CIDR Telegram через proxy-outbound.
- **Приёмка:** VPN-фолбэк поднимает цель, недоступную через DPI; гибрид не ломает контрольные пробы; стоп/креш sing-box
  возвращает DPI/Direct; ссылка Telegram открывает Telegram и переживает перезапуск службы; секретов нет в логах/отчётах.

### M3 — Покрытие, обновления, полировка
- Каталог сервисов (курируемые ~20 + общие списки: Flowseal general, Re:filter, geosite), QUIC-политика, IPv6, автопауза античитов,
  LAN-прокси для телефона (опционально), установщик/скрипт для друзей, подписанный feed (движки, списки, профили) с A/B-откатом,
  экспорт отчёта, полировка UI.
- **Приёмка:** обновление с плохим движком/профилем откатывается; свежая установка по инструкции работает; набор «всё заблокированное»
  покрывается списком с контрольными пробами.

### M8 — Mobile: Android и iOS (дополнение от 31.12.2026, владелец)

Подробный план — **`.director/MOBILE_PLAN.md`**. Кратко:
- **Android — выполнимо полностью**: `Perehod Mobile` (Kotlin/Compose + `VpnService` + `sing-box libbox`
  pinned v1.14.11) + общий Rust `crates/mobile-core` (декодер INCY/crypt1, генерация sing-box JSON).
  Релиз **0.8.0** (`v0.8.0-android`, APK в GitHub Releases), после стабилизации M6.2.
- **iOS — ограниченно**: нужен Mac + Xcode + Apple Developer Program (Network Extension entitlement, 99 $/год);
  на Windows нативное приложение не собрать. Сейчас доступен **Phase 0**: экспорт готового `sing-box` JSON с ПК
  (`ctl mobile export`/UI «Экспорт для телефона») для официального sing-box/аналогичных клиентов на iOS и
  Android — работает без нашего мобильного приложения. Native iOS (SwiftUI + `NEPacketTunnelProvider` + libbox)
  — **0.9.0** (`v0.9.0-ios`) после появления Mac/аккаунта; исходники и CI (unsigned) готовятся заранее.
- **M9 / 1.0.0** — единый мультиплатформенный релиз (Windows + Android + iOS). Windows-этапы M6.1–M7.1
  (0.4.0–1.0.0) не меняются; мобильная ветка идёт параллельно и не блокирует Windows-релизы.
- Честное ограничение: на мобильных нет winws2/SNI-фрагментации без root — это VPN-клиент к резерву
  (подписка INCY; опционально WARP после M6.3), protected/локальные — напрямую (fail-open), остальное — Direct
  по умолчанию. Лицензия: `libbox`/sing-box — GPLv3 + доп. условие (не использовать имя sing-box); мобильные
  исходники — в этом репо под GPL-3.0; App Store + GPL — отдельный риск/решение владельца.
- Спайки: S9 (mobile-core/libbox/сборка), S10 (iOS/сторы/лицензии). Задачи T8.0.1–T8.0.5 (Android 0.8.0),
  T8.1.1–T8.1.2 (iOS 0.9.0), T8.2.1 (паритет 1.0.0) — в `MOBILE_PLAN.md` §3.

## 11. Риски

- Реверс-совместимость winws2/пресетов Flowseal меняется → pinned-версии + адаптер + обновления feed.
- Подписка INCY может быть зашифрована/привязана к HWID → Spike B; запасной путь: пользователь вставляет стандартную
  ссылку подписки или INCY используется как внешний клиент.
- Конфликт TUN+WinDivert → проверка в M2, запасной include-routes.
- tg-ws-proxy зависит от сторонних WS-эндпоинтов → список эндпоинтов/свой мост в перспективе M3+.
- Антивирус/SmartScreen ругаются на WinDivert → документация для друзей, подпись позже.
- Вайбкод без дисциплины → маленькие задачи, обязательные тесты/clippy, приёмка Директором, запрет «заглушек».
- Юридика: личное использование; без публичной рекламы/продажи.

## 12. Стартовый бэклог M0

- T0.1 Проверить тулчейн и создать скелет workspace (Director + executor). Критерий: `scripts/check.ps1` зелёный.
- T0.2 Установить в репозиторий AGENTS.md, `.director/*`, `.opencode/skills/*`, git init + первый коммит (Director).
- T0.3 Spike A: zapret/Flowseal — `docs/research/zapret.md` (executor-исследователь).
- T0.4 Spike B: INCY-подписка и sing-box — `docs/research/incy.md`.
- T0.5 Spike C: tg-ws-proxy — `docs/research/tg-ws-proxy.md`.
- T0.6 Свести `docs/architecture.md` + `docs/formats.md` из PLAN (Director/executor).
- T0.7 Спроектировать и зафиксировать seed-профили M1 (после Spike A).
