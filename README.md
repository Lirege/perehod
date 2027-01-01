# Perehod («Переход»)

Нативное Windows-приложение (Rust) для обхода DPI и VPN-фолбэка с гарантией **fail-open**: при любом сбое
обхода обычный интернет продолжает работать напрямую.

**by Lirege** · версия 0.4.1 · Windows 10/11 x64

Один исполняемый файл **`perehod.exe`** (GUI-subsystem, без прав администратора для UI/CLI): без аргументов —
окно, `--tray` — скрытый старт в трей (автозапуск), `--service` — режим службы Windows для SCM, `daemon …` —
консольный демон/операции движков, `ctl …` (и сокращения вида `perehod.exe status --json`) — CLI,
`service status|start|stop|restart` — управление службой Windows через SCM, `autostart status|on|off` —
автозапуск UI в `HKCU\...\Run\Perehod`. Старые `perehod-daemon.exe`/`perehod-ui.exe`/`perehod-ctl.exe`
остаются только тестовыми обёртками и **не поставляются**.

- **DPI-обход**: движок `winws2.exe` из Flowseal `zapret-discord-youtube` 2.0.0 (winws2 + Lua), запуск из службы
  через Job Object, без `.bat` и без службы `zapret`. Стратегии — версионированные JSON-профили
  (`assets/seed/profiles/*.json`), автоподбор по пробам с оценкой и откатом.
- **VPN-фолбэк**: подписка INCY (обычный URL или `incy://crypt1/…`, декодер встроен) или стандартные подписки /
  share-ссылки / JSON sing-box → outbounds `sing-box` 1.14.11 (VLESS/Reality, VMess, Trojan, Shadowsocks, Hysteria2,
  SOCKS, HTTP, WireGuard endpoint), TUN + правила маршрутизации + DoH. Секреты — только в DPAPI (machine scope).
- **Telegram-мост**: `tg-ws-proxy` 1.12.0 (текст/медиа Telegram Desktop) запускается в пользовательской сессии и
  поднимается службой автоматически (`enabled=true`, `pool_size=0` — прямой WS-пул отключён, CF-фолбэк остаётся;
  повтор запуска при `SessionUnavailable` с backoff 5/15/30/60 с). Постоянный `secret`, watchdog, в UI — статус
  клиента «Telegram подключён / ещё не подключался / ошибки секрета» по безопасной статистике `proxy.log`
  (`client_stats`/`client_seen`), «Показать/Скопировать ссылку», «Открыть в Telegram» (проверка обработчика
  `tg://` и поиск `Telegram.exe`, при неудаче — понятный тост); фолбэк CIDR Telegram через VPN-подписку.
- **UI** (`perehod.exe`, egui 0.38 + tray, русский, single-instance): 5 экранов — Статус, Сервисы (каталог из
  19 сервисов + «Мои сайты и приложения»: свои домены/приложения в `C:\ProgramData\Perehod\custom-sites.json`,
  синхронизация в `list-general-user.txt` управляемым блоком `# >>> Perehod custom domains` /
  `# <<< Perehod custom domains` с сохранением `co.uk` и ручных строк, тумблер, «Проверить», удаление с
  подтверждением), Telegram, Диагностика (обновление, отчёт zip без секретов), Настройки (темы
  Тёмная/Светлая/Системная → `%LocalAppData%\Perehod\ui-settings.json`, автозапуск, рабочая QUIC-политика
  `set_quic_policy`, подписка, пауза, кнопки управления службой через UAC «Перезапустить/Остановить/Запустить
  службу…», «Выйти из приложения»). Закрытие крестиком сворачивает в трей; повторный запуск показывает уже
  открытое окно; тосты с автоскрытием; подтверждения опасных действий. Автор — **by Lirege**.
- **CLI**: `perehod.exe ctl …` (hello/status/mode/service/pick/cancel/probe/pause/diag/report/telegram/proxy/
  updates/stop, `--json`) и сокращения без `ctl` (например `perehod.exe status --json`); `perehod.exe autostart`
  (`status|on|off`) и `perehod.exe service` (`status|start|stop|restart`).
- **M3**: каталог сервисов, QUIC-политика (`fake`/`block_udp443`), автопауза при античитах (vgc/FACEIT/ESEA),
  подписанный Ed25519 feed с A/B-слотами и откатом, установщик/деинсталлятор.
- **M5 (0.2.1)**: единый `perehod.exe`, автозапуск в трей по умолчанию, темы Dark/Light/System, «Мои сайты и
  приложения», рабочие QUIC-радио и тумблер автозапуска, Telegram «по-настоящему» (клиентская статистика,
  автозапуск, ретраи), управление службой из UI через UAC, отчёт QA `docs/qa/M5-REPORT.md` и
  `docs/qa/M5-BUGS.md`.
- **0.2.1 (устойчивость автоподбора)**: добавлен девятый профиль `general-mixed` (правила Google/YouTube от
  `general-fake-tls-auto` + общий список от `general-alt3` — одновременно проходят YouTube, Discord и Twitch);
  неудачный подбор больше не «травит» историю (пометки «плохая» фиксируются только когда найден рабочий
  кандидат, `bad_strategies` сам сбрасывается, если кандидатов не осталось); при старте службы без лучшей
  стратегии (или при её провале) автоматически запускается полный подбор.
- **M6.0 (0.3.0, фундамент)**: диагностика «почему не работает» (`perehod.exe diagnose <сервис|url> [--json]`,
  шаги L0–L8, вердикт и рекомендации), пробы с таймингами DNS/TCP/TLS/TTFB, сетевые профили v2
  (`network-profiles.json`: Wi‑Fi/Ethernet, SSID, хэш BSSID, подсеть, DNS, MTU; watcher ≤ 5 с, миграция истории,
  авто-применение лучшей стратегии при смене сети), Health 2.0 (дешёвая канарейка 5/15/30/60 с, warm standby с
  переключением ≤ 10 с, пауза «нет интернета» без штрафа стратегии, «чёрный ящик» инцидентов
  `incidents\*.json`, backoff 300→600→1200 с), NetGuard v2 (снапшот DNS/MTU/маршрутов/QoS/TCP и
  crash-recovery при старте), preflight-предупреждения о чужих VPN/WinDivert, защита опасных IPC (`Forbidden`
  для чужих клиентов), `ReapplyQueue` (изменения списков/QUIC во время подбора не теряются), «Мои сайты 2.0»
  (редактирование, импорт/экспорт, пресеты, подсказка про IP-блок), feed v2 (реальный Ed25519-ключ,
  `--feed-keygen`/`--sign-feed`, профильные паки `ProfilePack`). Спайки M6 (WARP/usque, IPv6, per-app, MTU/TCP/QoS,
  Flowseal main, профили скорости) — в `docs/research/m6-spike*.md`.

> Подробности: `docs/architecture.md`, `docs/formats.md`, `docs/testing.md`, `docs/THIRD_PARTY.md`,
> `docs/manual-smoke.md`, `docs/INSTALL.md`. План и память Директора — `.director/`.

## Сборка

Нужны Windows 10/11 x64, Rust stable (MSVC) и Visual Studio Build Tools (линкер MSVC), git.

```powershell
cargo build --release
powershell -ExecutionPolicy Bypass -File scripts\check.ps1   # fmt + clippy -D warnings + test
```

## Установка (для владельца/друзей)

**Дважды кликните `install.cmd`** — Windows сама запросит права администратора, установщик поставит службу
`perehod-daemon` (`"C:\ProgramData\Perehod\bin\perehod.exe" --service`), один `perehod.exe` в
`C:\ProgramData\Perehod\bin` (старые `perehod-daemon.exe`/`perehod-ui.exe`/`perehod-ctl.exe` удаляются),
движки (из локального кэша или скачает), пропишет автозапуск UI в трей
(`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Perehod` = `"C:\ProgramData\Perehod\bin\perehod.exe" --tray`;
отключается флагом `-NoAutostart`) и откроет окно Perehod. Удаление — `uninstall.cmd` (снимает службу,
процессы, запись автозапуска и `bin\perehod.exe`; данные — по `-RemoveData`). Подробнее — `docs/INSTALL.md`.
Из PowerShell: `powershell -ExecutionPolicy Bypass -File scripts\install.ps1`.

Архив релиза — `dist\perehod-0.4.1-win64.zip` (в `bin\` только `perehod.exe`). Движки скачиваются по pinned URL
с проверкой SHA-256 из `assets/seed/engines.json`: `zapret 2.0.0`, `sing-box 1.14.11`, `wintun 0.14.1`,
`tg-ws-proxy 1.12.0` (MIT/BSD/GPL — см. `docs/THIRD_PARTY.md`). Бинари в git не коммитятся.

## Структура

```
crates/common    модели, IPC, redaction
crates/core      policy, orchestrator/health/scoring, валидатор+компилятор winws2, пробы, подписка/crypt1/sing-box-конфиг
crates/win       Job Object, named pipe (ACL), DPAPI, NetGuard, сессия пользователя, список процессов, autostart (HKCU Run)
crates/engines   установщик движков (SHA-256, безопасный zip), адаптеры DPI/sing-box/tg-ws-proxy, feed Ed25519 + A/B
crates/daemon    библиотека службы: daemon (entry --service/--console), IPC, custom sites, QUIC, Telegram-runtime, export_report
crates/ui        библиотека UI (egui + tray, темы, свои сайты, настройки); perehod-ui.exe — только тестовая обёртка
crates/ctl       библиотека CLI; perehod-ctl.exe — только тестовая обёртка
crates/perehod   единый perehod.exe: окно UI, --tray, --service, daemon, ctl, service, autostart; perehod-daemon.exe — тестовая обёртка
assets/seed      engines.json, services.json, profiles/*.json
scripts          check.ps1, install.ps1, uninstall.ps1, build-release.ps1, prepare-offline-engines.ps1
docs             архитектура, форматы, тестирование, лицензии, ручные проверки, QA (docs/qa/M5-REPORT.md, M5-BUGS.md)
```

## Статус

M0–M4 реализованы; **M5 (версия 0.2.1)** — единый `perehod.exe` (UI/`--tray`/`--service`/`daemon`/`ctl`/`service`/
`autostart`) и один exe в архиве/установке, автозапуск в трей по умолчанию, темы Тёмная/Светлая/Системная
(`ui-settings.json`), рабочий тумблер автозапуска, «Мои сайты и приложения» (`custom-sites.json`, sync-блок в
`list-general-user.txt`, фоновое пере-применение активной стратегии), рабочие QUIC-радио (`set_quic_policy`),
Telegram-мост по умолчанию включён с `pool_size=0`, автоподбором после входа пользователя, клиентской
статистикой `client_stats`/`client_seen` в `get_state`, копированием/открытием ссылки через `ShellExecuteW` с
проверкой обработчика `tg://`, управление службой из UI через UAC, подтверждения опасных действий, тосты с
автоскрытием, обновлённые установщик/деинсталлятор. В 0.2.1: профиль `general-mixed` для совместной работы
YouTube/Discord/Twitch, самовосстановление истории стратегий (`bad_strategies` не отравляются серией сбоев сети)
и автоматический полный подбор при старте службы без истории/с провалившимся `best`. Гейты: `scripts\check.ps1`
→ `ALL CHECKS PASSED` (597 тестов, 0 failed). Живые проверки M5 и найденные/исправленные баги —
`docs/qa/M5-REPORT.md`, `docs/qa/M5-BUGS.md` (включая раздел 0.2.1). Ручные проверки (Telegram Desktop, VPN с
ключом INCY, другие сети, перезагрузка) — по `docs/manual-smoke.md`.

**M6.0 (0.3.0)** — фундамент «в десятки раз лучше»: диагностика, сетевые профили v2, Health 2.0 (канарейка,
warm standby, инциденты), NetGuard v2 + preflight + защита опасных IPC, очередь reapply, «Мои сайты 2.0»,
feed v2. Гейты: `scripts\check.ps1` → `ALL CHECKS PASSED` (771 тест, 0 failed, 37 наборов). Отчёт живой
проверки — `docs/qa/M6-REPORT.md` (часть M6.0).

**M6.1 (0.4.0)** — «Оптимизация пинга и интернета + новая Главная»: вкладка **«Оптимизация»** (quick ≤ 25 с /
full ≤ 60 с: пинг-таблица со спарклайнами и монитором 60 с, скорость и bufferbloat A–F, DNS-бенч (системный vs
Google/Cloudflare/Quad9 DoH через rustls), PMTU/traceroute/Wi‑Fi, стратегия, резерв, рекомендации `optimize.plan`
с анти-плацебо проверкой эффекта и авто-откатом 60/120 с, история замеров и сравнение A/B); **новая Главная**
(hero «Защита включена/выключена» одним кликом, сценарии Авто/Игры/Стриминг/Telegram/Работа/Напрямую с
предпросмотром и «Вернуть …», чипы сервисов, лента событий, компакт 360×132, трей «Проверить связь/YouTube»);
**онбординг** (6 шагов, один раз), «Проверка сайтов», акценты тем (`ui-settings` schema 2), **экспорт профиля для
телефона** (`ctl mobile export` → `perehod-mobile.json` для `sing-box` Android/iOS — Phase 0) и `crates/mobile-core`
(C ABI). Гейты: `scripts\check.ps1` → `ALL CHECKS PASSED` (**1148 тестов**, 0 failed). Отчёты:
`docs/qa/M6-REPORT.md` (части M6.0/M6.1), `docs/qa/M6-METRICS.md`. Следующие этапы — M6.2 (конструктор стратегий,
IPv6, DNS-щит, паспорт, Центр диагностики), M6.3, M7 и M8 (Android/iOS) — в `.director/M6_VISION.md` и
`.director/MOBILE_PLAN.md`.

**0.4.1 (hotfix)** — исправлено зависание UI при запуске (deadlock на мьютексе модели, когда уже есть сохранённый
замер и UI запрашивал `optimize.plan`): `IpcClient::send` больше не трогает модель (пометка pending перенесена в
фоновый IPC-поток), а запрос плана забирается под отдельным коротким lock.
