# Perehod («Переход»)

Нативное Windows-приложение (Rust) для обхода DPI и VPN-фолбэка с гарантией **fail-open**: при любом сбое
обхода обычный интернет продолжает работать напрямую.

**by Lirege** · версия 0.1.0 · Windows 10/11 x64

- **DPI-обход**: движок `winws2.exe` из Flowseal `zapret-discord-youtube` 2.0.0 (winws2 + Lua), запуск из службы
  через Job Object, без `.bat` и без службы `zapret`. Стратегии — версионированные JSON-профили
  (`assets/seed/profiles/*.json`), автоподбор по пробам с оценкой и откатом.
- **VPN-фолбэк**: подписка INCY (обычный URL или `incy://crypt1/…`, декодер встроен) или стандартные подписки /
  share-ссылки / JSON sing-box → outbounds `sing-box` 1.14.11 (VLESS/Reality, VMess, Trojan, Shadowsocks, Hysteria2,
  SOCKS, HTTP, WireGuard endpoint), TUN + правила маршрутизации + DoH. Секреты — только в DPAPI (machine scope).
- **Telegram-мост**: `tg-ws-proxy` 1.12.0 (текст/медиа Telegram Desktop) запускается в пользовательской сессии,
  постоянный `secret`, watchdog, ссылка `tg://` открывается из UI; фолбэк CIDR Telegram через VPN-подписку.
- **UI**: `perehod-ui.exe` (egui + tray, русский, single-instance): тёмный интерфейс — Статус, Сервисы
  (каталог из 19 сервисов), Telegram, Диагностика, Настройки (импорт подписки, пауза, отчёт); повторный запуск
  показывает уже открытое окно (в том числе свёрнутое в трей). Автор — **by Lirege**.
- **CLI**: `perehod-ctl.exe` (status/mode/service/pick/probe/pause/diag/report/telegram/proxy/stop).
- **M3**: каталог сервисов, QUIC-политика (`fake`/`block_udp443`), автопауза при античитах (vgc/FACEIT/ESEA),
  подписанный Ed25519 feed с A/B-слотами и откатом, установщик/деинсталлятор.

> Подробности: `docs/architecture.md`, `docs/formats.md`, `docs/testing.md`, `docs/THIRD_PARTY.md`,
> `docs/manual-smoke.md`, `docs/INSTALL.md`. План и память Директора — `.director/`.

## Сборка

Нужны Windows 10/11 x64, Rust stable (MSVC) и Visual Studio Build Tools (линкер MSVC), git.

```powershell
cargo build --release
powershell -ExecutionPolicy Bypass -File scripts\check.ps1   # fmt + clippy -D warnings + test
```

## Установка (для владельца/друзей)

**Дважды кликните `install.cmd`** — Windows сама запросит права администратора, установщик поставит службу,
движки (из локального кэша или скачает) и откроет окно Perehod. Удаление — `uninstall.cmd`.
Подробнее — `docs/INSTALL.md`. Из PowerShell: `powershell -ExecutionPolicy Bypass -File scripts\install.ps1`.

Движки скачиваются по pinned URL с проверкой SHA-256 из `assets/seed/engines.json`:
`zapret 2.0.0`, `sing-box 1.14.11`, `wintun 0.14.1`, `tg-ws-proxy 1.12.0` (MIT/BSD/GPL — см. `docs/THIRD_PARTY.md`).
Бинари в git не коммитятся.

## Структура

```
crates/common    модели, IPC, redaction
crates/core      policy, orchestrator/health/scoring, валидатор+компилятор winws2, пробы, подписка/crypt1/sing-box-конфиг
crates/win       Job Object, named pipe (ACL), DPAPI, NetGuard, сессия пользователя, список процессов
crates/engines   установщик движков (SHA-256, безопасный zip), адаптеры DPI/sing-box/tg-ws-proxy, feed Ed25519 + A/B
crates/daemon    служба perehod-daemon (--console), IPC, конфиг/логи, export_report
crates/ui        perehod-ui.exe (egui + tray)
crates/ctl       perehod-ctl.exe (CLI)
assets/seed      engines.json, services.json, profiles/*.json
scripts          check.ps1, install.ps1, uninstall.ps1, build-release.ps1, prepare-offline-engines.ps1
docs             архитектура, форматы, тестирование, лицензии, ручные проверки, исследования
```

## Статус

M0–M3 реализованы; **M4** — доводка на живой сети владельца (Windows 11, провайдер с блокировкой YouTube/Discord/
Telegram): проба `youtube_video` переведена на InnerTube (ANDROID_VR), `discord` проверяет gateway/CDN/STUN;
автоподбор стал быстрым (лучшая стратегия первой, ранний останов, 2 прогона, отмена, прогресс в IPC/UI);
NetGuard-снапшот снимается до старта движка; Telegram-мост работает из службы в сессии пользователя, DPI
покрывает CF-прокси `*.co.uk` через `list-general-user.txt`; UI переработан (тёмная тема, 5 экранов,
single-instance, «by Lirege»). Проверено вживую: YouTube/Discord через `general-simple-fake`, Telegram-мост
в пользовательской сессии. Ручные проверки (Telegram Desktop, VPN с ключом INCY, другие сети) — по
`docs/manual-smoke.md`.
