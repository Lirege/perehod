# M6.0 (0.3.0) — QA-отчёт (часть M6.0)

Дата: 31.12.2026. Сборка: `perehod 0.3.0 (by Lirege)`, Windows 11 x64, сеть владельца (Ethernet 2, шлюз/DNS
192.168.0.1, MTU 1500, IPv6 сломан/Teredo). Установка поверх 0.2.1 (zip `dist\perehod-0.3.0-win64.zip`),
проверка — CLI/IPC/лог/файлы; UI-панели проверены интеграционными тестами (живые клики — по
`docs/manual-smoke.md`). Секреты в отчёт не включались.

## Гейты

- `powershell -ExecutionPolicy Bypass -File scripts\check.ps1` → **ALL CHECKS PASSED**, **771 тест, 0 failed**
  (37 наборов; на 0.2.1 было 597, +174).
- `scripts\build-release.ps1` → `dist\perehod-0.3.0-win64.zip` (~8.96 МБ).
- Спайки S1–S8 закрыты: `docs/research/m6-spike-s2-warp.md`, `m6-spikes-short.md`,
  `m6-spikes-ipv6-applist.md`, `m6-spikes-s6-profiles.md`, `m6-spikes-s5.md`.

## Живые проверки

### 1. Обновление 0.2.1 → 0.3.0 (`install.ps1 -NoUi` из zip)

- Служба остановлена/запущена установщиком → `Running`; бинарник `C:\ProgramData\Perehod\bin\perehod.exe`
  заменён; `perehod.exe --version` → `perehod 0.3.0 (by Lirege)`; `ctl hello` → служба 0.3.0, протокол 1.
- `config.json` (режим `auto`, сервисы, `quic_policy=fake`, Telegram 1443), `state.json`
  (`telegram.secret_configured=true`, история стратегий) и движки сохранены; автозапуск трея на месте;
  `--tray` поднят, в трее один процесс `perehod`.
- В логе: `seed: сервисов 19, профилей 9, движок zapret 2.0.0: установлен`; Telegram-мост `Running` (pid, порт
  1443); после старта — авто-применение `general-mixed` (score 0.921–0.927), YouTube/Discord/Twitch
  `DPI (general-mixed)`.

### 2. Диагностика `diagnose`

- `ctl diagnose youtube`: шаги L0–L8, `Вердикт: Работает (ok_direct)`; L0 Ethernet 2/шлюз 192.168.0.1 0 мс,
  контроль HTTP 302 338 мс, DNS совпадает с DoH, TCP4 142.251.152.4:443 51 мс/45 мс, TLS ok, HTTP 200 399 мс,
  IPv6 `skip` (AAAA нет), QUIC `skip`, маршрут active/auto/general-mixed. Время ответа < 2 с.
- `ctl diagnose discord --json`: `ok=true`, `result.verdict`, шаги/действия/evidence, аддитивные `timings`.
- `ctl diagnose https://example.com/ --json`: `verdict=ok_direct`, 11 шагов, `timings`: dns 29 мс, connect 107 мс,
  tls 177 мс, ttfb/total 243 мс, http 200, remote 104.20.23.154. В логе цель замаскирована (`https://example.com/••••`).
- Режим `off` → `ctl diagnose youtube` → `verdict=sni_timeout` («TLS/HTTP зависает после установки TCP-соединения —
  похоже на блокировку по SNI»), рекомендации «Проверьте, что движок обхода запущен» / «Запустите подбор»;
  после `ctl mode auto` возврат в `auto` + `DPI (general-mixed)` за 12 с.

### 3. Сетевые профили v2 (`network-profiles.json`)

- Создан профиль `np-fe9cb927`: `kind=ethernet`, `label="Ethernet 2"`, `gateway_oui="d8-07-b6"`,
  `gateway_ip=192.168.0.1`, `subnet=192.168.0.0/24`, `dns_v4=[192.168.0.1]`, `mtu=1500`,
  `iface_alias="Ethernet 2"`, `capabilities {ipv4:true, ipv6_global:false, ipv6_working:null}`,
  `history.best_strategy=general-mixed` + `service_history` youtube/discord/twitch.
- Миграция: legacy `state.network.fingerprint` заменён на `np-fe9cb927`, история сохранена
  (`state.network.history` синхронизирована); после старта в логе «сеть: профиль «Ethernet 2» (np-fe9cb927) —
  текущая сеть подтверждена».
- IPC `network_profiles` (current_id/current_label), `network_rename_profile`: переименование в «Ethernet 2»
  (`ok=true`, persist), пустое имя → `bad_request`. После перезапуска службы профиль и метка сохранены.
- Живая смена Wi‑Fi↔Ethernet не проверялась (в тестах — mock-источник/fake clock: обнаружение и debounce ≤ 5 с,
  миграция, отмена pick, авто-применение best нового профиля).

### 4. Health 2.0: канарейка, standby, kill-тесты

- Канарейка: в `ctl diag`/`get_state.last_probes` — `canary` пробы youtube/discord/twitch (tcp_connect, OK 36–86 мс)
  каждые ~15 с; `health.canary_interval_ms=15000`, после стабильных циклов → `30000`; `last_canary_at`
  обновляется; `youtube_video` в канарейке не используется (только в глубоком health-цикле).
- Warm standby: через 60 с стабильности лог `standby: фоновая проверка кандидата «general»` →
  `цель youtube/web: timeout` → `standby очищен`; активный движок остаётся запущен, `health.healthy=true`,
  новых инцидентов нет (после исправления B1). Повторные попытки — по backoff и другим кандидатам (до 3 попыток).
- **Kill `winws2` #1** (`Stop-Process -Force` из elevated): восстановление **0.33–1.49 с** (замер от вызова kill
  до `DPI (general-mixed)` в `ctl status`), новый pid `winws2`, пробы YouTube/Discord/Twitch OK; в логе
  `движок перезапущен со стратегией «general-mixed»`, `health` становится `true` в течение ≤ 1 с (следующий тик
  канарейки); инцидент `incident-…json` (`engine_lost/restored`, ~2.4–2.7 КБ).
- **Kill `winws2` #2 в пределах 60 с**: лимит 1 автоперезапуска/60 с → NetGuard-restore (без ошибок после B3) →
  сервисы `напрямую` (Direct, active_strategy=None), здоровье «есть проблемы (Engine)», инцидент
  `engine_lost/direct`; время до Direct **4.6 с**; затем `ctl pick` → `general-mixed` (0.922) за 12 с,
  пробы YouTube (692 мс, 24.2 Мбит/с), Discord (201 мс), Twitch (492 мс) OK.
- «Нет интернета» (отключение WAN) вживую не проверялось (нельзя прерывать сеть владельца) — покрыто
  unit-тестами (`NoInternet`-пауза без штрафа, восстановление при возврате сети).

### 5. «Чёрный ящик» инцидентов и отчёт

- Инциденты: `%ProgramData%\Perehod\incidents\incident-<UTC>.json` — 2.4–3.6 КБ (≤ 64 КиБ), ключи
  `schema_version, at, network{id,label}, active_strategy, probes[12], action, outcome, message, engine_versions,
  log_tail`; `engine_versions={sing-box 1.14.11, tg-ws-proxy 1.12.0, wintun 0.14.1, zapret 2.0.0}`; `log_tail`
  красный (redaction), совпадений `incy://`, `tg://proxy?secret=`, `secret=`, 32-hex секретов — 0.
  После QA инциденты заархивированы и удалены из ProgramData (чистое состояние владельца).
- `ctl report` → `report-…zip` (20 КБ): `config.json`, `state.json`, `daemon.log`, `diagnostics.json`
  (`generated_at, daemon_version, service, os, arch, engine_status, last_probes, netguard_snapshot_summary,
  preflight_warnings, engines, incidents[4]`), без `proxy.log`/`TgWsProxy`/`secrets`. Секрет-скан: 0 реальных
  секретов (наивный `dd[0-9a-f]{30}` срабатывает на SHA-256 движка — ложное срабатывание, не секрет).
- Preflight: `preflight_warnings=[]` (чужих VPN-адаптеров/процессов/WinDivert нет).

### 6. NetGuard v2, preflight, защита IPC

- Снапшот при активном DPI: `%ProgramData%\Perehod\run\netguard-snapshot.json` (v2: DNS/MTU по интерфейсам,
  маршруты v4/v6, `tcp_globals`, `qos_policies_owned`, hosts sha256); при остановке/переключениях restore
  отрабатывает, файл удаляется; `ctl diag` показывает `NetGuard: timestamps=enabled; winDivert=…; hosts=…`.
- Защита IPC (вживую, клиент — PowerShell через named pipe): `custom_sites.import` → `{"ok":false,
  "error":{"code":"forbidden","message":"Команда доступна только из Perehod, запущенного в вашей сессии"}}`;
  безопасные `hello/get_state/network_profiles/custom_sites.export/presets` доступны. В логе — запись об
  отклонении опасного метода.

### 7. ReapplyQueue и Custom Sites 2.0

- Вживую через IPC (pipe-клиент): `custom_sites.add` (QA Patreon, patreon.com) → `custom-1`;
  `custom_sites.update` (имя + `patreon.com, patreonusercontent.com`) → ok; повторный update без изменений → ok
  (idempotent); `custom_sites.update` на protected `github.com` → `bad_request` («Домен «github.com» относится к
  контрольным сервисам…»); `custom_sites.export` → JSON/текст с записью; `custom_sites.probe` → `ok`, 444 мс;
  `custom_sites.remove` → список пуст, hostlist синхронизирован.
- ReapplyQueue: во время идущего подбора `add/update/remove` не потеряны — в логе
  «переприменение после custom_sites.remove отложено (ключ custom_sites: … в очереди: 1)» (схлопывание:
  `Added`/`Coalesced`), после завершения pick — «выполнено отложенное переприменение стратегии «general-mixed»
  после custom_sites.remove (… после завершения подбора)»; подбор шёл дальше по цепочке job'ов.
- `custom_sites.presets`: 4 пресета (rutracker[4], instagram-facebook[7], spotify[3], patreon[2]).
- UI (inline-редактирование, импорт/экспорт, пресеты, авто-проба + `diagnose`-подсказка IP-блок/SNI) —
  покрыто интеграционным тестом `crates/ui/tests/ipc_client.rs` (`custom_sites_edit_import_export_presets_and_probe_hint`)
  и unit-тестами; живые клики в окне не выполнялись (см. `docs/manual-smoke.md` §9).

### 8. Feed v2 (CLI, локально)

- `perehod.exe daemon --help` содержит `--feed-keygen`, `--sign-feed`, `--apply-profile-pack`,
  `--rollback-profile-pack` (+ прежние `--apply-feed/--rollback-feed/--install-feed-engines`).
- Smoke в temp (фикстурный ключ, не ключ владельца): `--feed-keygen file` → публичный ключ в выводе, seed не
  печатается; повторный запуск без `--force` → отказ (код 1); `--sign-feed payload.json key --out env.json` →
  конверт `{schema_version, payload, signature}` (payload 52 байта, sig 128 hex), предупреждение о несовпадении
  ключа содержит только публичные ключи; без `--out` — JSON в stdout. Ключ владельца
  (`%LOCALAPPDATA%\Perehod\keys\feed-ed25519.seed`) не задействован.
- Сетевой updater/self-update и загрузка паков по HTTPS — M7.0 (по плану); профильные паки — unit-тесты
  (`ProfilePackStore` A/B, merge в `load_seed` 9→11, битый пак игнорируется).

### 9. Перезапуск службы

`Restart-Service perehod-daemon`: служба запущена 18:27:11.212Z → профиль сети подтверждён 18:27:13.673Z →
авто-применение `general-mixed` (single candidate) 18:27:13.694Z → снапшот NetGuard 18:27:16.038Z → подбор
завершён 18:27:26.066Z (YouTube video-проба). Итого от старта службы до `DPI (general-mixed)` ~14.9 с
(движок стартует через ~4.8 с; полный цикл с video-пробой ~15 с). Реальная перезагрузка ПК не выполнялась.

## Найденные и исправленные в ходе QA баги

| ID | Серьёзность | Описание | Исправление |
|---|---|---|---|
| B1 | P1 | Провал проверки standby останавливал уже восстановленный активный движок (безусловный `stop_engine_clean`) → ложная деградация `engine`, ложный инцидент `engine_lost`, простой обхода; каждые 5 мин повторялась проверка одного и того же слабого кандидата | `25f5f0b`: активный движок остаётся запущенным; кандидаты не повторяются; backoff 300→600→1200→2400→3600 с; не более 3 кандидатов с последнего применения стратегии; тест `warm_standby_failed_candidate_keeps_active_engine_running_and_backs_off` |
| B2 | P2 | После перезапуска движка (kill) health оставался «есть проблемы (Engine)» до следующей канарейки (15–30 с) | `6bb1cbb`: `last_canary_at=None` после восстановления — ближайший тик канарейки (≤0.5 с) подтверждает здоровье; тест обновлён |
| B3 | P2 | NetGuard при восстановлении пытался вернуть маршрут Teredo (`::/0` через псевдоинтерфейс) → `New-NetRoute` exit 1, ошибка restore и задержка Direct ~5.7 с | `25f86ae`: маршруты псевдоинтерфейсов (Teredo/ISATAP/6to4/pseudo-interface) не снимаются и не восстанавливаются; тест `restore_default_routes_ignores_tunnel_pseudo_interface_routes`; вживую Direct за 4.6 с, restore без ошибок |
| B4 | P3 | Метка проводной сети по умолчанию дублировалась: «Ethernet Ethernet 2» | `8869a52`: если alias уже начинается с `Ethernet`, метка = alias («Ethernet 2»); тесты обновлены; вживую переименование и метка проверены |

## Не проверено вживую / ограничения

- Реальная перезагрузка ПК; отмена UAC в кнопках службы; клики трея/меню/«Выйти»; живые клики в UI
  (панели «Мои сайты 2.0», Диагностика, трей) — UI-логика покрыта тестами, шаги — в `docs/manual-smoke.md`.
- Смена Wi‑Fi↔Ethernet, гостевая сеть/captive portal, сон/гибернация (mock-тесты/fake clock); реальное
  отключение WAN («нет интернета») — unit-тесты.
- Другие сети/провайдеры, VPN-подписка INCY (ключа нет), WARP (спайк S2 — Go с ограничениями, интеграция в
  M6.3), реальные чужие VPN-адаптеры/процессы/WinDivert, реальные изменения DNS/MTU/QoS NetGuard'ом (спайк S5:
  эффекта нет → в M6.1 только диагностика/сброс; restore проверен mock-тестами, на живой машине только
  read-only capture), загрузка feed/паков по сети (M7.0).
- На машине обнаружен сторонний legacy `winws.exe` (служба `zapret`, `Downloads\f\bin\winws.exe`) — на время
  спайков S1/S7/S6 остановлен (служба `zapret` STOPPED), Perehod его не трогает; рекомендуется не запускать
  одновременно с Perehod.
- Находка S4/S5: Cloudflare `__down?bytes=…` после ~10 загрузок отдаёт `429 Retry-After` (~51 мин) — для
  speedtest в M6.1 нужен fallback Cachefly `10mb.test` (Range) и уважение `429/Retry-After`.

## Итог M6.0

Все задачи T6.0.1–T6.0.9 закрыты, гейты зелёные (771 тест), релиз **0.3.0** собран, установлен и проверен на
сети владельца. Ключевые живые метрики: восстановление после kill `winws2` **0.33–1.49 с** (цель ≤ 10 с),
Direct-фолбэк по лимиту рестартов **4.6 с**, `diagnose` < 2 с, канарейка 15→30 с, 4 баги найдены и исправлены
до релиза. Следующий этап — M6.1 (0.4.0): `core::metrics`, пинг/скорость/bufferbloat/PMTU/DNS-бенч,
вкладка «Оптимизация», новая Главная, сценарии, онбординг (см. `.director/M6_VISION.md`).

---

# M6.1 (0.4.0) — QA-отчёт (часть M6.1)

Дата: 31.12.2026/01.01.2027. Сборка `perehod 0.4.0 (by Lirege)` установлена поверх 0.3.0 (`install.ps1 -NoUi`),
служба Running, `seed` 19 сервисов / 9 профилей / сценарии, конфиг/состояние/секрет Telegram/движки сохранены;
`--tray` поднят. Гейт `scripts\check.ps1` → **ALL CHECKS PASSED, 1148 тестов** (+377 к 0.3.0).

## Что проверено вживую
1. **Сценарии** (`ctl scenario list/preview/apply`): 6 сценариев; preview streaming показывает включаемые/выключаемые
   сервисы, Telegram, QUIC и preserved-note; apply streaming → 0 с, сервисы/Telegram переключены, стратегия
   переприменена; apply direct → 4.5 с, режим off, DPI и Telegram-мост остановлены, `previous=streaming`; возврат
   streaming → 0 с, `previous` очищен, подбор запущен; apply auto → активен auto, `general-mixed` восстановлен
   (score 0.926, score_v2 0.489–0.502). Protected/свои сайты/подписка не изменились.
2. **Замеры** (`ctl measure quick|full`, `ctl ping`, `ctl dns bench`): quick 18.7 с (≤25 с), quality 7.6/10;
   full 27.6 с (≤60 с), quality 7.35/10, down 61.68 Мбит/с, up 8.8 Мбит/с, bufferbloat +2.33 мс (grade A),
   PMTU iface 1500 → recommended 1389, trace 10 хопов; `ctl ping 1.1.1.1 --count 5` p50 30.0 мс, jitter 0.8,
   loss 0%; DNS-бенч 1.9 с: system 0.3 мс OK, Google/Cloudflare DoH 31–39 мс OK (mismatch — CDN), Quad9 505.
   Подробные цифры — `docs/qa/M6-METRICS.md`.
3. **A/B QUIC** (живой прогон quick): `block_udp443` — quality 8.06, YouTube p50 43.43 мс; `fake` — 7.57/45.68 мс
   (Δ p50 −4.9% < порога 10% — устойчивого выигрыша нет, политика возвращена на `fake`).
4. **Оптимизатор**: `optimize measure --quick` + `optimize plan` → proposals [] (всё в порядке); `optimize plan
   --run <full>` → 1 предложение MTU 1389 (Medium, confirm=true, before 1500); `optimize apply prop-nope` →
   `not_found` (код 1). Живое применение действий не выполнялось (см. ограничения).
5. **Диагностика/отчёт/экспорт**: `ctl diagnose youtube` → ok_direct; `ctl report` → zip с `last_measurements.json`
   и без секретов (`proxy.log`/TgWsProxy/`incy://`/`tg://proxy?secret=`/32-hex секретов — 0);
   `ctl mobile export` без подписки → `bad_request` (код 2, файл не создан).
6. **Найден и исправлен баг B5**: DNS-бенчмарк помечал системный DNS как «подмена?» при легитимном расхождении с
   DoH (CDN/ECS). Исправлено: `spoof_suspect` только при bogus/sinkhole IP; расхождение остаётся `mismatch`;
   вживую system OK без ложной тревоги.

## Не проверено вживую (ограничения M6.1)
- Живые клики/скриншоты UI (новая Главная со сценариями/чипами/событиями, онбординг, «Проверка сайтов», компакт
  360×132, вкладка «Оптимизация», выбор акцентов, кнопка «Экспорт для телефона») — покрыто 156 unit + 21
  integration тестами `perehod-ui`; сценарии — `docs/manual-smoke.md` §10.
- Живое `optimize.apply/keep/rollback` с реальным изменением QUIC/MTU/autotune и таймером 60/120 с — mock/IPC-тесты
  (`daemon/tests/optimize.rs`); на сети владельца не применялось (MTU 1389 при S5-выводе о шуме — рискованно,
  QUIC-предложения не было, autotune уже normal).
- Экспорт `perehod-mobile.json` с реальной подпиской и импорт в SFA/`sing-box MT` — нужен ключ INCY/телефон
  владельца; формат проверен `sing-box check 1.14.11`.
- Reboot, UAC-отмена, Wi‑Fi↔Ethernet/сон, WAN-off, другие сети — за владельцем.

**Итог M6.1:** backend и UI «Оптимизации»/новой Главной/сценариев/онбординга готовы, гейты зелёные (1148 тестов),
релиз **0.4.0** собран, установлен и проверен на сети владельца. Следующий этап — M6.2 (0.5.0): конструктор
стратегий и библиотека фрагментов, IPv6/AAAA-политика, DNS-щит на rustls, интернет-паспорт, per-app/игры,
Центр диагностики и Telegram Smart.