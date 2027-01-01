# M6 — метрики и замеры (0.3.0 → 0.4.0)

Дата: 31.12.2026 / 01.01.2027. Сеть владельца: Ethernet 2, шлюз/DNS 192.168.0.1, MTU 1500, IPv6 сломан/Teredo,
DPI `general-mixed` (winws2 2.0.0), Telegram-мост работает. Все живые замеры — через установленную службу 0.4.0.

## 1. Гейты и размеры

| Показатель | 0.2.1 (M5.1) | 0.3.0 (M6.0) | 0.4.0 (M6.1) |
|---|---|---|---|
| Тесты `scripts\check.ps1` | 597 | 771 | **1148** (0 failed) |
| Наборы тестов | — | 37 | — |
| Размер zip | 8 218 935 Б | 8 964 722 Б | **~10,8 МБ** (финальный zip 10 789 456 Б) |
| Вкладки UI | 5 | 5 | **6** (+ «Оптимизация», новая «Главная») |

## 2. Живые замеры 0.4.0

### 2.1 `ctl measure quick` / `full`

| Замер | Время | Состав | Итог |
|---|---|---|---|
| `quick` | **18.7 с** (цель ≤ 25 с) | 4 цели пинга (6 замеров, quick-бюджет 9 с), DNS 3 домена, PMTU 1 цель, trace до youtube, Wi‑Fi | quality **7.6/10**, youtube p50 **45.8 мс**, jitter 6.57 мс, loss 0%, DNS 4 записи, MTU rec —, trace 0 хопов (tracert недоступен/таймаут), Wi‑Fi нет (Ethernet) |
| `full` | **27.6 с** (цель ≤ 60 с) | 6 целей пинга (10 замеров), скорость 10 МБ + 2.5 МБ, DNS 5 доменов, PMTU 2 цели, trace 12 хопов, Wi‑Fi | quality **7.35/10**, youtube p50 45.43 мс, jitter 2.38 мс, loss 0%; **down 61.68 Мбит/с**, up 8.8 Мбит/с, idle 29.0 мс, loaded 31.33 мс, bufferbloat **+2.33 мс (grade A)**, endpoint cloudflare, bytes 12 500 000; MTU iface 1500, **PMTU recommended 1389**, trace 10 хопов |

### 2.2 Пинг и DNS

- `ctl ping 1.1.1.1 --count 5`: ICMP, min 29.0 / avg 29.6 / p50 30.0 / p95 30.0 мс, jitter 0.8 мс, loss 0% (5/5) —
  совпадает с ручным `ping` (±1 мс).
- `ctl dns bench` (1.9 с): `system` p50 **0.3 мс** OK; `dns.google` DoH p50 **38–39 мс** OK (mismatch с системным);
  `cloudflare-dns.com` DoH p50 **31–32 мс** OK (mismatch); `dns.quad9.net` FAIL — `DoH HTTP 505` (ожидаемо для
  HTTP/1.1 на Quad9). Системный DNS не помечен подменённым (после исправления B5).
- В `full`: DNS system/Google/Cloudflare ok, Quad9 505; mismatch у DoH — информационно (CDN/ECS).

### 2.3 A/B QUIC-политика (живой прогон, `quick`-замер)

| Политика | Время quick | quality | YouTube p50 | loss |
|---|---|---|---|---|
| `block_udp443` | 12.1 с | **8.06** | **43.43 мс** | 0% |
| `fake` (возврат) | 12.1 с | 7.57 | 45.68 мс | 0% |

Разница p50 −4.9% (< порога анти-плацебо max(10%, 3 мс)); устойчивого выигрыша QUIC-блокировки на сети
владельца в этом прогоне не подтверждено — политика возвращена на `fake`.

### 2.4 Сценарии (живой прогон 0.4.0)

- `ctl scenario list`: 6 сценариев (`auto, games, streaming, telegram, work, direct`), текущий `auto`.
- `preview streaming`: включает spotify, выключает discord, Telegram выключится, QUIC без изменений, note/рекомендация.
- `apply streaming` → 0 с (конфиг/сервисы), Telegram остановлен, подбор/переприменение запущены; `apply direct` →
  **4.5 с** (режим `выкл`, DPI не запущен, Telegram-мост не запущен, `previous=streaming`); возврат
  `apply streaming` → 0 с (`previous` очищен, подбор запущен); `apply auto` → активен `auto`, `general-mixed`
  восстановлен. Protected-сервисы и «свои сайты» не менялись.

### 2.5 Оптимизатор

- `optimize measure --quick` + `optimize plan` (по последнему quick): `proposals: []` (p50 YouTube 45 мс < 500 мс,
  autotune `normal`, альтернатив стратегий нет) — «Всё в порядке».
- `optimize plan --run <full>`: 1 предложение — `prop-…-1` `kind=mtu`, risk **medium**, `requires_confirm=true`,
  «Уменьшить MTU до 1389» (`interface_mtu 1500 → 1389`, `before` с LUID-хэшем).
- `optimize apply prop-nope --yes` → `not_found` (exit 1): «предложение не найдено в текущем плане — выполните
  optimize.plan».
- Живое применение действий (QUIC/MTU/TCP) на сети владельца **не выполнялось** (MTU-предложение 1389 при
  PMTU-пробе на сети с прежним PMTU=1500 в S5 — рискованно; QUIC-предложение не сгенерировано из-за хорошего
  p50; autotune уже `normal`). Логика apply → validate (quick) → keep/rollback/таймер 60/120 с / crash-recovery
  проверена mock/IPC-тестами (`daemon/tests/optimize.rs`, 30+ тестов).

### 2.6 Прочее

- `diagnose youtube` → `ok_direct` (шаги L0–L8, < 2 с).
- `mobile export` без подписки → `bad_request` («подписка не настроена — импортируйте подписку в Настройках»),
  файл не создан, код 2. Живой экспорт с реальной подпиской не проверялся (ключа INCY нет); с фикстурой
  `daemon/tests/mobile_export.rs` и `mobile-core` (golden + `sing-box check`) — зелёные.
- `ctl report`: zip содержит `config.json`, `state.json`, `daemon.log`, `diagnostics.json`,
  `last_measurements.json` (1 453 Б); `proxy.log`/секретов нет, secret-scan 0; `optimization.json` не включён
  (история оптимизаций пуста).
- Процессы (RAM): `perehod` 72.6 + 19.6 МБ (UI/трей), `winws2` 13.4 МБ, `tg-ws-proxy` 60.9 + 9 МБ.

## 3. Найденные и исправленные в QA M6.1 баги

| ID | Серьёзность | Описание | Исправление |
|---|---|---|---|
| B5 | P2 | DNS-бенчмарк помечал системный DNS как «подмена?» (`spoof_suspect=true`) при легитимном расхождении с DoH (CDN/ECS отдают разные IP) — ложная тревога в UI/CLI | `fix(dns-bench)`: `spoof_suspect` только при bogus/sinkhole IP (0.0.0.0/8, private, loopback, link-local, multicast/240/4), расхождение с DoH остаётся `mismatch` (информационно); тесты зелёные; вживую `system OK p50 0.3 мс` без «подмены» |

## 4. Не проверено вживую (ограничения)

- Клики/скриншоты новой Главной, сценариев, мастера онбординга, компактного вида 360×132 и вкладки
  «Оптимизация» — UI покрыт 156 unit + 21 integration тестами `perehod-ui`, живая визуальная проверка — по
  `docs/manual-smoke.md` §10.
- Живое `optimize.apply` (QUIC/MTU/TCP) с валидацией и авто-откатом — mock/IPC-тесты; на сети владельца не
  применялось (см. §2.5). Живой `optimize.keep/rollback` — аналогично.
- Экспорт `perehod-mobile.json` с реальной подпиской и импорт в `sing-box for Android` / `sing-box MT` (iOS) —
  нужен ключ INCY/телефон владельца; формат проверен `sing-box check 1.14.11`.
- Реальный reboot, отмена UAC, Wi‑Fi↔Ethernet/сон, WAN-off, другие сети — по-прежнему за владельцем.
- Монитор 60 с в UI пишет ping-прогоны в историю (≤ ~45 записей за сессию) и делает `latest` ping-only — подпись
  в UI есть; при необходимости в M6.2 можно добавить облегчённый IPC для монитора без записи в историю.

## 3.1 Hotfix 0.4.1 (01.01.2027)

| ID | Серьёзность | Описание | Исправление |
|---|---|---|---|
| B6 | P0 | UI зависал сразу при запуске («Не отвечает», «Загружаем сценарии…»), если в `metrics/latest.json` уже был сохранён замер: временный guard `if let Some(run_id) = lock_model(&self.model).optimize.take_plan_request()` жил до конца блока (Rust 2021), а `client.send(...)` внутри блока повторно брал тот же мьютекс модели (`update_model`/`mark_command_sent`) → self-deadlock UI-потока | `IpcClient::send` больше не блокирует мьютекс модели: `mark_command_sent` перенесён в фоновый IPC-поток при получении команды; запрос `optimize.plan` забирается под отдельным коротким lock (`app.rs`); комментарии-предупреждения. Проверено вживую: `perehod.exe --tray` и открытое окно (`perehod.exe`) — `Responding=True`, окно «Perehod — Переход» открывается, сценарии/замеры загружаются; `scripts\check.ps1` → ALL CHECKS PASSED, 1148 тестов. Релиз **0.4.1** |

> Примечание: `perehod-mobile.json` и остальные изменения 0.4.0 входят в 0.4.1 без изменений функциональности.