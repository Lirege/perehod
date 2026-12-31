# Спайк M6 S6: профили Flowseal main (ALT/EXP) и `hostlist-auto`

- **Дата:** 31.12.2026, ~19:05–19:25 (местное, UTC+2). **Автор:** субагент-исследователь (S6 из `.director/M6_VISION.md` §9).
- **Среда:** Windows 11 x64, сеть владельца (Ethernet, 16 логических CPU); служба `perehod-daemon` 0.2.1 и Telegram-мост работали.
  На время тестов DPI переводился `perehod ctl mode off` (один тестовый `winws2` за раз), после — восстановлен `mode auto`.
- **Движок:** установленный пин Flowseal zapret **2.0.0** (`C:\ProgramData\Perehod\engines\zapret\2.0.0\bin\winws2.exe`,
  `v1.0.7 (038c97e…)`, 657 408 Б, SHA-256 `9F2549…56AA`); Lua/списки — 2.0.0 (`compat_ver 6`).
- **Артефакты (вне репо):** `%LOCALAPPDATA%\Temp\perehod-diag\m6-spikes\s6-profiles\` — `upstream_main_full\`
  (zip main `88eb5d4a`), `profiles\*.json` (кандидаты), `out\*.args.txt`/`compiler\` (сверка компилятора),
  `out\m_*.txt` / `yt_ab*.txt` / `auto_test.txt` (логи), `scripts\*.ps1`, `autohl\auto.txt`, `autohl\auto-debug.log`.
- **Условия:** только одна сеть владельца; `--noproxy '*'`; IPv4; секретов нет. В репозитории создан только этот файл.

> **Коротко.** В main Flowseal **нет новых `.bat`-профилей** относительно релиза 2.0.0: все 24 `general*.bat` и списки
> байт-в-байт совпадают с 2.0.0; изменились только движок (v1.0.7→v1.0.9), Lua-библиотеки и `service.bat`/тест.
> «Новые» для нас 16 профилей (ALT4–ALT14, EXP, FAKE TLS AUTO ALT2–4, SIMPLE FAKE ALT2) уже лежат в 2.0.0. Три
> проверенных кандидата (ALT14, FAKE TLS AUTO ALT4, Googlevideo-фрагмент ALT13) **не дают воспроизводимого выигрыша**
> над `general-mixed`: полные ALT14 и FAKE TLS AUTO ALT4 **ломают Discord** (timeout), а фрагменты в композиции с
> `general-mixed` проходят всё, но скорость/латентность в пределах шума сети. `hostlist-auto` на 2.0.0 даёт **реальные
> ложные срабатывания** (example.com добавлен после 3 быстрых запросов и затем сломан, сохраняется после перезапуска).

---

## 1. Актуальные профили Flowseal main (проверено 31.12.2026)

Источник наших seed-профилей — **`Flowseal/zapret-discord-youtube`** (`assets/seed/engines.json`, `docs/research/zapret.md`).

| Что | Значение |
|---|---|
| Репозиторий | https://github.com/Flowseal/zapret-discord-youtube (latest release — всё ещё **2.0.0**) |
| Релиз 2.0.0 (пин) | тег `2.0.0`, коммит `7c8937de28e0cf6534e565f2ee3820450018e7f0`, published `2026-12-03T11:34:31Z`; zip SHA-256 `d684dd56…` (см. `engines.json`) |
| main HEAD (31.12.2026) | `88eb5d4a216c6d68ca3acd23a331038b52d3b889`, `2026-12-25T12:50:00Z` |
| Сравнение | https://github.com/Flowseal/zapret-discord-youtube/compare/7c8937de…88eb5d4a — 6 коммитов: `71c60a9d` (typo, 12.12), `2f6ef759` (zapret2 v1.0.7→v1.0.9, 18.12), `25e5ea9d` (wssize_fixer, 18.12), `d3c6c472`/`ef61e3df`/`88eb5d4a` (service/test, 25.12) |
| Снимок main | codeload zip main `88eb5d4a` (SHA-256 `3FA249869D741789FB510879E2ACA163CB07A668317324D19C9659C2A7D51682`), распакован в temp |

**Diff main `88eb5d4a` vs релиз 2.0.0 (по файлам):**
- изменены: `bin/winws2.exe` (657 408 → **667 136 Б**, main v1.0.9 SHA-256 `9F03A077DDF22CC5704176BD5C2BCBF54246F83BF3F04D001301F91E2408ED2D`),
  `lua/zapret-antidpi.lua` (+142/−44), `lua/zapret-lib.lua` (+155/−76), `service.bat`, `utils/test zapret.ps1`;
  удалён `lua/wssize-compensate.lua`;
- **не изменены:** все **24** `general*.bat` (сравнение по SHA-256 — 0 отличий), `lua/blobs.lua`,
  `lua/quic-upgrade.lua`, `lua/wssize-retry.lua`, все `lists/*` (включая `list-general.txt`, `list-google.txt`, `list-exclude.txt`).
- **Вывод:** новых профилей main относительно 2.0.0 нет; «новые» для seed — это профили, уже входящие в 2.0.0.
  Обновление пина до main v1.0.9 даёт движок/Lua/applist (S7), а не новые правила.

### 1.1 24 профиля Flowseal и покрытие нашими 9 seed

Сопоставление правил (названия/фильтры) с `assets/seed/profiles/*.json`:
- покрыты 8 профилей: `general.bat`→`general`, `ALT`→`general-alt`, `ALT2`→`general-alt2`, `ALT3`→`general-alt3`,
  `SIMPLE FAKE`→`general-simple-fake`, `SIMPLE FAKE ALT`→`general-simple-fake-alt`,
  `FAKE TLS AUTO`→`general-fake-tls-auto`, `FAKE TLS AUTO ALT`→`general-fake-tls-auto-alt`;
- `general-mixed` — ручная склейка (YouTube-правило из `FAKE TLS AUTO` + общее правило `ALT3`, подтверждено `M6_VISION.md`/`zapret.md`);
- **не покрыты 16 профилей:** `general (ALT4)`…`general (ALT14)` (11), `general (EXP)`,
  `general (FAKE TLS AUTO ALT2)`, `ALT3`, `ALT4`, `general (SIMPLE FAKE ALT2)`.

### 1.2 Перспективные кандидаты (правила сокращённо; дата файлов — 03.12.2026, в main без изменений на 25.12.2026)

1. **`general (ALT14).bat`** (`assets` 2.0.0/main; новые правила QUIC/YouTube/Domain TLS):
   - `Domain Quic`: UDP 443, `list-general*` → `fake quic_google2:6`, `fake quic_google3:1`,
     `udplen:increment=32:min=1200:max=1300`;
   - `Discord Voice`: UDP 19294–19344,50000–50100, `filter-l7=discord,stun` → `fake quic_google2:5`, `fake ACTIVE_DISCORD:2`;
   - `Discord Media`: TCP 2053…8443, `discord.media` → `fake fake_default_tls tls_mod=rnd,dupsid,sni=www.google.com
     tcp_seq=-10000 tcp_ack=-66000 ip_id=zero:7`, `multidisorder pos=1,midsld`;
   - `Youtube`: TCP 443, `list-google` → `fake zero4 tcp_seq=-10000 tcp_ack=-66000 ip_id=zero:11`,
     `fake fake_default_tls (sni=www.google.com) tcp_seq=-10000 tcp_ack=-66000 ip_id=zero:7`,
     **`multidisorder pos=1,sld+2,midsld+2,endhost-3 ip_id=zero`**;
   - `Domain TLS`: TCP 80,443, `list-general*` → `fake stun2 tcp_seq=-10000 tcp_ack=-66000:3`,
     `fake tls_sochi_park tcp_seq=-10000 tcp_ack=-66000:6`, `multidisorder pos=1,midsld` (payload `tls_client_hello,http_req`).
   - Полностью конвертируется в текущую схему (без ipset/GameFilter).
2. **`general (FAKE TLS AUTO ALT4).bat`** (новый YouTube/Discord Media multisplit + QUIC `quic_rutube`+`quic_upgrade`):
   - `Domain Quic`: `fake quic_rutube:5` + `quic_upgrade`;
   - `Discord Voice`: `fake ACTIVE_DISCORD:6`, `fake quic_google2:3`, `fake quic_google3`;
   - `Discord Media` и `Youtube`: `fake zero4 tcp_seq=-10000 tcp_ack=-66000 ip_id=zero:6`,
     `fake fake_default_tls (sni=www.google.com) tcp_seq=-10000 tcp_ack=-66000 ip_id=zero:5`,
     **`multisplit pos=sld,sld+3,endhost-1 seqovl=600 seqovl_pattern=tls_google3 ip_id=zero`**;
   - `Domain TLS`: `fake zero4 …:11`, `fake fake_default_tls …:11`, `multidisorder pos=1,midsld`,
     `http_req`: `fake tls_sferum …:11`, `multidisorder pos=1,midsld`.
   - Требует маркер `sld` (валидатор не принимает) и `quic_upgrade` (компилятор не подключает `quic-upgrade.lua`).
3. **`general (ALT13).bat` — Googlevideo-фрагмент** (выделенный профиль `hostlist-domains=googlevideo.com`):
   - TCP 443, payload `tls_client_hello`: `fake zero4 tcp_ts=-600000 ip_id=zero:11`,
     `fake tls_sochi_park tls_mod=rnd,dupsid,sni=www.google.com tcp_ts=-600000:4`,
     **`multisplit pos=1,sld+2,midsld+2,endhost-3 seqovl=717 seqovl_pattern=tls_google2 ip_id=zero`**.
   - Сам фрагмент валиден; полный ALT13 также использует `hostfakesplit:…:midhost=midsld-1` (opts `midhost` не в whitelist) и `quic_upgrade`.
4. **`general (EXP).bat`** — экспериментальный: `--filter-l7=quic`, `--lua-init="zero256=string.rep(…)"` + blob `zero256`,
   `payload=unknown`, `hostlist-exclude-domains=fonts.googleapis.com`, `payload=all`/GameFilter. **Не конвертируется** текущей схемой (см. §2.2).

Остальные непокрытые профили — вариации тех же техник (`ALT5` — `--ipcache-hostname/-lifetime`; `ALT6` — `general` с seqovl=681;
`ALT7` — `quic_upgrade`/`syndata`; `ALT8`/`SIMPLE FAKE ALT2` — простой fake TLS; `ALT9` — `tcp_md5` + `hostfakesplit ozon.ru`;
`ALT10` — `stun`/`tls_4pda`; `ALT11` — `pos=sld,sld+3,endhost-1`; `ALT12` — `hostfakesplit` + пошаговый payload Discord Voice;
`FAKE TLS AUTO ALT2` — `tcp_seq=10000000`; `FAKE TLS AUTO ALT3` — `quic_rutube`+`quic_upgrade`).

---

## 2. Конвертация в `StrategyProfile`, валидация и компиляция

Код репозитория не менялся. Для сверки использован временный крейт `s6-profiles\compiler` (path-зависимости на
`crates/core`, `crates/common`, сборка `cargo build --offline`), вызывающий реальные `perehod_core::dpi::validate_with_stem` и
`compile` с `engine_root = C:\ProgramData\Perehod\engines\zapret\2.0.0` и контекстом списков из установленного движка
(`list-general.txt`, `list-general-user.txt`, `list-google.txt`, `list-exclude.txt`, `protected-exclude.txt`).

| Временный профиль (`s6-profiles\profiles\`) | Что это | Валидация/компиляция | `argc` |
|---|---|---|---|
| `general-mixed.json` (из репо) | базовая линия | `VALIDATE: OK`, `COMPILE: OK` | 53 |
| `general-alt14.json` | ALT14 (без ipset/GameFilter) | `VALIDATE: OK`, `COMPILE: OK` | 54 |
| `general-faketls-auto-alt4.json` | FAKE TLS AUTO ALT4: `sld`→`sld+0`, без `quic_upgrade` | `VALIDATE: OK`, `COMPILE: OK` | 57 |
| `composed-gm-yt-alt14.json` | `general-mixed` с YouTube-правилом ALT14 | `VALIDATE: OK`, `COMPILE: OK` | 53 |
| `composed-gm-gv-alt13.json` | Googlevideo-фрагмент ALT13 **первым** + `general-mixed` | `VALIDATE: OK`, `COMPILE: OK` | 63 |

Скомпилированные argv: `s6-profiles\out\<id>.args.txt`; точный Flowseal-вариант ALT4 с `pos=sld,…` — `out\alt4-exact.args.txt`
(запущен вручную в обход валидатора: YouTube 200, видео 80.46 Мбит/с, Discord timeout — т.е. `sld` в winws2 2.0.0 работает,
ограничение именно в валидаторе).

### 2.1 Пробелы схемы/валидатора, выявленные на main-профилях (для T6.2.1)

| Проба (профиль) | Ответ `validate_with_stem` |
|---|---|
| `pos=sld` (ALT4/FAKE TLS AUTO ALT4) | `недопустимое значение opts «pos»: недопустимый маркер pos` (whitelist: `host`, `endhost`, `midhost`, `midsld`, `sld+N`, `endhost-N`, `midsld±N`; голого `sld` нет) |
| `hostfakesplit:midhost=midsld-1` (ALT13) | `неизвестный ключ opts «midhost»` |
| `fake:tcp_md5` (ALT9) | `неизвестный ключ opts «tcp_md5»` |
| `blob=zero256` (EXP) | `неизвестный blob «zero256»`; плюс inline `--lua-init="zero256=…"` компилятор не умеет |
| `payload=all` (EXP/GameFilter) | `payload=all запрещён` (ожидаемо, по политике) |

Дополнительно (по коду `dpi/compile.rs` и профилям): `quic_upgrade` есть в `DESYNC_TYPES`, но компилятор подключает только
`blobs.lua`/`zapret-lib.lua`/`zapret-antidpi.lua` — без `quic-upgrade.lua` функция в рантайме недоступна (в ALT4/ALT7/ALT13/FAKE TLS AUTO ALT3–4
шаг опущен/не конвертирован); глобальные `--ipcache-hostname`/`--ipcache-lifetime` (ALT5), `--hostlist-exclude-domains` (EXP),
`--filter-l7=quic` без портов (EXP), пошаговый `payload` в Discord Voice (ALT12) схемой не выражаются. GameFilter/ipset-профили
не конвертировались сознательно (политика hostlist-first).

---

## 3. Live-пробы: кандидаты vs `general-mixed`

Методика: DPI off; по одному тестовому `winws2` 2.0.0 с argv из `out\<id>.args.txt` (elevated, PID убивался в `finally`);
`curl.exe -4 -sS --noproxy '*'`; 3 раунда. Видео: InnerTube `youtubei/v1/player` (клиент `ANDROID_VR`, как в `perehod-core`)
→ прямой `videoplayback` URL → `Range: bytes=0-2097151` (2 МиБ), плюс отдельный A/B по 8 МиБ (`0-8388607`). Контроль: прямой
10 МБ `speed.cloudflare.com/__down`; без DPI: youtube/discord/googlevideo — timeout, twitch — **200 напрямую** (twitch.tv в
`list-exclude.txt`, DPI его не трогает), example.com 200, ya.ru 302.

### 3.1 Сводная таблица (3 раунда; медиана `total`, сек; видео — Мбит/с)

| Профиль | YouTube web | YT watch | Видео 2 МиБ (med, min–max) | Discord gateway | Discord CDN | Twitch | example / ya | CPU idle / load (1 ядро) | RAM |
|---|---|---|---|---|---|---|---|---|---|
| **general-mixed (база)** | 3/3 **200**, 0.51 | 3/3 **200**, 0.93 | **69.5** (66.9–72.7) | 3/3 **200**, 0.23 | 3/3 403 (0.25) | 200, 0.40 | 200 / 302 | 0.39% / 1.67% | 14.2–14.3 МБ |
| `general-alt14` (полный ALT14) | 3/3 200, 0.50 | 3/3 200, 0.83 | 74.3 (74.3–81.8) | **0/3 timeout (7.01)** | **timeout** | 200, 0.43 | 200 / 302 | 0% / 0.55% | 14.5 МБ |
| `general-faketls-auto-alt4` (полный) | 3/3 200, 0.56 | 3/3 200, 0.91 | 73.3 (71.8–74.2) | **0/3 timeout (7.01)** | **timeout** | 200, 0.41 | 200 / 302 | 0% / 0.79% | 14.5 МБ |
| `composed-gm-yt-alt14` (yt-правило ALT14 + база) | 3/3 200, 0.56 | 3/3 200, 1.05 | 78.2 (75.8–79.1) | 3/3 200, 0.15 | 3/3 403 (0.15) | 200, 0.43 | 200 / 302 | 0.78% / 1.10% | 14.3–14.4 МБ |
| `composed-gm-gv-alt13` (Googlevideo ALT13 + база) | 3/3 200, 0.52 | 3/3 200, 0.92 | 75.8 (74.5–78.5) | 3/3 200, 0.14 | 3/3 403 (0.24) | 200, 0.42 | 200 / 302 | 0% / 1.01% | 14.3–14.4 МБ |

- **Полные ALT14 и FAKE TLS AUTO ALT4 ломают Discord** (gateway и CDN — timeout 7 с, exit 28): их общее правило
  (`stun2`+`tls_sochi_park`+`multidisorder` у ALT14; `zero4`+`fake_default_tls`+`multidisorder` у ALT4) не обходит
  Cloudflare/Discord в этой сети, тогда как правило ALT3 (`fake_default_tls sni=ya.ru` + `hostfakesplit host=ya.ru`) работает.
  YouTube у обоих работает; Twitch/example/ya не затронуты.
- **Композиции с базой** проходят все сервисы (YouTube web/video, Discord gateway/CDN, Twitch, example/ya) и не ломают
  прямой доступ; Googlevideo-фильтр обязан стоять **до** `list-google` (в winws2 профили проверяются по порядку, первый
  match выигрывает — `manual.md` §«Using multiple profiles»).
- Один транзиентный таймаут `yt_web` и просадка видео (29.6 Мбит/с) в первом прогоне `composed-gm-gv-alt13` не
  воспроизвелись во втором (все 3/3 200, 74.5–78.5 Мбит/с) — сетевая флуктуация, не правило.

### 3.2 Скорость: A/B 8 МиБ (5 Range-запросов на сценарий, два прохода с разным порядком)

| Профиль | Проход 1 (база → yt-alt14 → gv-alt13), med Мбит/с | Проход 2 (база → gv-alt13 → yt-alt14), med Мбит/с |
|---|---|---|
| `general-mixed` | 83.7 (68.0–86.6) | **88.8** (87.7–90.1) |
| `composed-gm-yt-alt14` | **86.7** (85.1–88.7) | 78.1 (64.5–82.6) |
| `composed-gm-gv-alt13` | 85.1 (82.9–88.7) | 81.3 (71.3–85.8) |

Разница «лидеров» меняется на противоположную при смене порядка/времени (и коррелирует с разбросом прямого Cloudflare
10 МБ: 6.25–8.39 МБ/с в разных раундах). **Воспроизводимого выигрыша по скорости нет**: все прошедшие правила упираются
в сеть (~70–90 Мбит/с); 2-МиБ медианы (69.5 vs 78.2) — та же дисперсия.

### 3.3 CPU/стабильность

Все сценарии: процесс `winws2` жив весь прогон, PID не менялся, падений/рестартов нет (`remaining_winws2=0` после остановки);
idle 0–0.78% одного ядра, под нагрузкой (8× YouTube + 10 МБ Cloudflare, ~5.6–6.2 с) 0.55–1.67% одного ядра; RAM 14.2–14.5 МБ.
`example.com`/`ya.ru`/прямой доступ и Twitch не ломаются ни в одном прошедшем сценарии.

---

## 4. `hostlist-auto` (закреплённый winws2 2.0.0 v1.0.7)

Профиль: `--name=auto-yt --filter-tcp=443 --hostlist-auto=<temp>\autohl\auto.txt --payload=tls_client_hello` + рабочее
yt-правило (`fake zero4:11` + `fake fake_default_tls:11` + `multidisorder pos=1,midsld ip_id=zero`), `--hostlist-auto-debug=<log>`,
`--wf-tcp-out=80,443 --wf-udp-out=443,19294-19344,50000-50100`; `auto.txt`/лог удалены перед стартом. Порог по умолчанию 3/60 с.

| Шаг | Результат |
|---|---|
| `example.com` (доступен напрямую), 5 запросов | Все 5 → **200**; **но** в debug-логе после 3-го запроса: `retrans threshold reached` + `fail counter 1/3…3/3` на 3 разных клиентских портах → **`adding to …\autohl\auto.txt`**. В `auto.txt` появилась строка `example.com`. |
| `ya.ru`, `www.google.com` | `ya.ru` → 302, `google.com` → 200; в `auto.txt` не попали (в логе `ya.ru`/`google.com` записей нет, итог 28 строк) |
| Повторные `example.com` после добавления (и после перезапуска) | **timeout 8 с (exit 28)** — к example.com применилось yt-правило из auto-профиля и сломало доступный сайт; состояние сохраняется после рестарта (auto.txt читается) |
| `www.youtube.com` (без DPI timeout), 5 попыток | #1–#3: `exit=35` (RST) ~0.35–0.40 с, `fail 1/3…3/3` → добавлен `www.youtube.com`; #4–#5: **200** (0.42–0.46 с) |
| `redirector.googlevideo.com`, 5 попыток | #1–#3: `exit=35` ~1.26–1.30 с → добавлен; #4–#5: **404** (0.17 с, ответ сервера = обход применён) |
| Посторонний домен | В `auto.txt` сам появился **`gateway.discord.gg`** (фоновое приложение/клиент, не наш тест): 3 `retrans threshold reached` за 19:19:11–19:19:20 → добавлен. Auto-список растёт от чужого трафика. |
| Перезапуск winws2 с тем же `auto.txt` | Файл прочитан: `www.youtube.com` → **200 с первой попытки** (0.54 с), `redirector.googlevideo.com` → **404** сразу; `example.com` по-прежнему timeout (ядро ложного срабатывания сохранилось). Размер debug-лога не изменился (3902 Б). |
| Итог `auto.txt` / лог | 4 строки: `example.com`, `www.youtube.com`, `redirector.googlevideo.com`, `gateway.discord.gg`; debug-лог 3902 Б / 28 строк |
| CPU/RAM/стабильность | Idle 5 с: 0.000 с (0%); суммарно за тест ~11 с / ~27 запросов: 0.156 с; RAM 14.3 МБ; процесс жив, рестартов/падений нет |

**Почему это важно.** Ложный счётчик `retrans threshold reached` возникает и на живом доступном сайте; при 3 быстрых
соединениях подряд (обычный браузер открывает больше) порог 3/60 с набирается, домен попадает в `auto.txt` навсегда и
на него начинают применяться desync-правила, не подходящие сайту → доступный сайт ломается. В мини-спайке S1/S7 делали
по 1 запросу на контроль и видели лишь `1/3`; повторные запросы вскрыли реальное добавление.

**Рекомендация:** **не использовать `hostlist-auto` в дефолтных/seed-профилях и в авто-режиме** на пине 2.0.0. Порог
`fail-threshold` проблему не лечит (счётчик срабатывает на каждое соединение; 5 запросов добавят при пороге 5), а
`auto.txt` не имеет лимита/чистки и применяет один и тот же desync к любому домену. Допустим только отдельный opt-in
сценарий «Мои сайты» с **подтверждением пользователя**: собрать кандидатов из debug-лога/`auto.txt` в режиме наблюдения,
проверить пробой «напрямую fail / с фрагментом pass», добавить в курируемый hostlist с лимитом (≤ N доменов) и
возможностью удаления; не включать в T6.2.2 по умолчанию.

---

## 5. Вердикт S6 и рекомендации

**Вердикт S6: Go с ограничениями (для библиотеки фрагментов T6.2.2) / No-Go для новых монолитных seed-профилей и
`hostlist-auto` в дефолте.**

- **Новые профили main:** их нет как новых файлов (main = 2.0.0 по `.bat`); 16 непокрытых профилей 2.0.0 проверены
  выборочно. **Не заменять и не добавлять** ALT14 / FAKE TLS AUTO ALT4 как seed-профили: они дают прохождение YouTube,
  но **ломают Discord** в сети владельца. `general-mixed` остаётся победителем (YouTube web/video, Discord, Twitch,
  example/ya) и fallback.
- **Фрагменты:** ALT14-YouTube, FAKE-TLS-AUTO-ALT4-YouTube и ALT13-Googlevideo в композиции с `general-mixed` проходят
  все сервисы, валидны (ALT14/Googlevideo — как есть; ALT4 — с `sld+0`/без `quic_upgrade`) и не дают воспроизводимого
  выигрыша по успешности/скорости/CPU. Использовать их только как **низкоприоритетные опциональные кандидаты** библиотеки
  фрагментов (`provenance` в `notes`), не в дефолтной композиции; порядок «специфичные выше общих» обязателен
  (Googlevideo до list-google).
- **Обновление пина движка до main v1.0.9 для этих профилей не требуется:** все проверенные кандидаты компилировались и
  работали на пине 2.0.0 (v1.0.7, `compat_ver 6`); v1.0.9 нужен только для applist (S7). Если Директор обновит пин по S7,
  профили S6 совместимы по `compat_ver 6` (live на v1.0.9 кандидаты S6 не проверялись).
- **T6.2.2 (готовые файлы в temp, не в репо):**
  - оставить 9 seed-профилей без изменений;
  - конвертировать 9 seed в фрагменты (YouTube, QUIC, Discord Voice/Media, general TLS) — основа композитора;
  - опционально добавить в `assets/seed/fragments` (после T6.2.1) фрагменты `youtube-alt14`, `youtube-faketls-auto-alt4`,
    `googlevideo-alt13`; эталоны JSON: `s6-profiles\profiles\general-alt14.json`,
    `general-faketls-auto-alt4.json`, `composed-gm-gv-alt13.json`, `composed-gm-yt-alt14.json`;
  - **не включать** в T6.2.2 EXP, полный ALT13 и ALT9 до расширения схемы; ALT4/ALT11/ALT12 — после решения по `sld`,
    `midhost`, `tcp_md5`, `quic_upgrade`, Discord Voice step-payload.
- **T6.2.1 (что добавить в схему/компилятор по итогам S6):** маркер `pos` `sld` (и, желательно, `endsld`/`sniext` из manual);
  ключи `midhost`, `tcp_md5` (или явный запрет в валидаторе с понятной ошибкой); при использовании `quic_upgrade` —
  подключать `lua/quic-upgrade.lua` (или запретить `quic_upgrade` в seed-профилях); `--ipcache-hostname/-lifetime`,
  `hostlist-exclude-domains`, inline `lua-init` (EXP) — только отдельным решением; сохранить запрет `ipset`/`payload=all`.
- **`hostlist-auto`:** No-Go для дефолта; возможен только как opt-in «Мои сайты» с подтверждением/лимитом (см. §4).
- **Ограничения спайка:** одна сеть (IPv4; IPv6 сломан по S1), один CDN-хост видео, 2–8 МиБ Range, скорость зависит от
  времени/порядка; HTTP/3-клиента нет — QUIC/UDP-правила (включая `quic_upgrade`) вживую не проверялись; EXP и часть
  непокрытых профилей не запускались (не проходят схему); тест `hostlist-auto` — один прогон с порогами по умолчанию.

### Состояние после восстановления

`perehod ctl mode auto` (31.12.2026 ~19:24 местного / 17:24Z): `mode=auto`, `core=active`, `health=true`, стратегия
`general-mixed` (score 0.928), Telegram-мост работает; единственный `winws2.exe` — службы (PID 17132 при проверке),
тестовых `winws2` нет; legacy `winws.exe` отсутствует, служба `zapret` — STOPPED. Проверка `curl -4`:
`https://www.youtube.com/` → **200**, `https://discord.com/api/v9/gateway` → **200**, `https://example.com/` → 200,
`https://www.twitch.tv/` → 200. Системные настройки/сеть/адаптеры и `%ProgramData%\Perehod\*` на запись не менялись
(только чтение/запуск движка); в репозитории создан только этот отчёт.
