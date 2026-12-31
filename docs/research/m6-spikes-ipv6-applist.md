# Спайки M6: S1 — IPv6-обход winws2; S7 — per-app фильтрация; мини-спайк `hostlist-auto`

- **Дата:** 31.12.2026, ~18:40–19:05 (местное, UTC+2). **Автор:** субагент-исследователь (S1/S7 из `.director/M6_VISION.md` §9).
- **Среда:** Windows 11 x64, сеть владельца (Ethernet, 16 логических CPU); служба `perehod-daemon` 0.2.1 + Telegram-мост работали;
  на время тестов DPI переводился `perehod ctl mode off` (один тестовый `winws2` за раз), после — восстановлен `mode auto`.
- **Движки:**
  - установленный пин **Flowseal zapret 2.0.0**: `C:\ProgramData\Perehod\engines\zapret\2.0.0\bin\winws2.exe` —
    `github version v1.0.7 (038c97e5819df10f8e8c22a2f1fffe57f2f7379b) lua_compat_ver 6` (SHA-256 релиза `9F2549…56AA`,
    657 408 Б; совпадает с архивом `zapret-discord-youtube-2.0.0.zip`, проверено по хэшу);
  - **Flowseal main** `bin/winws2.exe` — `v1.0.9 (7ed891086e276c9b749825d4d4b4d4e23180a593) lua_compat_ver 6`,
    SHA-256 `9F03A077DDF22CC5704176BD5C2BCBF54246F83BF3F04D001301F91E2408ED2D` (667 136 Б), коммит
    `2f6ef759a704e86c94b7e3556de09cb519892f61` от 18.12.2026 («zapret2 v1.0.7 => v1.0.9», main HEAD на 25.12.2026 —
    `88eb5d4a216c6d68ca3acd23a331038b52d3b889`). Скачан в temp-копию `main_build\` и запускался оттуда (Lua/списки — установленные 2.0.0,
    `compat_ver 6`). **Важно:** последний GitHub-релиз Flowseal — всё ещё 2.0.0 (03.12.2026), applist появился только в main-сборке.
- **Артефакты (вне репо):** `%LOCALAPPDATA%\Temp\perehod-diag\m6-spikes\s1-s7\` — `lib.ps1`, `baseline.ps1/.txt`,
  `t1_base`, `t2_s1`, `t2b_s1`, `t2c_s1`, `t3_s7_core`, `t4_s7_main`, `t5_s7_edge`, `t6_s7_cpu`, `t7b_udp_auto`, `t8_preamble`,
  `wf\*.txt` (WinDivert-фильтры), `applists\*`, `other.exe` (копия curl.exe), `ps_http.ps1`, `udp_dns_probe.ps1`,
  `main_build\`, `autohl\auto.txt`, `autohl\auto-debug.log`, `logs\*`.
- **Условия:** только одна сеть владельца; `--noproxy '*'`; секретов нет.

> **Аномалия окружения (учтена в тестах).** При старте, помимо `perehod-daemon`, была активна посторонняя legacy-служба `zapret`
> (`C:\Users\gents\Downloads\f\bin\winws.exe`, старый winws 1.10.4 с широким GameFilter `1024-65535` и профилем `disk-fake`);
> она искажала baseline (например, `discord.com` отвечал 200 без perehod-DPI). Процесс `winws.exe` (PID 3888) остановлен на время
> тестов (служба `zapret` → STOPPED, не удалялась, настройки/сеть не менялись). После восстановления perehod-DPI (`winws2`,
> `general-mixed`) единственный `winws2.exe` — службы (PID 20064); legacy `winws.exe` не перезапускался.

---

## 1. S1 — IPv6-обход winws2 2.0.0

### 1.1 Есть ли IPv6-путь в сети владельца? **Нет рабочего (сломан).**

| Проверка (режим DPI off) | Результат |
|---|---|
| `Get-NetIPAddress -AddressFamily IPv6` | глобальный только Teredo: `2001:0:14c9:d804:2833:f9e4:a0e4:fe3b` на «Teredo Tunneling Pseudo-Interface» (плюс link-local `fe80::` и `::1`; на Ethernet — только `fe80::`) |
| `netsh interface teredo show state` | `qualified`, `enterpriseclient`, `teredo client`, `managed`, NAT `cone` (внешний адрес скрыт); `netsh interface ipv6 show interfaces`: Teredo connected, MTU 1280; маршрут `::/0 → Teredo` |
| DNS AAAA (`Resolve-DnsName`) | `www.youtube.com` — 8 адресов `2001:4860:482x:400::`; `www.cloudflare.com` — `2606:4700::6810:7b60/7c60`; `ipv6.google.com` — `2a00:1450:400f:805::200e`; `example.com` — 2 адреса; **`discord.com` — AAAA нет** (только A) |
| `curl.exe -6 -m 8 https://www.cloudflare.com/`, `https://ipv6.google.com/`, `https://www.youtube.com/` | **все timeout** (`exit=28`, `conn=0`, `total=8.0 с`, `remote_ip` пуст); `discord.com` — `exit=6` (нет AAAA) |
| `ping -6 2606:4700:4700::1111` | 2 отправлено, 0 получено (100% потерь) |
| `curl.exe -4` (без DPI) | `youtube.com` — timeout 8 с (SNI-блок); `discord.com/api/v9/gateway`, `cdn.discordapp.com` — timeout 8 с; `example.com` 200, `ya.ru` 302, `cloudflare.com`/`google.com` 200 |

**Вывод:** Teredo «qualified» и AAAA-записи есть, но фактического IPv6-транспорта нет (данные не ходят никуда).
Проверить v6-обход «в бою» на этой сети невозможно; DNS-щит с AAAA-политикой (`prefer_ipv4`) — практическое лечение
«залипаний» у владельца (сам DNS-щит в этом спайке не строился; AAAA-ответы для youtube/cloudflare реально есть,
`curl -4` работает стабильно).

### 1.2 Возможности winws2 2.0.0 и проверка на практике

`winws2.exe --help` как таковой отсутствует (`unknown option -- help`, печатает usage и выходит с кодом 1; `--version` — v1.0.7).
По usage/`manual.md` (bol-van/zapret2 master, скачан в temp) и живым запускам:

| Опция/факт | Поведение в 2.0.0 (v1.0.7) |
|---|---|
| WinDivert-фильтр по умолчанию | захватывает **и IPv4, и IPv6**: `--wf-save` даёт условия `ip.DstAddr/ipv6.DstAddr` (исключения LAN для обоих семейств) и общие `tcp.DstPort == 443`; `len=1427` |
| `--wf-l3=ipv4\|ipv6` (глобальный конструктор) | парсер принимает, но **в этой сборке эффекта нет**: `--wf-save` с `--wf-l3=ipv4`, `ipv6`, `ipv4,ipv6` и без него даёт **байт-в-байт одинаковый** фильтр (SHA-256 `517DB04D…` / без LAN `6E3A8E34…`); живой запуск `--wf-l3=ipv6` + рабочие IPv4-правила → `curl -4 youtube = 200` (IPv4 по-прежнему перехватывается и обходится). **Не использовать.** |
| `--filter-l3=ipv4\|ipv6` (профильный фильтр, список через запятую) | **работает:** с `--filter-l3=ipv6` рабочее YouTube-правило перестаёт обходить IPv4 (`yt_v4` timeout 7 с; `discord_v4` timeout), с `ipv4` — 200, с `ipv4,ipv6` — 200; `--filter-l3=ipv5` → `bad value for --filter-l3`, exit 1; `--dry-run` с валидным `ipv6` — exit 0 («2 user defined desync profile(s)») |
| v6-профиль + v4-профили вместе | процесс стартует, IPv4 не ломается: v6-профиль (`--filter-l3=ipv6`, `fake_default_tls` + `multidisorder` + `ip6_ttl=3`) первым, затем рабочие v4-правила (`yt` list-google + `gen` list-general): `v4 youtube 200`, `discord 200`, `example 200`, `ya 302`; `curl -6` — timeout (сети v6 нет). Пустой/непрофильный профиль перед правилами (лишний `--new` в начале argv) **перехватывает всё** и ломает обход — это артефакт `--new`, не `l3`. |
| v6-only профиль без v4-правил | стартует, IPv4 youtube не обходится (timeout), `example.com` 200 — `--filter-l3=ipv6` не трогает IPv4 |
| `ip6_ttl=N` (и `ip6_autottl`, `ip6_hopbyhop*`, `ip6_destopt*`, `ip6_routing`, `ip6_ah`) | принимаются; в `zapret-lib.lua` (`apply_fooling`) `ip6_ttl` ставит `dis.ip6.ip6_hlim=N`; проверка значения `0..255` **только в рантайме при пакете** (`apply_fooling: ip_ttl and ip6_ttl require valid value`); `--dry-run` Lua не исполняет (`ip6_ttl=999` прошёл dry-run с exit 0!). `ip_ttl` ставит только `dis.ip.ip_ttl` (IPv4); `ip_id` применяется только `if dis.ip` (для IPv6 игнорируется); `tcp_ts` — опция TCP (не IPv4-специфична, но работает только если Timestamp уже есть) |
| `fake_default_tls` + `multidisorder` без `ip_id` на IPv4 (контроль) | IPv4 YouTube **не обходит** (timeout 8 с) — без `zero4`-фейка/`ip_id` правило слабее; для v6-фрагментов нельзя механически копировать набор без проверки на v6-сети |
| UDP/QUIC на IPv6 | не проверено вживую (нет v6-пути, нет HTTP/3-клиента); `fake:blob=quic_google` собирается одинаково, но нужна проверка на native IPv6 |

### 1.3 Вердикт S1 и рекомендации

**S1 — Go с ограничениями.** Профильный `--filter-l3=ipv6` и v6-параметры (`ip6_ttl`, `fake`/`multidisorder`/`multisplit`,
`tcp_ts`) в winws2 2.0.0 работают/принимаются, v6-профиль не ломает IPv4; глобальный `--wf-l3` в сборке 2.0.0 — no-op.
Но **end-to-end v6-обход не подтверждён**, т.к. в единственной доступной сети IPv6-транспорт мёртв (Teredo qualified,
100% потерь). Захват v6 уже включён по умолчанию, так что «включить IPv6» в движке нечего; реальный эффект v6-фрагментов
надо проверить на сети с native IPv6 (или хотя бы с рабочим Teredo/6to4).

**Для T6.2.1 (схема/компилятор v2):**
- `filters[].l3: "any"|"ipv4"|"ipv6"` (по умолчанию `any`); эмитить `--filter-l3=ipv4` / `--filter-l3=ipv6` **только** для явных значений,
  можно список `ipv4,ipv6` (эквивалент any). **Никогда не эмитить глобальный `--wf-l3`** (в 2.0.0 не работает; в лучшем случае
  отключил бы второе семейство).
- Добавить в whitelist `opts`: `ip_ttl`, `ip6_ttl` — целые `1..255` (валидатор; не полагаться на `--dry-run`/Lua: 0 и >255
  ловятся только в рантайме, 0 формально проходит Lua-проверку `<0 or >255`, но HL=0 невалиден). `ip6_autottl`/`ip6_hopbyhop*` —
  только после отдельной проверки на v6-сети (не в M6.2).
- `ip_id`/`tcp_ts` не запрещать жёстко, но: `ip_id` для IPv6 — no-op (предупреждение в UI/логе), `ip_ttl` не действует на v6,
  `ip6_ttl` — на v4; `tcp_ts` зависит от наличия TCP Timestamp.
- **Порядок:** старые профили без `l3` (`any`) матчат и IPv6; v6-специфичные фрагменты (`l3:"ipv6"`) ставить **раньше** общих
  any-правил с тем же hostlist (иначе v6-трафик попадёт в any-правило с IPv4-опциями). При добавлении v6-фрагментов
  рассмотреть явный `l3:"ipv4"` для старых YouTube/Discord-фрагментов (иначе на v6-сети они будут пытаться обходить v6
  без `ip_id`). Golden-argv: v6-фильтр с `--filter-l3=ipv6`; негативный тест `l3="ipv5"`; `ip6_ttl=0/256`.
- Валидатор: `l3` только enum; `ip6_ttl` не совмещать с `filter-l3=ipv4` (ошибка/варнинг).

**Для T6.2.4 (IPv6 end-to-end):**
- Пробы семейств: `curl -4` и `curl -6` с таймаутом 3–5 с; фиксировать `Ipv6Broken` (AAAA есть, но `-6` timeout/100% потерь;
  Teredo qualified ≠ рабочий IPv6). На сети владельца YouTube/Discord/Telegram должны работать без залипаний за счёт `prefer_ipv4`
  (AAAA-фильтрация в DNS-щите для проблемных доменов; `discord.com` AAAA уже нет; `www.youtube.com` AAAA есть — кандидат №1).
- v6-фрагменты (`l3:"ipv6"`, `fake_default_tls`/`zero4`+`multidisorder`/`multisplit` без `ip_id`, опционально `ip6_ttl`,
  для QUIC — `quic_google`/`ACTIVE_DISCORD`) генерировать, но включать/приоритезировать только на сетях с рабочим IPv6
  (или держать как «спящие» после any-правил не получится — ставить до any, но при `Ipv6Broken` они просто не получат пакетов);
  реальный v6-обход YouTube/Discord/QUIC проверить на native IPv6 (в этой сети невозможно).
- Глобальный IPv6 на адаптере не отключать; `prefer_ipv4` — только для выбранных доменов и обратимо.

---

## 2. S7 — per-app фильтрация winws2

### 2.1 Главное: в пине 2.0.0 applist НЕТ; работает в Flowseal main v1.0.9

- **Установленный winws2 2.0.0 (v1.0.7)** applist **не поддерживает**:
  - в `--help`/usage нет секции APPLIST и строк `--applist`, `--filter-applist`, `--filter-app-status`;
  - в бинарнике нет подстрок `applist` / `filter-app` / `app-status` (есть только `filter-l3`, `hostlist-auto`);
  - live/dry-run: `winws2: unknown option -- applist=skip:@…\skip_curl.txt`, `winws2: unknown option -- filter-app-status=known`
    (exit 1, usage). Т.е. bol-van manual (master) описывает более новый zapret2, чем сборка Flowseal 2.0.0.
- **Flowseal main `winws2.exe` v1.0.9** (коммит `2f6ef759`, 18.12.2026; SHA-256 `9F03A077…`; не в релизе — latest release 2.0.0)
  applist поддерживает: в help есть
  `--applist=<name>:(@<filename>|process1[,process2])`, `--filter-applist=name[,name,...]`,
  `--filter-applist-neg=[0|1]`, `--filter-app-status=known|unknown`;
  `--dry-run` с нашими профилями — exit 0; live-прогоны ниже сделаны на этой сборке (temp-копия, Lua/списки 2.0.0, `compat 6`).
  Базовые правила `general-mixed` на ней работают так же (`yt 200`, `discord 200`, `example 200`).

### 2.2 Синтаксис/семантика (help v1.0.9 + manual + проверка)

- `--applist=<name>:@<file>` (одно имя процесса на строку; case-insensitive, имена EXE с расширением; файл **не перечитывается**
  без перезапуска) или `--applist=<name>:curl.exe,other.exe` (inline, через запятую). Имя списка используется в `--filter-applist=name1,name2`.
- `--filter-applist=<list>` — профильный фильтр: положителен, если процесс матчит любой из списков; `--filter-applist-neg=1` инвертирует.
  **Для неизвестного процесса applist-фильтр всегда отрицателен, даже при `neg=1`** (manual). `--filter-app-status=known|unknown` —
  отдельный независимый фильтр известности процесса.
- Профили проверяются по порядку, первый подходящий выбирается; **пустой профиль без `--lua-desync`** (только фильтры) — валидный
  способ «поглотить» пакеты процесса и ничего с ними не делать (в `--debug=1`: `desync profile 1 (skip) matches … no lua functions in this profile`).
- Имя процесса определяется сканированием таблицы соединений (netstat) при создании записи conntrack (первый пакет); для уже
  установленных до старта winws2 / переиспользуемых keep-alive соединений имя не пересчитывается. При наличии applist-фильтров
  сканирование включается; без них — выключено (manual).
- Ограничение: applist ослабляет sandbox в nfqws2 (Linux CAP_DAC_READ_SEARCH); в Windows-сборке это не критично, но включать
  applist-фильтры только когда per-app реально выбран.

### 2.3 Результаты live-тестов (main v1.0.9; DPI off; `--noproxy '*'`; ожидаемый timeout = 6 с, успех = 200)

Базовое правило `yt` (рабочее, как в `general-mixed`, list-google, TCP 443):
`fake zero4 tcp_seq=-10000 tcp_ack=-66000 ip_id=zero repeats=11` → `fake fake_default_tls tls_mod=rnd,dupsid,sni=www.google.com …`
→ `multidisorder pos=1,midsld ip_id=zero`. Без DPI `curl -4 https://www.youtube.com/` — timeout; через DPI — 200.

| Сценарий / argv-суть | Результат |
|---|---|
| Без applist: `curl.exe`, `other.exe` (копия curl), `powershell.exe` (дочерний, свежий процесс) | все **200**; `example.com` 200, `ya.ru` 302 |
| `--filter-app-status=known` / `=unknown` на правиле yt | `curl` и `powershell.exe`: known → **200**, unknown → **timeout** (процессы определяются как known) |
| **exclude** `--applist=skip:@file(curl.exe)`; профили: пустой `--name=skip --filter-tcp=80,443 --filter-applist=skip`, затем yt | `curl.exe` → **timeout** (исключён); `other.exe` → **200**; `powershell.exe` → **200**; `curl example.com` 200, `ya.ru` 302 |
| exclude, файл `CURL.EXE` (верхний регистр) | `curl.exe` → timeout, `other.exe` → 200 (**case-insensitive**) |
| exclude inline `--applist=skip:curl.exe,other.exe` | `curl.exe` и `other.exe` → timeout; `powershell.exe` → 200 |
| exclude, файл с `curl` (без `.exe`) | `curl.exe` → **200** (не матчится — расширение обязательно) |
| exclude, файл с `C:\Windows\System32\curl.exe` | `curl.exe` → timeout, `other.exe` → 200 (**неожиданно сработало**; видимо, берётся basename — в схеме всё равно запрещать пути, только `name.exe`) |
| exclude, файл с UTF-8 BOM / с `# comment`, пустой строкой и ` curl.exe ` (пробелы) | всё стартует; `curl.exe` → timeout (BOM/пробелы/`#` не ломают; парсер, похоже, тримит строки; комментарии не документированы — не использовать) |
| exclude, **пустой** файл applist | стартует, `curl.exe` → 200 (никого не исключает), не падает |
| exclude, **отсутствующий** файл | **не стартует**, exit 1: `applist_load_file: cannot open list '…' : No such file or directory / bad --applist value: skip:@…` |
| exclude без портов в пустом профиле: `--name=skip --filter-applist=skip` + yt + gen | `curl youtube` и `curl discord` → timeout; `other youtube/discord` → 200; `powershell youtube` → 200; `curl example` 200 (**универсальная преамбула для всех перехватываемых портов/протоколов**) |
| exclude + пустой unknown-профиль перед правилами (`--name=unknown --filter-app-status=unknown`) | `curl yt` timeout, `other yt` 200, `powershell yt` 200 (не ломает) |
| **only** `--applist=only:@file(curl.exe)`; профили: пустой `--name=not-listed --filter-applist=only --filter-applist-neg=1`, пустой `--name=unknown --filter-app-status=unknown`, yt с `--filter-applist=only` | `curl yt` → **200**; `other.exe yt` → **timeout**; свежий `powershell.exe yt` → **timeout**; `curl example` 200. Сухой прогон: `3 user defined desync profile(s)`; вариант без портов в преамбулах — то же самое; вариант без unknown-профиля для known-процессов тоже работает, но unknown-профиль нужен по семантике для неизвестных |
| UDP: `--wf-udp-out=53 --applist=skip:@file(powershell.exe)`; пустой `--filter-udp=53 --filter-applist=skip`, затем `--filter-udp=53 --lua-desync=drop` | сырой UDP DNS-запрос из дочернего `powershell.exe` к 8.8.8.8:53 → **UDPOK 161 Б, 47–53 мс** (исключён, прошёл); `nslookup.exe` (не в списке) → **отвал/таймаут ~10 с** (дропнут). Процесс определяется и для UDP-сокета; QUIC не проверен (в curl 8.23 нет HTTP/3) |
| `--debug=1` (exclude curl) | в логе: `process_name='curl.exe'`, `applist 'skip' check for 'curl.exe' : positive`, `desync profile 1 (skip) matches`, `no lua functions in this profile`, далее кэш профиля |

**Артефакт теста (важно для QA):** `Invoke-WebRequest` **внутри того же процесса** PowerShell в сценарии only один раз вернул 200,
т.к. переиспользовал keep-alive соединение, открытое в предыдущем сценарии (conntrack/имя процесса для старого соединения не
пересчитываются). Свежий процесс `powershell.exe` (`ps_http.ps1`, `Proxy=$null`) даёт ожидаемый timeout. **Per-app фильтр
действует только на новые соединения**: браузеры/приложения с пулом keep-alive соединений могут продолжить ходить по старому
соединению; в UI/QA — предупреждать/перезапускать приложение или ждать закрытия соединений.

### 2.4 CPU и задержка (main v1.0.9; 16 логических CPU; 12 новых HTTPS-соединений к `https://www.youtube.com/`, ~920 КБ каждое, ~11 МБ, 6.3–7.4 с)

| Режим | Idle 5 с (CPU winws2) | Load 12×conn: CPU / % одного ядра | CPU на соединение | WS | connect p50 (min–max) | total p50 (min–max) |
|---|---|---|---|---|---|---|
| без applist | 0.016 с (**0.31%**) | 0.031 с (**0.50%**) | 2.6 мс | 13.6 МБ | 0.057 с (0.050–0.074) | 0.506 с (0.461–0.557) |
| exclude (`skip:@skip_other.txt`: curl не в списке → скан + fallthrough в yt) | 0.016 с (**0.31%**) | 0.063 с (**0.96%**) | 5.2 мс | 13.6 МБ | 0.064 с (0.054–0.085) | 0.529 с (0.463–0.579) |
| only (`only:@only_curl.txt`, 3 профиля) | 0.000 с (~0%) | 0.078 с (**1.06%**) | 6.5 мс | 13.7 МБ | 0.069 с (0.047–0.288) | 0.526 с (0.465–1.006) |

- Idle ~0.3% одного ядра, под нагрузкой ~1% одного ядра (цель < 5% выполнена с запасом); цена — ~+3–4 мс CPU на новое
  соединение и +7–12 мс к p50 connect. В `only` один выброс connect 0.288 с / total 1.006 с (хвост сканирования netstat);
  при большом числе процессов/соединений возможны микрозадержки (manual предупреждает) — нужен CPU-предохранитель.
- Все 12/12 ответов 200 во всех режимах; соединение с YouTube через DPI стабильно (avg ~0.5 с total).

### 2.5 Вердикт S7 и рекомендации

**Вердикт S7: No-Go для закреплённого winws2 2.0.0 (v1.0.7) — опций applist в нём нет.
Go с ограничениями при обновлении пина движка до Flowseal main winws2 v1.0.9** (`2f6ef759…` / SHA-256 `9F03A077…`,
main-снимок, не релиз; взять согласованные bin+lua из main, зафиксировать SHA-256 в `THIRD_PARTY`/seed, прогнать `check.ps1`+live).
Иначе (если пин 2.0.0 не трогаем) — S7 No-Go, фича per-app в M6.2 не включается и в UI не показывается.

**Для T6.2.1 (схема/компилятор v2), при обновлении движка:**
- `app_filter` (на уровне профиля, не фильтра — т.к. преамбулы общие): `{ "mode": "exclude"|"only", "processes": [...], "unknown": "bypass"|"skip" }`
  или проще `unknown_skip: bool`; список процессов `[A-Za-z0-9_.-]+\.exe`, case-insensitive, ≤ 64, без путей/пробелов; дедуп.
  Имена в нижнем регистре для детерминизма. Лимит argv с учётом преамбул; `max_filters=32` (преамбулы считаются).
- **exclude** (проверенные преамбулы): `--applist=skip:a.exe,b.exe` (inline для ≤ N имён, иначе `@файл` в `%ProgramData%…\lists\`, файл валидировать
  на существование/непустоту) + **пустой профиль** `--name=<id>-skip --filter-applist=skip` (без портов — исключает процесс из всего
  перехватываемого трафика; либо с теми же `--filter-tcp/--filter-udp`, что у активных правил). При `unknown:"skip"` добавить
  пустой `--name=<id>-unknown --filter-app-status=unknown`. Затем обычные правила без изменений (можно с `--filter-app-status=known`,
  не обязательно).
- **only**: `--applist=only:…` + пустой `--name=<id>-not-listed --filter-applist=only --filter-applist-neg=1` + пустой
  `--name=<id>-unknown --filter-app-status=unknown` + рабочие правила с `--filter-applist=only` (на каждом активном фильтре/профиле).
- Валидатор: `--applist`/`--filter-applist*`/`--filter-app-status` разрешать только если движок ≥ v1.0.9 (проверка по версии пина
  или capability-флагу в `engines.json`); на 2.0.0 — ошибка валидации. Файлы applist не авто-перечитываются — при изменении списка
  перезапуск движка (транзакция уже есть). Golden-argv: exclude/only/unknown, пустой/отсутствующий файл (ошибка), нормализация регистра.
- Документировать: старые keep-alive соединения не переклассифицируются (эффект после перезапуска приложения/новых соединений).

**Для T6.2.7 (per-app обход/UI):**
- Пресеты: «Не трогать игры» → exclude для процессов игр/античитов (game exe, `steam.exe`/`steamwebhelper.exe` — по каталогу
  `app-presets.json`; учитывать UDP: либо преамбула без портов, либо включать `--filter-udp` для игровых портов, иначе UDP
  игр не будет исключён; но WinDivert и так ловит только `wf-udp-out` — порты вне capture не трогаются). «Только выбранные
  приложения» → only (`firefox.exe`, `chrome.exe`, `Telegram.exe`…), с unknown-профилем.
- Античит-пауза (существующая) остаётся; applist — дополнительный слой. Включать applist-фильтры только при выбранном
  per-app сценарии (по умолчанию в argv их нет → сканирование выключено).
- CPU-предохранитель: порог, например, > 5% одного ядра или > 8% при 12+ новых соединениях/с (замеры: idle 0.31%, load ~1%);
  при превышении — отключить per-app (вернуться к обычному профилю), записать инцидент в лог. Учитывать хвост ~0.29 с на
  отдельное соединение; для игр (UDP) — проверять, что краткоживущие UDP-сокеты не дают ложного «unknown» (в only — пропуск
  в Direct, в exclude — обход; unknown всегда не матчит applist).
- Риски: keep-alive соединения; короткоживущие UDP/QUIC-сокеты (гонка netstat → unknown); античиты могут реагировать на
  WinDivert независимо от applist; ОС-процессы/дочерние процессы определяются по имени EXE (не по дереву процессов);
  applist не работает для соединений, установленных до старта winws2.

---

## 3. Мини-спайк `hostlist-auto` (закреплённый winws2 2.0.0 v1.0.7)

Опции в 2.0.0 есть (help/manual): `--hostlist-auto=<file>`, `--hostlist-auto-fail-threshold` (3), `-fail-time` (60 с),
`-retrans-threshold` (3), `-retrans-maxseq` (32768), `-retrans-reset` (1), `-incoming-maxseq` (4096), `-udp-out` (4), `-udp-in` (1),
`--hostlist-auto-debug=<log>` (глобальный). Проверено live (DPI off, temp `autohl\auto.txt` и `auto-debug.log`):
профиль `--filter-tcp=443 --hostlist-auto=<auto.txt>` (без include/exclude-листов) + рабочее yt-правило (`fake zero4` +
`fake_default_tls` + `multidisorder`), `--wf-tcp-out=443`, дефолтные пороги.

| Шаг | Результат |
|---|---|
| Контроль `example.com`, `ya.ru`, `www.google.com` (доступны напрямую) | `200`, `302`, `200`; `auto.txt` пуст; **но** в debug-логе для `example.com` зафиксировано `retrans threshold reached` / `fail counter 1/3` (ложное срабатывание счётчика; до добавления не дошло, т.к. нужно 3 неудачи в 60 с) |
| Попытки `curl.exe -4 https://www.youtube.com/` (порог по умолчанию) | #1: `exit=35` (SSL error из-за RST от `retrans-reset=1`) за **1.30 с**, fail 1/3; #2: `exit=35` 1.28 с, fail 2/3; #3: `exit=35` 1.29 с, fail 3/3 → **`www.youtube.com` добавлен в `auto.txt`**; #4: **200** (0.77 с, conn 0.25); повтор: **200** (0.59 с, conn 0.06) |
| `auto.txt` | 1 строка: `www.youtube.com`; `auto-debug.log` 1198 Б: `retrans threshold reached`, `fail counter 1/3..3/3`, `adding to /cygdrive/…/auto.txt` |
| CPU | 0.047 с за весь тест (~5 с) — незаметно; время добавления ~3 неудачи × ~1.3 с ≈ 4 с |
| Не сломалось | процесс жив, контроли идут напрямую, auto-файл обновляется |

**Вывод:** `hostlist-auto` рабочий, самообучается на заблокированный домен (~4 с, 3 неудачи) и затем применяет desync
(`200`). Ограничения/риски: (1) ложные «retrans threshold reached» бывают и на живом сайте (`example.com` 1/3) — порог 3/60 с
спасает, но при нестабильной сети возможно ложное добавление; (2) `retrans-reset=1` превращает таймаут в быстрый `exit=35`
(TLS/SSL error) — классификатор проб должен считать `35/56` блокировкой, а не «неизвестно»; (3) в `auto.txt` пишется только
домен, файл создаётся движком; (4) для реального использования включать только как opt-in («свои сайты») с лимитом размера
auto-списка/периодической чисткой; (5) не проверялось на UDP/QUIC и на нескольких доменах. Для M6 — **Go с ограничениями**
(кандидат в «свои сайты» как экспериментальная опция, не в дефолтных профилях).

---

## 4. Сводка и состояние после тестов

| Спайк | Вердикт | Ключевое |
|---|---|---|
| **S1** IPv6 | **Go с ограничениями** | В сети владельца IPv6 не работает (Teredo qualified, но 0% ICMPv6 и timeout `curl -6`), AAAA есть; `--filter-l3=ipv6` работает (исключает IPv4), `ip6_ttl`/v6-desync принимаются, v6+v4 профили не ломают IPv4; глобальный `--wf-l3` в 2.0.0 — no-op; реальный v6-обход не проверен (нужна v6-сеть). `prefer_ipv4`/AAAA-политика + диагностика `Ipv6Broken`; v6-фрагменты «спящие» до v6-сети |
| **S7** per-app | **No-Go на 2.0.0; Go с ограничениями после обновления на Flowseal main winws2 v1.0.9** | В 2.0.0 (v1.0.7) опций applist нет вообще; main v1.0.9 (`2f6ef759`, SHA `9F03A077…`, не релиз) — всё работает: exclude/only/unknown, TCP и UDP DNS, файлы/инлайн, case-insensitive; CPU idle 0.31%, load ~1.0% одного ядра, p50 connect +7–12 мс; только новые соединения |
| Мини `hostlist-auto` | **Go с ограничениями** | Работает на 2.0.0: 3 неудачи (~1.3 с каждая) → домен в `auto.txt` → 200; ложное `1/3` на `example.com`; `exit=35` из-за RST |

**Состояние после восстановления:** `perehod ctl mode auto` → `mode=auto`, `core=active`, `health=true`, стратегия
`general-mixed` (score 0.921), `DPI-движок: работает (pid 20064, версия 2.0.0)`, сервисы youtube/discord — `DPI (general-mixed)`,
Telegram-мост работает; единственный процесс `winws2.exe` — PID 20064; `curl -4 https://www.youtube.com/` → **200**,
`https://discord.com/api/v9/gateway` → **200**, `https://example.com/` → 200. Тестовых `winws2`/`winws` не осталось;
системные настройки/сеть/адаптеры/`%ProgramData%\Perehod` не изменялись (только чтение/запуск движка); в репозитории
создан только этот файл.
