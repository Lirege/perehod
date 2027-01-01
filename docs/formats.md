# Perehod — форматы и контракты

Канон форматов данных, файлов, IPC и валидации. Согласовано с `docs/architecture.md`, `.director/DECISIONS.md`,
`docs/research/*.md` и `assets/seed/profiles/SCHEMA-NOTES.md`. Версии форматов — целые числа; при несовместимом
изменении поле `*_version`/`schema_version` увеличивается, миграции идемпотентны.

## 1. Пути и версии

| Что | Путь | Примечание |
|---|---|---|
| Данные службы | `%ProgramData%\Perehod\` | ACL: SYSTEM + Administrators (без записи для Users) |
| Конфиг/состояние | `%ProgramData%\Perehod\config.json`, `state.json` | Без секретов |
| Секреты | `%ProgramData%\Perehod\secrets\subscriptions.bin` | DPAPI machine scope, ACL SYSTEM+Administrators |
| Движки | `%ProgramData%\Perehod\engines\<id>\<version>\` | Бинари + LICENSE + списки; ASCII-путь |
| Временные конфиги движков | `%ProgramData%\Perehod\run\` | Удаляются после остановки движка |
| Списки/пользовательские данные | `%ProgramData%\Perehod\data\lists\` | Переопределения/обновления списков (M3) |
| Логи службы | `%ProgramData%\Perehod\logs\` | 5×10 МБ, redaction |
| Отчёты | `%ProgramData%\Perehod\reports\` | zip от `export_report` |
| Seed (установка) | `assets/seed/` → копируется в `%ProgramData%\Perehod\seed\` | `engines.json`, `services.json`, `profiles/*.json` |
| Данные tg-ws-proxy | `%LocalAppData%\Perehod\tg-ws-proxy\` | ACL: пользователь + SYSTEM + Administrators; `TgWsProxy_data` |
| Логи UI | `%LocalAppData%\Perehod\logs\` | UI-процесс |
| Свои сайты и приложения | `%ProgramData%\Perehod\custom-sites.json` | ACL SYSTEM+Administrators; пишет только daemon (temp + rename) |
| Настройки UI | `%LocalAppData%\Perehod\ui-settings.json` | Пользовательский файл (тема), без секретов |
| Приватный ключ подписи feed (владелец, вне репо) | `%LocalAppData%\Perehod\keys\feed-ed25519.seed` | Ed25519 seed (32 байта) в hex (64 символа), ACL только текущий пользователь; не коммитить/не логировать/не печатать |
| Профильные паки | `%ProgramData%\Perehod\profile-packs\slots\{a,b}\{pack.json,meta.json}`, `active.json` | A/B-слоты, SHA-256+размер, откат (M6.0) |
| Канал IPC | `\\.\pipe\perehod-daemon-v1` | named pipe, JSON-lines |

Версии схем: `config_version = 1`, `state_version = 1`, `schema_version = 1` (seed/feed/пак),
`feed_version = 1 | 2` (payload feed; по умолчанию/актуальная — 2), `envelope v = 1`.
`engines.json` — `schema_version: 1`.

## 2. `ServiceDef` (seed `services.json`)

Файл: `assets/seed/services.json` → `%ProgramData%\Perehod\seed\services.json`.
Схема: `{ "schema_version": 1, "services": [ServiceDef, ...] }`.

```json
{
  "id": "youtube",
  "title": "YouTube",
  "enabled_default": true,
  "domains": ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com"],
  "ips": [],
  "ports": [443, 80],
  "probes": [
    {"kind": "http", "name": "web", "url": "https://www.youtube.com/", "timeout_ms": 4000, "family": "any"},
    {"kind": "youtube_video", "name": "video", "timeout_ms": 10000, "min_mbps": 2.0}
  ],
  "policy": {"prefer": "dpi", "proxy_fallback": true, "protected": false}
}
```

Правила:
- `id`: `[a-z0-9-]+`, уникален; `title` — человекочитаемый (русский/латиница).
- `domains` — суффиксы доменов без схемы/пути (можно `^dns.google`-нотацию hostlist только в списках, не здесь);
  `ips` — CIDR (для M2/M3); `ports` — TCP/UDP порты сервиса (для подсказок/списков).
- `probes`: `kind` ∈ `http | youtube_video | discord_gateway | udp_stun | tcp_connect | dns`;
  `name` уникален в сервисе; остальные поля зависят от `kind` (см. §4). Аддитивное поле
  `family` ∈ `any | v4 | v6` (M6.0, по умолчанию `any`; `any` при сериализации опускается) —
  семейство IP для пробы; старые seed `services.json` и JSON без поля валидны.
- `policy`: `prefer` ∈ `dpi | proxy` (по умолчанию в M1 у всех `dpi`); `proxy_fallback` — можно ли уводить в VPN
  при неудаче DPI; `protected: true` — сервис **никогда** не попадает под desync и его пробы обязательны для
  любой активной стратегии (контрольные).
- Валидатор: `protected=true` запрещает `prefer:"proxy"` и требует `proxy_fallback=false`; как минимум один
  protected-сервис с пробой обязателен; `id` и `name` уникальны.

**Seed-сервисы M1:**

| id | title | protected | domains / url проб | probes |
|---|---|---|---|---|
| `youtube` | YouTube | нет | `youtube.com`, `youtu.be`, `googlevideo.com`, `ytimg.com`, `ggpht.com` | `http https://www.youtube.com/` 4000 мс; `youtube_video` 15000 мс `min_mbps: 2.0` |
| `discord` | Discord | нет | `discord.com`, `discord.gg`, `discord.media`, `discordapp.net` | `discord_gateway https://discord.com/api/v9/gateway` 4000 мс; `http https://cdn.discordapp.com/` 4000 мс; `udp_stun stun.l.google.com:19302` 3000 мс (голос — L7-профиль Discord Voice) |
| `opencode` | OpenCode | **да** | `opencode.ai` | `http https://opencode.ai/` 5000 мс |
| `github` | GitHub | **да** | `github.com`, `api.github.com`, `raw.githubusercontent.com` | `http https://github.com/` 5000 мс |
| `yandex` | Яндекс | **да** | `yandex.ru`, `ya.ru` | `http https://ya.ru/` 5000 мс |
| `gosuslugi` | Госуслуги | **да** | `gosuslugi.ru` | `http https://www.gosuslugi.ru/` 5000 мс |
| `steam` | Steam | **да** | `steampowered.com`, `steamcommunity.com` | `http https://store.steampowered.com/` 5000 мс |

Примечание: `discord_gateway` — GET `https://discord.com/api/v9/gateway`; успех — HTTP 200, JSON-объект с
полем `url`, строкой `wss://...` (HTML-заглушка/капча провайдера → `Fail(Http)`). WSS-апгрейд не выполняется
(текст/голос в клиенте проверяются вручную); `cdn` покрывает статику/медиа Discord.
`enabled_default`: youtube/discord — `true`, protected — `true` (они всегда проверяются, но не «обходятся»).

**Каталог M3 (12 сервисов, `enabled_default: false`, по одной http-пробе на главную страницу):**

| id | title | domains |
|---|---|---|
| `instagram` | Instagram | `instagram.com`, `cdninstagram.com`, `fbcdn.net` |
| `facebook` | Facebook | `facebook.com`, `fb.com`, `fbcdn.net`, `fbsbx.com` |
| `whatsapp` | WhatsApp | `whatsapp.com`, `whatsapp.net`, `wa.me` |
| `telegram` | Telegram | `telegram.org`, `telegram.me`, `t.me`, `telegram-cdn.org`, `tdesktop.com` |
| `x` | X (Twitter) | `x.com`, `twitter.com`, `twimg.com`, `t.co` |
| `spotify` | Spotify | `spotify.com`, `scdn.co`, `spotifycdn.com` |
| `twitch` | Twitch | `twitch.tv`, `ttvnw.net`, `jtvnw.net` |
| `openai` | ChatGPT / OpenAI | `chatgpt.com`, `openai.com`, `oaistatic.com`, `oaiusercontent.com` |
| `anthropic` | Claude / Anthropic | `claude.ai`, `anthropic.com` |
| `linkedin` | LinkedIn | `linkedin.com`, `licdn.com` |
| `reddit` | Reddit | `reddit.com`, `redd.it`, `redditmedia.com`, `redditstatic.com` |
| `proton` | Proton | `proton.me`, `protonmail.com`, `protonvpn.com` |

Политика у всех не-protected: `prefer: dpi`, `proxy_fallback: true`. Всего в `seed/services.json` 19 сервисов
(7 базовых включены по умолчанию + 12 каталога выключены). Общие списки покрытия (Re:filter/geosite) в автономной
сборке не загружались — слоты для них зарезервированы в `data/lists/` и feed M3+.

## 3. `StrategyProfile` и компилятор winws2

Файлы: `assets/seed/profiles/<id>.json` (8 шт., M1). В feed M3 — те же файлы с подписью; `raw_args` в feed
запрещён. Движок: Flowseal zapret-discord-youtube **2.0.0** (`winws2.exe` + Lua).

### 3.1 Схема JSON

```json
{
  "id": "general",
  "engine": "winws2",
  "title": "General: fake QUIC и split TLS (hostlist)",
  "for_services": ["youtube", "discord", "general"],
  "isp_hints": [],
  "capture": {
    "tcp_out": [80, 443, 2053, 2083, 2087, 2096, 8443],
    "udp_out": [443, [19294, 19344], [50000, 50100]]
  },
  "filters": [
    {
      "proto": "udp",
      "ports": [443],
      "hostlist": ["lists/list-general.txt"],
      "hostlist_domains": null,
      "hostlist_exclude": ["lists/list-exclude.txt"],
      "filter_l7": null,
      "ipset": null,
      "payload": ["quic_initial"],
      "desync": [
        { "type": "fake", "opts": { "blob": "quic_google", "repeats": 6 } }
      ]
    },
    {
      "proto": "udp",
      "ports": [[19294, 19344], [50000, 50100]],
      "hostlist": null,
      "hostlist_domains": null,
      "hostlist_exclude": null,
      "filter_l7": ["discord", "stun"],
      "ipset": null,
      "payload": ["discord_ip_discovery", "stun"],
      "desync": [
        { "type": "fake", "opts": { "blob": "ACTIVE_DISCORD", "repeats": 6 } }
      ]
    },
    {
      "proto": "tcp",
      "ports": [80, 443],
      "hostlist": ["lists/list-general.txt"],
      "hostlist_domains": null,
      "hostlist_exclude": ["lists/list-exclude.txt"],
      "filter_l7": null,
      "ipset": null,
      "payload": ["tls_client_hello"],
      "desync": [
        { "type": "fake", "opts": { "blob": "tls_google", "tcp_ts": -600000, "repeats": 6 } },
        { "type": "fake", "payload": ["http_req"], "opts": { "blob": "tls_sferum", "tcp_ts": -600000, "repeats": 6 } }
      ]
    }
  ],
  "raw_args": null
}
```

Поля:
- `id` (= имя файла без `.json`), `engine` всегда `"winws2"`, `title`, `for_services` (подмножество id сервисов +
  `general`), `isp_hints` (подсказки ISP, `[]` пока нет проверенных), `raw_args` всегда `null`.
- `capture.tcp_out`/`capture.udp_out`: массив элементов «порт» (число 1..65535) или «диапазон» `[lo, hi]`.
  Обязан совпадать с union `filters[].ports` (валидатор сверяет; компилятор может считать union сам).
- `filters[]`:
  - `proto`: `"tcp" | "udp"`.
  - `ports`: та же нотация (`число | [lo, hi]`), непусто.
  - `hostlist`: массив путей относительно корня движка (`lists/...`) или `null`; `hostlist_domains`: массив доменов
    или `null`; `hostlist_exclude`: массив путей или `null`; `filter_l7`: массив из whitelist
    `http|tls|quic|wireguard|dht|discord|stun|unknown` или `null`; `ipset`: **всегда `null`** (в M1/M2 не
    поддерживается; ненулевое — ошибка валидации).
  - `payload`: непустой массив из `tls_client_hello | http_req | quic_initial | discord_ip_discovery | stun |
    unknown | known | all` (для seed-профилей — без `all`).
  - `out_range` / `in_range` (опционально, отсутствуют в seed-профилях): строка в синтаксисе winws2
    (`-n2|-n3|-n4|...`, `-s1`, `x`, `a`); если заданы — выводятся явно перед шагами.
  - `desync[]`: упорядоченные шаги `{ "type": <whitelisted>, "payload"?: [...], "out_range"?: "...",
    "in_range"?: "...", "opts": { ... } }`. Step-level `payload`/`out_range`/`in_range` действуют на этот шаг
    (и до следующего переопределения в порядке вывода; в seed-профилях payload повторяется на каждом шаге фазы).
- `opts`: JSON-объект; значения: число (включая отрицательные), строка, boolean `true` (флаг без `=value`),
  массив скаляров (через запятую), вложенных объектов нет. `false`/`null` не выводятся.

### 3.2 Компиляция в argv

Вход: путь `<engine>\` (например `C:\ProgramData\Perehod\engines\zapret\2.0.0`), профиль, флаги (завсегда
`with_protected_exclude = true`). cwd процесса = `<engine>\bin`. Аргументы передаются массивом (без shell).

1. **Глобальный префикс (до первого профиля):**
   - `--wf-tcp-out=<union tcp_out>` и `--wf-udp-out=<union udp_out>` (диапазоны `lo-hi`, через запятую, по
     возрастанию; только если union непуст). Синтаксис 1.x (`--wf-tcp/--wf-udp`) не используется.
   - Если в любом `opts` (в полях `blob` или `pattern`) встречается `zero4` → `--blob=zero4:0x00000000`
     (один раз, до `--lua-init`).
   - `--lua-init=@<engine>\lua\blobs.lua` → `--lua-init=@<engine>\lua\zapret-lib.lua` →
     `--lua-init=@<engine>\lua\zapret-antidpi.lua` (строго в этом порядке; версии EXE и Lua — из одного релиза,
     `NFQWS2_COMPAT_VER=6`). `wssize*`/`quic-upgrade.lua` не подключаются (YouTube WS выключен, ALT4 не в seed).
2. **Для каждого фильтра** (в порядке `filters[]`):
   - `--name=<id>` (уникальное ASCII-имя внутри профиля; компилятор генерирует `<profile-id>-<n>` или
     семантическое `Domain_Quic`/`Discord_Voice`/… — без пробелов/кавычек; допускается `--new=<name>`).
   - `--filter-tcp=<ports>` или `--filter-udp=<ports>`.
   - `--filter-l7=<список>` если `filter_l7` не null.
   - `--hostlist=<engine>\<path>` для каждого элемента `hostlist`; `--hostlist-domains=<d1,d2,...>` если
     `hostlist_domains`; `--hostlist-exclude=<engine>\<path>` для каждого `hostlist_exclude`.
   - Для фильтров с `hostlist` или `hostlist_domains` **компилятор добавляет**
     `--hostlist-exclude=<engine>\lists\protected-exclude.txt` (Perehod-файл с protected-доменами; валидатор
     проверяет его наличие при установке движка). Шаблоны `--template`/`--import` не выводятся.
   - `--ipset`, `--ipset-exclude` **не выводятся никогда** (ipset off).
   - `--payload=<a,b>` (всегда явно; из фильтра или шага) → `--out-range=<...>` (если задан; для `payload=all`
     обязателен) → `--in-range=<...>` (если задан).
   - Для каждого шага `desync[]` по порядку: при смене step-level `payload`/`out_range`/`in_range` выводится
     соответствующая опция; затем `--lua-desync=<type>[:<k>=<v>|:<flag>]...`:
     - `opts` в порядке ключей JSON: скаляр → `:k=v`; `true` → `:k`; массив → `:k=v1,v2,...`;
     - `blob`/`seqovl_pattern`/`pattern` (у `udplen`) — имя blob из whitelist;
     - `tls_mod` — значение с запятыми и внутренним `=` (например `rnd,dupsid,sni=www.google.com`).
   - Профиль завершается `--new` (между/после профилей; последний `--new` допустим).
3. **Whitelisted `type` desync:** `fake`, `multisplit`, `multidisorder`, `fakedsplit`, `fakeddisorder`,
   `hostfakesplit`, `udplen`, `syndata`, `send`, `drop`, `rst`, `quic_upgrade` (последний — только если появится
   явная поддержка `quic-upgrade.lua`; в seed не используется). `wssize*` запрещены в M1.
4. **Whitelisted `opts`-ключи** (значения по типам): `blob`, `seqovl_pattern`, `pattern`, `host`, `tls_mod`
   (строки); `repeats` (1..12), `seqovl` (1..65535), `tcp_seq`, `tcp_ack`, `tcp_ts`, `increment` (целые),
   `min`, `max` (целые 1..65535); `pos` (число или массив чисел/маркеров из whitelist: `host`, `endhost`, `midhost`,
   `midsld`, `sld+N`, `endhost-N`, `midsld±N`, где N 0..64); `ip_id` ∈ `seq|rnd|zero|none`; `dir` ∈ `in|out`;
   boolean-флаги `nofake4` (и `nofake1..4` при необходимости), `tcp_ts_up`. Неизвестный ключ/тип → ошибка
   валидации.
5. **Blob-имена**: имена из `lua/blobs.lua` релиза 2.0.0 (`quic_google`, `quic_google2`, `quic_google3`,
   `ACTIVE_DISCORD`, `ACTIVE_GAME`, `tls_google`, `tls_google2`, `tls_google3`, `tls_sferum`, `tls_4pda`, `stun`,
   `stun2`, `quic_4pda`, `quic_5ka`, `quic_lemana`, `quic_rutube`, `quic_steam_*`, `tls_steam_*`, `tls_teamspeak`
   и т.п. — точный список из `blobs.lua`) + встроенные `fake_default_tls`, `fake_default_http` + специальный
   `zero4` (только вместе с глобальным `--blob=zero4:0x00000000`). `quic_upgrade`-специфичные имена не в whitelist.

**Пример argv (seed `general.json`, cwd `...\2.0.0\bin`, фрагмент):**

```
winws2.exe
  --wf-tcp-out=80,443,2053,2083,2087,2096,8443
  --wf-udp-out=443,19294-19344,50000-50100
  --lua-init=@C:\ProgramData\Perehod\engines\zapret\2.0.0\lua\blobs.lua
  --lua-init=@C:\ProgramData\Perehod\engines\zapret\2.0.0\lua\zapret-lib.lua
  --lua-init=@C:\ProgramData\Perehod\engines\zapret\2.0.0\lua\zapret-antidpi.lua
  --name=general-1 --filter-udp=443
    --hostlist=C:\ProgramData\Perehod\engines\zapret\2.0.0\lists\list-general.txt
    --hostlist-exclude=C:\ProgramData\Perehod\engines\zapret\2.0.0\lists\list-exclude.txt
    --hostlist-exclude=C:\ProgramData\Perehod\engines\zapret\2.0.0\lists\protected-exclude.txt
    --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=6
  --new
  ...
```

### 3.3 Валидатор профиля

Ошибка (не Warning) при любом из:
- `id` не совпадает с именем файла / не `[a-z0-9-]+`; `engine != "winws2"`; `raw_args != null` в feed/M1;
  `filters` пуст; `for_services` пуст или содержит неизвестный id.
- `capture` не совпадает с union `filters[].ports`; порт вне 1..65535; диапазон `lo > hi`; пустой `capture` при
  непустых фильтрах.
- `ipset != null`; любой `--ipset`/`--ipset-exclude` в профиле (поля нет вообще — только `null`).
- Фильтр без `hostlist` и без `hostlist_domains`, **кроме** whitelisted Discord Voice: `proto=udp`,
  `ports == [[19294,19344],[50000,50100]]`, `filter_l7 == ["discord","stun"]`, `hostlist/hostlist_domains/hostlist_exclude`
  null, `ipset` null, `payload == ["discord_ip_discovery","stun"]`.
- Protected-домены (opencode.ai, github.com, api.github.com, raw.githubusercontent.com, yandex.ru, ya.ru,
  gosuslugi.ru, steampowered.com, steamcommunity.com) встречаются во включающих `hostlist` (эффективное содержимое
  файла с учётом `^`/`!`-префиксов) или в `hostlist_domains`; либо в профиле отсутствует
  `hostlist_exclude`-ссылка на `lists/list-exclude.txt` у hostlist-фильтра (компилятор всё равно добавит
  protected-exclude, но seed-профили обязаны иметь базовый exclude).
- Неизвестный `type`/`opts`-ключ/blob/транспорт; `repeats` вне 1..12; `seqovl` вне 1..65535; `pos` вне whitelist;
  `payload` пуст или содержит неизвестный тип; `payload=all` без `out_range` (для широких профилей; в M1/M2
  запрещён и сам `payload=all`).
- Пути `hostlist`/`hostlist_exclude` с `..`, абсолютные, с `:`/`%`/`#`/кавычками/переводом строки, не `lists/*.txt`,
  не существуют в `engines\zapret\<ver>\`; ссылки на `lua`/`bin` в списках.
- Значения `opts` с `:`/`@`/`%`/`#`/`"`/пробелом/переводом строки (кроме `tls_mod`, где разрешены `,` и `=`; regex
  безопасного значения `^[A-Za-z0-9_.+,=:/\-]+$` для `tls_mod`, для остальных — без `:` и `=`); `host` только
  `[A-Za-z0-9.-]+`.
- Суммарная длина собранного argv > 30000 символов (лимит Windows ~32767) или число фильтров > 32.
- `lua-init`-файлы/`winws2.exe` отсутствуют в движке (проверка при компиляции на машине).

## 4. Пробы, health, scoring

```rust
enum ProbeKind { Http, YoutubeVideo, DiscordGateway, UdpStun, TcpConnect, Dns }
enum ProbeClass { Dns, TcpReset, Timeout, Tls, Http, Throttled, Udp, Engine }
enum ProbeFamily { Any, V4, V6 } // serde: "any" | "v4" | "v6"; default Any, в JSON опускается
struct HttpTimings {
    dns_ms: Option<u32>, connect_ms: Option<u32>, tls_ms: Option<u32>,
    ttfb_ms: Option<u32>, total_ms: Option<u32>,
    remote_ip: Option<String>, http_version: Option<String>,
    http_code: Option<u16>, size_download: Option<u64>,
}
enum ProbeResult {
    Ok { latency_ms: u32, mbps: Option<f32>, timings: Option<HttpTimings> },
    Fail { class: ProbeClass, latency_ms: u32 },
    Unknown,
}
```

**Health 2.0 (M6.0, T6.0.5):**
- **Канарейка** — дешёвый цикл в `tick_once` (500 мс): адаптивный интервал `canary_interval_secs`: 15 с штатно,
  30 с после 4 зелёных циклов, 60 с после 8, 5 с при деградации. Цели — `tcp_connect host:443`, выведенные из
  проб активных сервисов (`http`/`discord_gateway` URL), плюс 1 контрольная проба protected-сервиса с
  ротацией; `youtube_video` в канарейке не используется. Живость процесса движка проверяется на каждом
  вызове. Глубокий цикл 45 с (`youtube_video` каждый 3-й цикл) сохранён.
- 1 провал канарейки → ретрай через 2 с (`CANARY_RETRY_DELAY_SECS`); 2 подряд → классификация: остановка
  движка, проверка Direct-контроля (до 2 protected-проб). Если Direct недоступен → `NoInternet`: стратегия
  приостанавливается (`no_internet = true`, runtime `Direct`), история не штрафуется; при возврате сети
  приостановленная стратегия перепроверяется и восстанавливается (или failover). Провал только контроля при
  рабочем Direct игнорируется. Сон (>90 с), пауза, смена сети сбрасывают серии/ретраи/standby.
- **Warm standby**: после 60 с стабильности (без активного pick, cooldown 300 с при неудаче/отсутствии
  кандидатов) фоновый поток `perehod-standby` валидирует следующего кандидата (`best` → остальные
  eligible/seed, кроме активной и `bad`) в транзакции: стоп → старт кандидата → лёгкие целевые пробы +
  контроль → стоп → восстановление активной; история `best/bad` не меняется. Результат —
  `StandbyInfo {kind:"strategy"|"fragment_patch", id, validated_at, score}` в `get_state.health.standby`.
  При деградации — переключение на standby (коммит как active/best, ≤ 10 с), при провале — очистка standby и
  полный подбор с backoff.
- **Backoff автопереподбора**: 300 → 600 → 1200 с по числу подряд неудачных автопопыток; сброс при ручном
  pick/apply, смене сети, успехе, Off/Direct/SafeMode. Лимит 1 автоперезапуска движка за 60 с.
- **Аддитивные поля `get_state.health`** (`HealthSummary`, `#[serde(default)]`, старые JSON валидны):
  `canary_interval_ms` (5/15/30/60 с × 1000), `last_canary_at` (RFC3339 UTC), `standby: Option<StandbyInfo>`,
  `incident_count_24h` (опускается при 0), `recovery_time_ms`, `no_internet` (опускается при `false`).
  `HealthSummary`/`GetStateResult` — `PartialEq` (без `Eq` из-за `f64 score`).

**Аддитивные поля M6.0 (T6.0.3):**
- `ProbeDef.family` (`any|v4|v6`, default `any`) прокидывается в `HttpRequest.family`: `curl.exe` получает
  `-4`/`-6` (для `any` — без флага); `tcp_connect`/`dns` фильтруют адреса резолва по семейству.
- `curl -w`: транспорт добавляет к `curl.exe` формат `-w '%{stderr}__PEREHOD_CURL_TIMINGS__…'` (разделитель `|`,
  поля `time_namelookup|time_connect|time_appconnect|time_starttransfer|time_total|remote_ip|http_version|
  http_code|size_download`). Блок пишется в **stderr** с маркером, поэтому не попадает в stdout с заголовками
  (`-D -`) и телом (включая бинарное); из stderr он вырезается до классификации кода выхода. При обрезке тела
  по `max_bytes` процесс завершается до вывода `-w` — `timings = None`, тело/статус не меняются.
- `HttpTimings` (значения времени — **кумулятивные** отметки `curl` от старта запроса, мс, округление
  saturating; отсутствующие/битые поля → `None`; для `http://` `tls_ms = None`). `HttpResponse.timings:
  Option<HttpTimings>` и `HttpResponse.location: Option<String>` (заголовок `Location` из `-D -`).
- `ProbeResult::Ok { timings?: HttpTimings }` — сериализуется только при `Some` (`skip_serializing_if`), старый
  JSON без `timings` читается; в событиях `probe_result` и `get_diagnostics.last_probes` тайминги идут
  аддитивно. `ProbeEngine` заполняет `timings` для `http`, `discord_gateway`, `youtube_video` (Range-запрос;
  для остальных типов — `None`). `ProbeResult::timings()` возвращает `Option<&HttpTimings>`.

Пример `ProbeResult` с таймингами:
```json
{"status":"ok","latency_ms":95,"timings":{"dns_ms":5,"connect_ms":20,"tls_ms":60,"ttfb_ms":90,
 "total_ms":95,"remote_ip":"192.0.2.10","http_version":"2","http_code":200,"size_download":1024}}
```

- `http`: TLS-хендшейк + HTTP GET, успех — статус ≤ 499; `url`, `timeout_ms` (по умолчанию connect 3 с,
  total 8 с; из `ServiceDef.probes[].timeout_ms`).
- `youtube_video`: получить прямой подписанный (`sig`/`lsig`) `videoplayback` URL тестового ролика
  через InnerTube `youtubei/v1/player` (клиент `ANDROID_VR`; публичный ключ, не секрет) и скачать Range 2 МиБ;
  фолбэк — HTML watch-страницы (URL из `signatureCipher` без подписи отклоняется); `pass ≥ 2.0 Мбит/с`,
  `fail < 2.0`/таймаут — `Throttled` (отдельного класса «деградация» нет); `mbps` в `Ok`. `min_mbps` по
  умолчанию 2.0; таймаут запроса плеера ограничен 5 с. Если player API вернул HTTP 200 с валидной структурой
  (`streamingData`/`playabilityStatus`), но без прямого URL, и HTML-фолбэк не дал подписанной ссылки —
  результат `Unknown` (смена API YouTube, не сети), а не `Fail`/`Throttled`.
- `discord_gateway`: GET `https://discord.com/api/v9/gateway`; успех только HTTP 200 и JSON-объект с `url`
  строкой `wss://…` (HTML/капча → `Fail(Http)`); WSS-апгрейд не выполняется. Дополнительно у сервиса `discord`
  есть `http`-проба `cdn` (`https://cdn.discordapp.com/`, 4000 мс) и `udp_stun` `voice`.
- `udp_stun`: STUN Binding Request/Response (`stun.l.google.com:19302`), класс `Udp` при провале.
- `tcp_connect`: TCP-connect ≤ 3 с; `dns`: внутренний резолв.
- Пробы без переиспользования соединений; в `cargo test` сеть не используется (mock/ignored).
- Классификация провала: `Dns` (ошибка резолва), `TcpReset` (RST), `Timeout`, `Tls` (ошибка хендшейка),
  `Http` (статус ≥ 500/неожиданный), `Throttled` (скорость ниже порога/деградация), `Udp` (STUN нет ответа),
  `Engine` (движок не готов/умер).

Health: период 45 с (лёгкие пробы активных целей + контрольные), `youtube_video` — каждый 3-й цикл. Провал →
немедленный ретрай (1 раз) → классификация → действие (ре-подбор с cooldown 300 с на сеть, proxy-фолбэк если
`proxy_fallback`, Direct). 2 провала контроля подряд → немедленный откат стратегии + SafeMode-проверка Direct.
`Unknown` не считается провалом цели/контроля и не увеличивает streak; повторные одинаковые тосты/логи
дедуплицируются. Сон/пробуждение (аномальный скачок времени между циклами > 90 с) не считается провалом:
счётчики сбрасываются, выполняется немедленная перевалидация 1 циклом (при потерянном движке — восстановление).

Scoring кандидата: до 2 прогонов (`SCORING_RUNS = 2`); первый провал/`Unknown` цели сразу отклоняет кандидата
(ранний выход: оставшиеся пробы сервиса и целевые сервисы не выполняются, контрольные — выполняются), первый
зелёный прогон требует подтверждающего второго; допуск — все целевые и все контрольные зелёные; `score =
0.5·pass_rate + 0.3·min(1, mbps/10) + 0.2·(1 − min(1, latency_ms/1000))`, где `pass_rate` — доля успешных
целевых проб, `mbps` — измеренная скорость (0 если нет), `latency_ms` — средняя задержка успешных проб.
«Моргающие» (провал подтверждающего прогона) не выигрывают. Подбор идёт в порядке: `best_strategy` из истории
текущей сети первым, затем seed-порядок; первый кандидат, прошедший все прогоны, сразу включается (ранний
останов, остальные не проверяются). `Unknown` не инкрементит streak и не помечает стратегию «плохой»; 2
провала подряд на цели → стратегия «плохая для этой сети».

## 5. `config.json` и `state.json`

`%ProgramData%\Perehod\config.json` (без секретов):

```json
{
  "config_version": 1,
  "mode": "auto",
  "services": {
    "youtube": {"enabled": true, "route": "auto"},
    "discord": {"enabled": true, "route": "auto"},
    "opencode": {"enabled": true, "route": "direct"}
  },
  "quic_policy": "fake",
  "paused_until": null,
  "telegram": {"enabled": true, "port": 1443},
  "subscription": {"configured": false, "display_name": null, "masked_source": null},
  "autostart_ui": false,
  "scenario": "auto",
  "previous_scenario": null,
  "dev": {"engine_root_override": null, "console": false}
}
```
- `mode` ∈ `auto | dpi | off`; `route` сервиса ∈ `auto | dpi | vpn | direct | telegram`;
  `quic_policy` ∈ `fake | block_udp443` (по умолчанию `fake`, меняется IPC `set_quic_policy`);
- `telegram.enabled` по умолчанию `true` (служба пытается автозапустить мост; ошибка не фатальна);
- `autostart_ui` — устаревшее поле (оставлено для совместимости, не используется); автозапуск UI в 0.2.0 —
  запись `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Perehod` = `"<путь к perehod.exe>" --tray` (см. §5.2);
- `subscription` — только метаданные (факт наличия, имя, маска), сам секрет — в §7.
- `scenario` (M6.1, по умолчанию `"auto"`) и `previous_scenario` (опционально; запоминается при переходе в
  «Напрямую» для кнопки «Вернуть …», очищается при применении любого non-direct сценария) — см. §11.11.
- `dev.engine_root_override` — путь для разработки (вместо `%ProgramData%\Perehod\engines`).
- Миграции: по `config_version` (пока 1); неизвестные поля сохраняются/игнорируются с предупреждением.

`state.json` (персистентное состояние между запусками; runtime-состояние — в памяти):

```json
{
  "state_version": 1,
  "last_mode": "off",
  "network": {
    "fingerprint": "gw-oui:aa-bb-cc|subnet:192.168.1.0/24|dns:1.1.1.1,8.8.8.8|mtu:1500",
    "history": {
      "youtube": {"best_strategy": "general", "bad_strategies": ["general-simple-fake"]}
    },
    "history_version": 2
  },
  "subscription": {"updated_at": "2026-12-27T10:00:00Z", "servers_count": 0},
  "telegram": {"secret_configured": false, "port": 1443}
}
```
- `network.fingerprint` — идентификатор профиля сети (`np-…`, см. §5.3); legacy-значение вида
  `gw-oui:…|subnet:…|dns:…|mtu:…` читается и мигрирует в профиль при старте/совпадении сети; `history` —
  история по сервисам текущей сети (синхронизируется с `service_history` активного профиля).
- `network.history_version` — версия формата истории стратегий (текущая — `2`); отсутствие поля в старом
  `state.json` читается как `0` и при загрузке мигрируется: `bad_strategies` очищаются (могли быть накоплены
  из-за прежней пробы `youtube_video`), `best_strategy` сохраняется, выставляется `2` (с notice в лог).
- `safe_mode`/`paused` — только runtime (`CoreState`), не персистентны (после рестарта — Off/Direct + проверка
  чистоты NetGuard'ом).

### 5.1 `custom-sites.json` и блок в `list-general-user.txt`

`%ProgramData%\Perehod\custom-sites.json` (ACL SYSTEM+Administrators; пишет только daemon, атомарно:
temp в том же каталоге + `sync_all` + rename):

```json
{
  "schema_version": 1,
  "sites": [
    {
      "id": "custom-1",
      "name": "Patreon",
      "kind": "site",
      "domains": ["patreon.com"],
      "enabled": true
    }
  ]
}
```

- `sites[]` — `CustomSiteView`: `id` (`custom-<n>`, генерирует daemon), `name` (trim, 1..=80 символов),
  `kind` ∈ `"site" | "app"` (по умолчанию `site`), `domains` (нормализованные lowercase-домены без схемы/пути/
  порта/`www.`/`*.`/завершающей точки, 1..=50 на запись, дубликаты внутри записи схлопываются),
  `enabled` (в hostlist попадают домены только включённых записей). Лимит записей — 100.
- Валидация (ошибки — `BadRequest` с русским текстом): не-ASCII/IDN → ошибка (латиница/punycode), IP-адрес/
  IPv6/`localhost` → ошибка, метки 1..=63 `[a-z0-9-]` без дефиса по краям, TLD ≥ 2 букв, длина ≤ 253;
  protected-домены (`PROTECTED_DOMAINS`: равенство, поддомен или родительский суффикс protected запрещены,
  напр. `github.com`, `*.github.com`, `com`, `ru`; `co.uk` разрешён); дубликат домена в другой записи (включая
  выключенные) → ошибка с именем записи; пустой список/битый JSON/неподдерживаемая `schema_version` при
  загрузке → пустой список + notice в лог (файл перезаписывается валидным при следующей мутации).
- `engines\zapret\<ver>\lists\list-general-user.txt` (UTF-8 без BOM, `\n`, атомарная запись; путь — по
  манифесту движков `id="zapret"`, иначе `engines\zapret\2.0.0\lists`): всё вне управляемого блока (ручные
  строки, комментарии, `co.uk`) сохраняется дословно; если `co.uk` отсутствует — добавляется; блок
  `# >>> Perehod custom domains` … `# <<< Perehod custom domains` заменяется доменами включённых записей
  (в порядке записей, без дублей) или удаляется, если включённых доменов нет. Синхронизация идемпотентна
  (файл не переписывается, если содержимое совпало); выполняется при старте daemon, после
  add/remove/set_enabled и при установке движка. Каталога `lists` нет — синхронизация пропускается (записи
  сохраняются).
- После изменения списка при активной DPI-стратегии daemon запускает фоновое пере-применение
  (`PickRequest::SingleCandidate`, M6.0 — через `ReapplyQueue`, см. ниже); при `Off`/без активной стратегии —
  только синхронизация файла; при занятом `pick_job` запрос ставится в `ReapplyQueue` (последний по типу
  выигрывает) и применяется после завершения подбора.
- **Лимиты (M6.0, T6.0.7):** `MAX_SITES = 100`, `MAX_DOMAINS_PER_SITE = 50`, `MAX_NAME_CHARS = 80`,
  `MAX_TOTAL_DOMAINS = 2000` (суммарно по всем записям; проверяется в add/update/import). Дубликат домена в
  другой записи (включая выключенные) запрещён в `add`/`update`/`import`.
- **Обновление (`custom_sites.update`)** — частичное: переданные поля (`name`/алиас `label`, `kind`, `domains`,
  `enabled`) валидируются и заменяются, отсутствующие сохраняются; неизвестный `id` → `NotFound`. Если ничего
  не изменилось — файл/`list-general-user.txt` не переписываются, reapply не запускается.
- **Экспорт (`custom_sites.export`):** `{json, text, count}`; `json` — pretty JSON
  `{"schema_version":1,"sites":[CustomSiteView...]}` (пригоден для импорта); `text` — по строке на запись
  `Название: domain1, domain2` (импортируется обратно); без секретов.
- **Импорт (`custom_sites.import {data}`):** `data` — JSON (`{"schema_version":1,"sites":[...]}` или
  `{"sites":[...]}`; битый JSON/не объект/чужая `schema_version` → `BadRequest`, ничего не меняется) либо
  текст: пустые строки и `#`-комментарии игнорируются; строка `Название: dom1, dom2` (разделитель `: `;
  допускается `Название:dom` без `://`/порта) или просто список доменов через запятую/`;`/пробелы (имя —
  первый нормализованный домен, если ≤ 80 символов, иначе «Импорт»). Невалидные записи, дубликаты доменов
  (с существующими и ранее добавленными в этом импорте) и превышения лимитов пропускаются с русской причиной
  в `reasons: [{entry, reason}]`; валидные добавляются одной мутацией (persist + sync + один reapply); при
  `added = 0` файлы не переписываются. Результат `{added, skipped, reasons, sites}`. Метод остаётся в
  `SENSITIVE_METHODS` (проверка доверия клиента).
- **Пресеты (`custom_sites.presets`):** `{presets: [{id, name, description, kind, domains, warning?}]}` —
  статические русские пресеты (RuTracker, Instagram/Facebook с предупреждением про IP-блок и резервный
  туннель, Spotify, Patreon); домены проходят валидацию и не protected. UI применяет пресет через
  `custom_sites.import` (дубликаты пропускаются с отчётом).

### 5.2 `ui-settings.json` и автозапуск

`%LocalAppData%\Perehod\ui-settings.json` (пользовательский файл, без секретов; запись атомарная):

```json
{ "schema_version": 2, "theme": "dark", "accent": "teal", "onboarding_version": 1, "onboarding_done": false }
```

- `theme` ∈ `"dark" | "light" | "system"`; по умолчанию `dark`. Отсутствие файла, битый JSON или неизвестное
  значение → тема `dark` (без падения). Неизвестные поля игнорируются.
- `accent` ∈ `"teal" | "violet" | "blue" | "amber"` (M6.1, по умолчанию `teal`; палитры для тёмной/светлой темы,
  контраст текста ≥ 4.5:1); `onboarding_version` (текущая 1), `onboarding_done` (показывать ли мастер первого
  запуска; «Пропустить»/завершение ставят `true`; «Мастер настройки» в Настройках открывает заново).
- Миграция: `schema_version` 0/1 (только `theme`) → тема сохраняется, `schema_version: 2`, `accent: "teal"`,
  `onboarding_version: 1`, `onboarding_done: true` (существующим пользователям мастер не навязывается); новый
  файл/отсутствие файла → `onboarding_done: false` (мастер показывается один раз).
- «Системная» определяет тему Windows по значению `AppsUseLightTheme` в ключе
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize` (`0` — тёмная, иначе светлая; при ошибке —
  тёмная) и опрашивает её раз в 2 с; тема заголовка окна синхронизируется `ViewportCommand::SetTheme(Light|Dark)`.
- Автозапуск UI (не файл, контракт реестра): `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Perehod`
  (REG_SZ) = `"<путь к perehod.exe>" --tray`. `perehod.exe autostart status|on|off` и UI-тумблер читают/пишут/
  удаляют это значение; статусы: включён (команда совпадает с текущим exe без учёта регистра), выключен
  (значения нет), другая копия (путь/команда указывает на другой exe). После установки значение создаётся
  установщиком по умолчанию (`-NoAutostart` — не создавать и удалить); `uninstall.ps1` его удаляет.
- Служба Windows: имя `perehod-daemon` (не переименовывается), binPath
  `"C:\ProgramData\Perehod\bin\perehod.exe" --service` (в SCM — строка с кавычками вокруг пути exe),
  AUTO_START, recovery restart 5/10/30 с; `perehod.exe service status|start|stop|restart` работает через SCM
  API (`status` — без админа; `start/stop/restart` без прав — сообщение и код 5).

### 5.3 Сетевые профили (`network-profiles.json`, M6.0 / T6.0.4)

`%ProgramData%\Perehod\network-profiles.json` (ACL каталога SYSTEM+Administrators; пишет только daemon,
атомарно: temp в том же каталоге + `sync_all` + rename):

```json
{
  "schema_version": 2,
  "profiles": [
    {
      "id": "np-1a2b3c4d5e6f7788",
      "label": "Wi-Fi Home",
      "kind": "wifi",
      "ssid": "Home",
      "bssid_hash": "sha256:<64 hex>",
      "gateway_oui": "aa-bb-cc",
      "gateway_ip": "192.168.1.1",
      "subnet": "192.168.1.0/24",
      "dns_v4": ["192.168.1.1"],
      "dns_v6": [],
      "mtu": 1500,
      "iface_alias": "Wi-Fi",
      "iface_luid_hash": "sha256:<64 hex>",
      "capabilities": {"ipv4": true, "ipv6_global": false, "ipv6_working": null},
      "preferred_scenario": "auto",
      "last_seen_at": "2026-12-31T18:00:00Z",
      "history": {
        "best_strategy": "general-mixed",
        "best_fragments": {},
        "service_history": {
          "youtube": {"best_strategy": "general-mixed", "bad_strategies": ["general-simple-fake"]}
        },
        "bad_strategies": ["general-simple-fake"]
      }
    }
  ]
}
```

- `id` — детерминированный `np-<sha256(canonical)[..8]>`, где `canonical = ssid|bssid_hash|gateway_oui|subnet|dns`
  (DNS нормализуются, сортируются и дедуплицируются; IPv6 канонизируется; для проводных сетей `ssid` и
  `bssid_hash` пустые). `kind` ∈ `wifi | ethernet | other`. `bssid_hash` — `sha256:<hex>` от MAC точки доступа
  (открытый BSSID не хранится). `gateway_oui` — `aa-bb-cc` из ARP/neighbor-таблицы, если запись есть, иначе
  `null`. `subnet` — сеть IPv4 (`адрес/префикс`). `iface_luid_hash` — `sha256:<hex>` от LUID (или алиаса).
- `capabilities`: `ipv4` (есть IPv4 на активном интерфейсе), `ipv6_global` (глобальный IPv6 `2000::/3`),
  `ipv6_working` (пока `null`).
- `history`: `best_strategy`/`bad_strategies` — сводка (по `youtube`, иначе первая непустая; объединение bad по
  всем сервисам), `service_history` — полная история по сервисам (формат `state.network.history`),
  `best_fragments` — зарезервировано под M6.2 (пока пусто).
- `NetworkObservation` (вход `NetworkProfilesStore::apply_observation`) строится из
  `win::netdiag::system_network_info()`: активный интерфейс выбирается по LUID маршрута по умолчанию → up с
  IPv4 → up Wi-Fi/Ethernet. Без WLAN API профиль всё равно строится (`kind` ethernet/other, `ssid = null`).
- Дефолтный `label`: «Wi-Fi <ssid>» / «Ethernet <alias>» (если alias уже начинается с `Ethernet`,
  например `Ethernet 2`, — без дублирования: «Ethernet 2») / «Сеть <id>»; переименование — IPC
  `network_rename_profile` (trim, 1..=64 символа, без control-символов; `NotFound`/`BadRequest`).
- Отсутствие файла → создаётся пустой; битый JSON или чужая `schema_version` → файл пересоздаётся пустым,
  пишется `warn` в лог и однократный toast (не падать).
- Миграция: при первом применении наблюдения legacy-история `state.network.history` переносится в профиль,
  если старый `state.network.fingerprint` совпал с id профиля, `legacy_fingerprint` наблюдения
  (`gw-oui:…|subnet:…|dns:…|mtu:…`) или lightweight-отпечатком источника (либо fingerprint был пуст);
  другая сеть историю не наследует. После применения `state.network.fingerprint = np-…`,
  `state.network.history` синхронизируется из профиля (и обратно при `persist_state`).
- Watcher (`DaemonShared::network_tick`): опрос раз в 3 с, при обнаружении изменения — pending-опрос чаще
  (250 мс) и debounce 1 с до стабилизации (обнаружение+стабилизация ≤ 5 с); скачок времени > 90 с (сон) —
  немедленный опрос. Смена сети выставляет `pick_cancel` активному подбору, применяет профиль, вызывает
  `on_network_change_with_history` (сброс обхода/streak/cooldown), затем в режиме `auto` при активном ядре —
  `auto_start_on_boot` (валидный `best_strategy` → single candidate с фолбэком в полный подбор; без истории —
  полный подбор). Повторные события без изменений не создают профили, тосты и подборы.
- Аддитивные поля `NetInterface` (`win::netdiag`): `luid`, `ipv4_prefix_lengths`; `SystemNetworkInfo`:
  `gateway_oui_v4`, `default_route_luid_v4` (старые JSON валидны).

### 5.4 NetGuard v2 (`netguard-snapshot.json`, M6.0 / T6.0.6)

Снапшот снимается перед включением обхода/изменениями сети и восстанавливается на всех путях выхода.
`NetSnapshot` расширен аддитивно (`#[serde(default)]`; `schema_version: 2` у новых, у старых v1 без поля — `0`,
читаются с дефолтными значениями):

```json
{
  "schema_version": 2,
  "tcp_timestamps_enabled": true,
  "win_divert_services": [{"name": "WinDivert", "state": "running"}],
  "hosts_hash": "<sha256 hex>",
  "default_route": "0.0.0.0/0 via 192.168.1.1 (if 12)",
  "dns_servers": ["192.168.1.1"],
  "dns_by_interface": [{"luid": 12, "name": "Wi-Fi", "servers_v4": ["192.168.1.1"], "servers_v6": []}],
  "mtu_by_interface": [{"luid": 12, "name": "Wi-Fi", "mtu_v4": 1500, "mtu_v6": 1500}],
  "default_routes_v4": ["0.0.0.0/0 via 192.168.1.1 (if Wi-Fi, metric 0)"],
  "default_routes_v6": [],
  "tcp_globals": {
    "autotuninglevel": "normal", "rss": "enabled", "timestamps": "enabled",
    "ecn": "disabled", "heuristics": "disabled", "chimney": "disabled"
  },
  "qos_policies_owned": ["Perehod-Games"]
}
```

- `tcp_globals` — `Option<TcpGlobals>` (парсинг `netsh interface tcp show global`, RU/EN; ошибка/мусор → `null`).
- `qos_policies_owned` — только политики с префиксом `Perehod-`; чужие политики не перечисляются и не трогаются.
- Восстановление (`restore_snapshot`/`restore_system_snapshot` → `RestoreReport { timestamps_restored,
  qos_removed, dns_restored, mtu_restored, routes_removed, routes_added, errors }`) идемпотентно: меняется
  только отличающееся от снапшота; timestamps — как раньше; удаляются только `Perehod-*` политики,
  отсутствовавшие в снапшоте; DNS/MTU/маршруты по умолчанию возвращаются к значениям снапшота по
  интерфейсам/семействам; нестандартные маршруты и чужие интерфейсы не затрагиваются; ошибки отдельных шагов
  копятся в `errors` (не прерывают остальные). Старые v1-снапшоты восстанавливают только timestamps (и
  очистку WinDivert в `SystemNetGuard`).
- **Персистентность/crash-recovery:** `%ProgramData%\Perehod\run\netguard-snapshot.json` (атомарно: temp +
  `sync_all` + rename; ACL каталога `run`). Сохраняется при снятии снапшота, удаляется после успешного restore.
  При старте службы (`initialize_startup`) до нового capture проверяется файл прошлого запуска: найден —
  восстанавливается (`NetGuard: восстановлен снапшот прошлого запуска` в логе), файл удаляется; битый JSON —
  warning, файл удаляется, служба продолжает работу; файла нет — no-op.
- **Preflight-конфликты** (`win::preflight::PreflightReport { warnings, foreign_adapters,
  foreign_processes, foreign_windivert }`): чужие активные VPN-адаптеры (Wintun/TAP/TUN/WireGuard/OpenVPN/
  Radmin VPN/ZeroTier/Tailscale, кроме наших), чужие VPN-процессы (`wireguard.exe`, `openvpn*.exe`,
  `warp-svc.exe`, `cloudflared.exe`, `tailscaled.exe`, `zerotier*`, `radminvpn*` и т.п.), активные чужие
  службы `WinDivert*` (кроме управляемых `WinDivert`/`WinDivert14` и появившихся после снапшота). Ничего не
  изменяется; предупреждения с русским текстом пишутся в лог (дедуп), один toast `Warn` при старте,
  `DiagnosticsResult.preflight_warnings: Vec<String>` (`#[serde(default)]`, также в `diagnostics.json` отчёта).

## 6. Seed/feed движков (`engines.json`)

Файл: `assets/seed/engines.json` (`schema_version: 1`, `updated_at: YYYY-MM-DD`, `engines: [...]`).

| Поле | Тип | Обязательное | Описание |
|---|---|---|---|
| `id` | string | да | `zapret`, `sing-box`, `wintun`, `tg-ws-proxy` |
| `version` | string | да | SemVer/тег без `v` (`2.0.0`, `1.14.11`, `0.14.1`, `1.12.0`) |
| `url` | string | да | Pinned HTTPS URL загрузки |
| `size` | u64 | да | Точный размер файла в байтах |
| `sha256` | string | да | hex нижнего регистра, 64 символа |
| `license` | string | да | Краткая лицензия |
| `archive` | string | да | `zip` или `exe` (сырой бинарь) |
| `archive_root` | string\|null | да | Верхняя папка внутри архива (для `exe` — `null`) |
| `install_dir` | string | да | Относительно `%ProgramData%\Perehod\` (`engines/<id>/<version>`) |
| `entry` | string | да | Относительный путь точки входа внутри `install_dir` |
| `source` | string | да | Репозиторий/сайт-источник |
| `commit` | string\|null | да | Commit тега (если есть) |
| `notes` | string | нет | Примечания/оговорки |

Установка движка (`engines::install`): скачать во временный файл → сверить `size` и `sha256` (несовпадение →
`HashMismatch`, удалить temp) → распаковать `zip` с защитой от path traversal в `engines\<id>\<version>\`
(`archive_root` отбрасывается; для `exe` — положить файл как `entry`) → положить `LICENSE` рядом → для `zapret`
выставить `lists/ipset-all.txt` = `203.0.113.113/32` и сгенерировать `lists/protected-exclude.txt`; для `wintun`
в M2 — скопировать `wintun.dll` из `engines\wintun\0.14.1\wintun\bin\amd64\wintun.dll` рядом с `sing-box.exe`.
Идемпотентно: если файл уже есть и совпал SHA-256 — не скачивать.

### 6.1 Подписанный feed, ключи и A/B-слоты (M3; feed v2 — M6.0)

`engines::feed` — обновления движков/отзывов/профильных паков через подписанный Ed25519 конверт:

```json
{
  "schema_version": 1,
  "payload": "<строка: JSON FeedPayload>",
  "signature": "<hex Ed25519 (64 байта) по точным UTF-8 байтам строки payload>"
}
```

`FeedPayload`: `{ "feed_version": 1|2, "generated_at"?, "min_app_version"?, "engines": [EngineEntry...],
"revoked_engines": [{ "id", "version", "reason"? }], "profile_packs"?: [ProfilePackRef...] }`.
`engines[]` — тот же формат, что в `engines.json`; отозванные `(id, version)` не устанавливаются.

**Версии payload (обратная совместимость):**
- `feed_version: 1` — старый формат (без `profile_packs`); валиден. `profile_packs` при v1 обязан быть пустым.
- `feed_version: 2` — актуальный формат: добавлено аддитивное поле `profile_packs[]`
  (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`; отсутствие поля в JSON = пустой список).
  Новые payload подписываются с `feed_version: 2`; `--sign-feed` при отсутствии поля выставляет 2, явно
  заданную в файле `1` сохраняет. Клиент принимает v1 и v2; версии вне `1..=2` → `FeedError::InvalidPayload`.

**`profile_packs[]` (`ProfilePackRef`, v2):**
`{ "id", "version", "url", "size", "sha256", "min_app_version"?, "notes"? }`.
Валидация (`FeedPayload` и `ProfilePackRef::validate`): не более 32 ссылок, `id` уникален в payload и
соответствует `[a-z0-9-]{1,64}`; `version` — `[A-Za-z0-9._+-]{1,64}`; `url` — только `https://`, длина ≤ 2048,
без пробелов/управляющих символов, `<>"`, без `user@` в authority; `size` — 1..=2 097 152 байт (2 МиБ);
`sha256` — 64 hex-символа нижнего регистра; `min_app_version` — тот же алфавит версии, `notes` ≤ 4096
символов. Невалидная ссылка, дубликат `id` или невалидный `sha256` движка → `FeedError::InvalidPayload`.

Подпись проверяется `ring` (`ED25519`, `UnparsedPublicKey`), затем разбирается и валидируется payload;
отсутствие/несовпадение подписи, неподдерживаемая версия, невалидная полезная нагрузка → ошибка (`FeedError`),
указатель и активный слот не меняются.

A/B-хранилище feed: `%ProgramData%\Perehod\feed\slots\{a,b}\feed.json`, указатель `feed\active.json`
(`{"active":"a","previous":"b"}`). Новая версия пишется в неактивный слот (temp + rename) и активируется
атомарной заменой указателя; `rollback` переключает указатель на предыдущий слот только после проверки его
подписи. Движки разных версий лежат в разных каталогах `engines/<id>/<version>/`, поэтому откат указателя
возвращает и предыдущие движки без переустановки.

**CLI (feed/ключи/паки):**
- `perehod.exe daemon --apply-feed <feed.json> [--data-dir <path>]` — проверить подпись и активировать feed в
  неактивном A/B-слоте.
- `--rollback-feed [--data-dir <path>]` — откат активного feed на предыдущий слот.
- `--install-feed-engines [--data-dir <path>]` — установить движки из активного слота (`SystemCurlFetcher` +
  SHA-256).
- `--feed-keygen <private-key-file> [--force]` — сгенерировать новую Ed25519-пару (`ring::rand::SystemRandom`):
  seed 32 байта пишется в файл как hex (64 символа нижнего регистра + `\n`; каталог создаётся), ACL файла
  ограничивается текущим пользователем (`icacls /inheritance:r /grant:r <user>:F`); в stdout печатается
  **только** публичный ключ (hex) и путь к файлу. Без `--force` существующий файл не перезаписывается
  (ошибка, код выхода 1); с `--force` запись идёт через временный файл + атомарную замену. Приватный seed
  никогда не печатается.
- `--sign-feed <payload.json> <private-key-file> [--out <envelope.json>]` — читает приватный seed из файла
  (hex, 32 байта), канонизирует payload (`FeedPayload` → компактный JSON в фиксированном порядке полей с
  валидацией v1/v2), подписывает (`sign_envelope`) и самопроверяет (`verify_envelope`) публичным ключом,
  выведенным из seed. Если этот ключ не совпадает с текущим `FEED_PUBLIC_KEY_HEX` — предупреждение в stderr
  (публичные ключи hex, без приватного), подпись при этом валидна своему ключу. `--out` пишет конверт
  атомарно (temp + rename), без `--out` конверт печатается в stdout; в `--out`-режиме в stdout — сводка
  (путь, публичный ключ, SHA-256 payload). Битый ключ/JSON/невалидный payload → ошибка, код выхода 1.
- `--apply-profile-pack <pack.json> [--data-dir <path>]` — dev-применение профильного пака без сети:
  проверка и активация в A/B-слоте `<data_root>/profile-packs`; `--rollback-profile-pack [--data-dir <path>]`
  — откат на предыдущий слот (предыдущий слот проверяется по целостности/валидации).
- `--data-dir <path>` — dev-override базы `%ProgramData%`: данные службы лежат в `<path>\Perehod`.

**Ключ feed (владелец):** `FEED_PUBLIC_KEY_HEX` в `crates/engines/src/feed.rs` содержит **реальный публичный
ключ владельца** (Ed25519, 32 байта, hex; M6.0, T6.0.8). Соответствующий приватный seed хранится только у
владельца вне репозитория: `%LocalAppData%\Perehod\keys\feed-ed25519.seed` (hex, 64 символа; файл не в git,
не логируется/не печатается/не попадает в отчёты). Старый демо-ключ (seed `[7u8; 32]` из тестов) в релиз не
входит: тест `default_public_key_is_real_and_not_demo_key` проверяет, что константа не совпадает с демо-ключом;
все тесты подписи используют отдельный фикстурный seed/ключ. Ротация: `--feed-keygen` → заменить
`FEED_PUBLIC_KEY_HEX` → пересобрать; выпуск: `--sign-feed payload.json <private-key-file> --out feed.json`.
Сетевого URL/расписания обновлений в автономной сборке нет — файл feed поставляется владельцем (сетевой
updater/self-update — M7.0).

### 6.2 Профильные паки (`ProfilePack`, M6.0)

Пак — JSON-файл с новыми `StrategyProfile` (базовые seed-профили не переопределяются; фрагментов в M6.0
ещё нет):

```json
{
  "schema_version": 1,
  "id": "flowseal-2026-12",
  "version": "1.0.0",
  "created_at": "2026-12-31T00:00:00Z",
  "notes": "Новые профили Flowseal",
  "profiles": [StrategyProfile, ...]
}
```

Правила (`engines::profile_pack::ProfilePack`):
- `schema_version == 1`; `id` — `[a-z0-9-]{1,64}`; `version` — `[A-Za-z0-9._+-]{1,64}`; `created_at`/`notes` —
  опциональны (`notes` ≤ 4096 символов, без управляющих кроме `\n\r\t`); размер файла ≤ 2 МиБ.
- `profiles`: 1..=32 профилей; id уникальны внутри пака и **не совпадают** с базовыми seed-профилями
  (`SEED_PROFILE_IDS`: `general`, `general-alt`, `general-alt2`, `general-alt3`, `general-fake-tls-auto`,
  `general-fake-tls-auto-alt`, `general-mixed`, `general-simple-fake`, `general-simple-fake-alt`).
- Каждый профиль валидируется/компилируется семантическим валидатором `perehod_core::dpi::validate`
  (`docs/formats.md` §3.3): запрещены `raw_args`, `ipset`, protected-домены, неизвестные blob/opts/типы,
  проверяются capture/ports, whitelisted значения, длина argv и т.п.
- Интегральная проверка по ссылке: `verify_profile_pack_bytes` / `ProfilePackStore::stage_and_activate_verified`
  сверяют `size`, `sha256`, `id`/`version` с `ProfilePackRef`, затем валидируют пак.

Хранилище (`ProfilePackStore`, `<data_root>/profile-packs`, по умолчанию
`%ProgramData%\Perehod\profile-packs`):
- `slots/{a,b}/pack.json` (точные байты пака), `slots/{a,b}/meta.json` (`{"sha256","size"}` — для контроля
  целостности), указатель `active.json` (`{"active":"a","previous":"b"}`).
- Новая версия пишется в неактивный слот (temp + rename) и активируется атомарной заменой указателя; при
  битом/невалидном паке активный слот и указатель не меняются.
- `read_active` проверяет метаданные (размер/SHA-256), разбор JSON и структурную валидацию; `rollback`
  переключает указатель только если предыдущий слот прошёл ту же проверку, иначе ошибка и активный слот не
  меняется.
- Загрузка в daemon (`runtime::load_seed`): профили активного пака подмешиваются к базовым seed-профилям
  после них (порядок базовых сохраняется); при установленном движке валидация идёт с реальным
  `ValidationContext` (списки/ protected-домены), иначе структурно; дубликат id с фактическими базовыми
  профилями/ошибка валидации/повреждённый слот → предупреждение в лог и пропуск пака, базовые профили
  продолжают работать. Без активного пака число базовых профилей не меняется (9). После активации/отката
  пака изменения подхватываются при следующем `load_seed`/перезапуске демона.
- Dev CLI: `--apply-profile-pack <pack.json> [--data-dir <path>]` и `--rollback-profile-pack [--data-dir <path>]`
  работают без сети с `<data_root>/profile-packs`. Сетевая загрузка паков по `profile_packs[]` — M7.0.

### 6.3 QUIC-политика

`config.quic_policy` ∈ `fake` (по умолчанию) | `block_udp443`. При каждом запуске DPI-стратегии daemon применяет
актуальную политику через `core::dpi::apply_quic_policy`: для `fake` профиль не меняется; для `block_udp443`
UDP/443-фильтры (QUIC) заменяются шагом `drop` (`--lua-desync=drop`, payload `quic_initial`), TCP- и Discord
Voice-фильтры не затрагиваются. Валидатор и golden-тесты покрывают оба варианта для всех 9 seed-профилей.
Политика динамическая: `CoreDpiEngine` хранит `Arc<Mutex<QuicPolicy>>` (handle передаётся в `DaemonShared`),
IPC `set_quic_policy` обновляет `config.quic_policy`, сохраняет `config.json`, пишет в лог
«политика QUIC: <fake|block_udp443>» и при активной DPI-стратегии перезапускает её тем же механизмом
одиночного кандидата (`PickRequest::SingleCandidate`, `reapply`), чтобы winws2 перечитал список/политику;
если подбор уже идёт (`pick_job` занят) — пере-применение пропускается с записью в лог (применится при
следующем запуске стратегии). `get_state.quic_policy` отражает текущее значение. UI-радио в «Настройках»:
«Fake QUIC (подмена)» = `fake`, «Блокировать UDP/443» = `block_udp443`.

## 7. Подписка INCY и sing-box

### 7.1 Вход (`SubscriptionInput`) и результат (`SubscriptionView`)

```rust
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum SubscriptionInput {
    SubscriptionUrl(String), // https://host/path?token=…
    IncyKey(String),         // incy://crypt1/… | incy://add/… | incy://import/…
    Links(Vec<String>),      // vless://, vmess://, trojan://, ss://, hysteria2://, …
    SingBoxJson(String),     // JSON sing-box (outbounds/endpoints)
}

pub struct SubscriptionView {
    pub id: String,                    // стабильный id (не содержит секрета; напр. sha256(host)[..8] + счётчик)
    pub display_name: String,          // из crypt1.n / profile-title / profile-name / host
    pub masked_source: String,         // "https://sub.example.com/••••" | "incy://crypt1/••••" | "vless://••••@host:443"
    pub source_kind: SourceKind,       // SubscriptionUrl | Crypt1 | Links | SingBoxJson
    pub imported_via_crypt1: bool,
    pub hide_url: bool,
    pub servers: Vec<ServerView>,      // name, protocol, transport, security, tag — БЕЗ uuid/паролей
    pub servers_count: usize,
    pub skipped: Vec<SkippedServer>,   // { index, name?, reason: SkippedReason }
    pub update_interval_hours: Option<u32>,
    pub userinfo: Option<SubscriptionUserInfo>, // upload/download/total/expire (не секрет)
    pub updated_at: Option<String>,    // RFC3339 UTC
}
```
`SkippedReason`: `UnsupportedTransport{name}` (`xhttp`, `kcp`, …), `UnsupportedProtocol{name}` (`ssr`, `tuic`,
`hysteria`), `UnsupportedTlsOption{name}` (`ech`, `vcn`, `fm`, `spx`), `AmneziaWg`, `FullXrayConfigUnsupported`,
`MalformedLink`, `HwidRequired`, `TooManyServers`.
Правило: частичный успех — битые/неподдерживаемые серверы в `skipped[]`, остальные импортируются; если
поддерживаемых 0 — ошибка `NoSupportedServers`.

### 7.2 Ошибки (`SubscriptionError`)

`EmptyInput`, `InvalidScheme`, `UnsupportedDeepLink{action}`, `UnsupportedCryptScheme{host}`,
`Crypt1Malformed{reason}`, `Crypt1AuthFailed`, `Crypt1PayloadInvalid{reason}`, `UrlInvalid`, `InsecureScheme`,
`TooLarge{limit}`, `HttpTimeout`, `HttpTransport`, `HttpStatus{status}`, `SubscriptionGone` (404/410),
`BodyDecode{reason}`, `JsonInvalid{reason}`, `NoSupportedServers`, `HwidRequired`, `Storage`, `Dpapi`,
`UnsupportedInput`. `Display` — безопасный текст без URL/токенов/payload; для UI — русские сообщения; для логов —
код + безопасные детали (хост, статус).

### 7.3 Декодер `incy://crypt1/`

- Wire: `incy://crypt1/<base64url_nopad(iv(12) || ct || tag(16))>`; хвостовые `/` снимаются; минимум 29 байт
  (иначе `Crypt1Malformed{short}`); префикс строго `incy://crypt1/` (регистрозависим).
- KDF: `seed = b"incy" + b"deep" + b"crypt1" + b"v2026.06" + A[1024..1056] + B[2048..2080]` (86 байт),
  `K1 = SHA-256(seed)`; `fingerprint = SHA-256(K1) = b6bf708471cc90043232967660aade86a50b4e57929db2e53c5fa34db624c08c`.
  Ассеты `incy_assets_a.bin` (`29047e8c…d8f7`) и `incy_assets_b.bin` (`0cc7e650…10ec`) из incy-link-encoder
  v1.3.0; в коде хранить только нужные 64 байта/seed + fingerprint (проверка fingerprint в тесте/при старте).
- Шифр: AES-256-GCM (IV 12, tag 16, AAD пусто). Plaintext — UTF-8 JSON: `{"url":"https://…","v":1}` и
  опционально `"n":"<имя ≤128>"`. `v` при наличии обязан быть `1` (`Crypt1PayloadInvalid{v}`). `url` — абсолютный
  `https://`, без `user:pass@`, без управляющих символов, не `incy://`; иначе `Crypt1PayloadInvalid`/`UrlInvalid`.
- Реестр схем (`SCHEMES`): `crypt1` сейчас; неизвестная `incy://cryptN/…` → `UnsupportedCryptScheme`.
- `incy://add/<url>` / `incy://import/<url>`: принять только http(s)-URL (иначе `UnsupportedDeepLink{action}`);
  прочие deep links (`connect`, `open`, `routing`, `autorouting`, `onadd`, …) → `UnsupportedDeepLink`.
- Pinned тест-вектор (incy-link-encoder `test/index.test.ts`):
  IV `000102030405060708090a0b`, URL `https://sub.example.com/test-vector` →
  `incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg`.

### 7.4 HTTP-клиент подписки

- Только HTTPS; редиректы ≤ 5, каждый target — https, без downgrade; `user:pass@` запрещён.
- Таймауты: connect ≤ 10 с, total ≤ 20 с; размер тела ≤ 4 МиБ (ранний обрыв), серверов ≤ 500.
- Заголовки запроса (INCY-совместимые): `User-Agent: INCY/<ver>/Windows`, `x-client: INCY`, `Accept: */*`,
  `Accept-Encoding: gzip`, `Accept-Language: ru-RU`. `x-hwid`/`X-Device-ID` **не отправляются** по умолчанию;
  при 403/401 или явном требовании — `HwidRequired` (владелец решает сам; HWID INCY-клиента не использовать).
- Ответ: заголовки `profile-title`, `profile-description`, `profile-update-interval`, `subscription-userinfo`,
  `hide-url`, `new-url`/`new-domain` (M2: игнорировать с предупреждением); тело — base64/plain ссылки, JSON-массив
  или одиночный Xray (`inbounds`+`outbounds`), объект `outbounds`, mixed со спецстроками/`#`-метаданными, сырой
  WG/AmneziaWG `.conf`. Шифрованные/неизвестные форматы → `BodyDecode`/`JsonInvalid`.
- Обновление в M2 — вручную (`proxy.refresh_subscription`); при ошибке прежний список серверов не затирается;
  `404/410` → `SubscriptionGone`.

### 7.5 Маппинг в outbounds sing-box 1.14.11

Транспорты: `tcp` (нет `transport`), `ws`, `http` (h2), `quic`, `grpc`, `httpupgrade`; `xhttp`/`splithttp`/`kcp` →
`SkippedServer{UnsupportedTransport}`.
uTLS (`tls.utls.fingerprint`): точные `chrome|firefox|edge|safari|360|qq|ios|android|random|randomized`; Xray-значения:
`hellochrome_*→chrome`, `hellofirefox_*→firefox`, `helloios_*→ios`, `helloedge_*→edge`, `hellosafari_*→safari`,
`hello360_*→360`, `helloqq_*→qq`, `hellogolang→utls disabled` (или `randomized`), `unsafe→disabled`, прочее →
`chrome` + предупреждение.
TLS: `security=none` — без `tls`; `tls` — `tls.enabled=true, server_name=sni, alpn[]`, utls; `reality` — плюс
`tls.reality{enabled,public_key=pbk,short_id=sid}` (`spx` игнорируется с предупреждением). `insecure=1` — только
Hysteria2 (`tls.insecure:true`). Пины (`pcs`/`pinSHA256`) → `tls.certificate_public_key_sha256` в standard base64
(пересчитать при необходимости; семантика Xray-cert vs SPKI — проверить в M2); ECH/`vcn`/`fm` → игнорировать с
предупреждением.

| Протокол | Outbound |
|---|---|
| VLESS | `{type:"vless",server,server_port,uuid,flow?,tls?,transport?}` |
| VMess | `{type:"vmess",server,server_port,uuid,security:"auto"\|…,alter_id,tls?,transport?}` (`net`: tcp/ws/grpc/h2→http/quic; kcp/xhttp — skip) |
| Trojan | `{type:"trojan",server,server_port,password,tls?,transport?}` (TLS по умолчанию) |
| Shadowsocks | `{type:"shadowsocks",server,server_port,method,password,plugin?}` (только `obfs-local`/`v2ray-plugin`) |
| Hysteria2 | `{type:"hysteria2",server,server_port?,server_ports?,password,tls,obfs?{type,password},up_mbps?,down_mbps?,hop_interval?}` |
| SOCKS5 | `{type:"socks",server,server_port,version:"5",username?,password?}` |
| HTTP-proxy | `{type:"http",server,server_port,username?,password?,tls?}` (только при `@` в URL) |
| WireGuard | **`endpoints[]`**: `{type:"wireguard",tag,address[],private_key,mtu,peers:[{address,port,public_key,pre_shared_key?,allowed_ips:["0.0.0.0/0","::/0"],reserved[]?,persistent_keepalive_interval?}]}` |
| AmneziaWG | `SkippedServer{AmneziaWg}` |
| ssr/TUIC/Hysteria1 | `SkippedServer{UnsupportedProtocol}` |
| full Xray config | `SkippedServer{FullXrayConfigUnsupported}` |

Теги: `srv-<NNN>` (уникальные); display-name хранится отдельно в `ServerView.name`. Полный конфиг sing-box
(шаблон M2): `log`, `dns` (`https` DoH + `local`, `domain_resolver`), `inbounds` (`tun`: `interface_name
"perehod-tun"`, `address`, `mtu 1500`, `auto_route`, `strict_route`, `stack:"system"`, `dns_mode:"hijack"`; `mixed`
127.0.0.1 для диагностики), `outbounds`/`endpoints` + `direct`, `route` (`auto_detect_interface:true`,
`default_domain_resolver`, `rules`: DPI-цели/protected/RU → `direct`, proxy-цели → `srv-*`/endpoints, `final`).
Перед запуском — `sing-box check`.

### 7.6 DPAPI-хранилище секретов

Файл: `%ProgramData%\Perehod\secrets\subscriptions.bin` (ACL SYSTEM+Administrators). Формат:
`magic "PRHD" | версия u16 = 1 | count u16 | записи [id_len u16, id utf8, blob_len u32, dpapi_blob]`.
DPAPI: `CryptProtectData` с `CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN` (machine scope); при
необходимости `CRYPTPROTECT_AUDIT`. Внутри blob — JSON: `{source_kind, url?, crypt_name?, servers:[ProxyServer…]}`
(секреты: URL подписки, uuid, пароли, private_key). Ошибка расшифровки → запись помечается повреждённой, UI
просит вставить ключ заново; падений нет. Маска UI — `https://host/••••`, `incy://crypt1/••••`,
`vless://••••@host:port`.

## 8. Telegram (tg-ws-proxy 1.12.0)

- Seed-запись — в `assets/seed/engines.json` (`id: tg-ws-proxy`); установка в
  `engines\tg-ws-proxy\1.12.0\TgWsProxy_windows.exe` + `LICENSE`.
- Данные: `%LocalAppData%\Perehod\tg-ws-proxy\` (ACL: пользователь, SYSTEM, Administrators): там лежит копия
  `TgWsProxy_windows.exe` (нужна, чтобы portable-каталог `TgWsProxy_data` находился рядом с exe) и
  `TgWsProxy_data\` с `config.json`, `proxy.log`, `.first_run_done_mtproto`, `.ipv6_warned`; `secret` — постоянный,
  хранится в DPAPI (`%ProgramData%\Perehod\secrets\tg-ws-proxy.bin`, запись `current`, значение — 32 hex-символа
  UTF-8 под `CRYPTPROTECT_LOCAL_MACHINE`), `[u8;16]` hex.
- `config.json` tg-ws-proxy (все ключи явно; значения по умолчанию): `host:"127.0.0.1"`, `port:1443`,
  `secret:"<32hex>"`, `dc_ip:["2:149.154.167.220","4:149.154.167.220"]`, `verbose:false`, `check_updates:false`,
  `log_max_mb:5`, `buf_kb:256`, `pool_size:0`, `cfproxy:true`, `h2:true`, `cfproxy_user_domain_enabled:false`,
  `cfproxy_user_domain:[]`, `cfproxy_worker_enabled:false`, `cfproxy_worker_domain:[]`, `force_test_dc:false`,
  `no_secure:false`, `appearance:"auto"`, `language:"ru"`, `autostart:false`. Дефолты приложения (M5):
  `TelegramPrefs::default().enabled = true` (служба автозапускает мост; явный `false` в `config.json`
  сохраняется), `TelegramOptions::default().pool_size = 0` (прямой WS-пул отключён; `pool_size > 0` можно
  вернуть конфигом). `config.json` движка и `proxy.log` содержат `secret` — в отчёт/логи не включаются.
  Ссылка `tg://proxy?...` показывается в UI только после кнопки «Показать ссылку» (очищается при уходе моста
  из `Running`), копируется в буфер обмена; «Открыть в Telegram» проверяет рабочий обработчик `tg://` и ищет
  `Telegram.exe` (App Paths, Uninstall, типовые пути) и при неудаче показывает тост.
- Ссылка: `tg://proxy?server=127.0.0.1&port=<port>&secret=dd<32hex>`. Вычисляется из конфига; в лог/отчёт не пишется.
- `TelegramConfig { install_dir, data_dir, host, port, secret_ref, options }`;
  `TelegramBridgeState = Stopped | Starting | Running { pid, port } | Degraded { reason } | Stopping | Failed { reason }`.
- Ошибки адаптера: `EngineNotInstalled`, `HashMismatch`, `ConfigWriteFailed`, `PortBusy`, `AlreadyRunning`,
  `SessionUnavailable`, `StartTimeout`, `ProcessExited { code, log_tail_redacted }`, `StopTimeout`.
- Запуск: в пользовательской сессии (`WTSQueryUserToken`+`CreateProcessAsUser`), `CREATE_NO_WINDOW`, cwd =
  `install_dir`, аргумент `--portable` (или наличие `TgWsProxy_data`). Готовность: процесс жив + TCP-connect
  `127.0.0.1:<port>` ≤ 8–10 с + `Listening on` в `proxy.log`. Watchdog 15–30 с; рестарты с backoff (1/2/5/10 с,
  ≤ 5 за 5 мин), затем `Failed`.
- Статистика клиента (`client_stats`/`client_seen`): daemon при `Running` не чаще раза в 5 с читает хвост
  `TgWsProxy_data\proxy.log` (≤ 64 КиБ) и разбирает последнюю строку `stats: total=… active=… ws=… h2=… h2_req=…
  tcp_fb=… cf=… bad=… err=… up=… down=…` (байты с суффиксами B/KB/MB/GB/TB). Наружу идут только числа
  (`TelegramClientStats`: `total, active, ws, h2, h2_req, cf, tcp_fb, bad, err, up_bytes, down_bytes`), без сырых
  строк лога/секретов; отсутствующие ключи — 0, нет строки `stats:` — `None`. `client_seen = total > 1 ||
  (cf + ws + h2 + tcp_fb) > 0`. При disconnect/Stopped статистика сбрасывается.
- Повторные попытки при отсутствии сессии пользователя: ошибка `SessionUnavailable` (на старте службы до входа
  пользователя) планирует повторные запуски в `watchdog_tick` с backoff 5/15/30/60 с (далее 60 с); успех очищает
  расписание, ошибка не `SessionUnavailable` (`EngineNotInstalled`/`PortBusy`/… ) — прекращает попытки. Ручной
  `telegram.connect` сбрасывает расписание и начинает его заново; `telegram.disconnect` очищает. Логи: первая
  ошибка — `warn`, повторные попытки — `debug`, без спама и секретов.
- Teardown (идемпотентно): снять watchdog → kill процесса (проверить, что путь = наш exe) → ждать ≤ 3–5 с →
  проверить порт/процессы → удалить протухший `<pid>.lock`; `TgWsProxy_data` при обычной остановке оставить
  (секрет/быстрый рестарт), при деинсталляции/смене версии — удалить каталог целиком.

## 9. IPC (`\\.\pipe\perehod-daemon-v1`)

- Транспорт: named pipe, ACL: SYSTEM, Administrators, интерактивные пользователи (rw); при подключении — проверка
  целостности клиента/сессии по возможности; сообщения — JSON-lines UTF-8, ≤ 1 МиБ.
- Конверт: `{"v":1,"id":"<uuid/строка>","kind":"cmd"|"resp"|"evt","method":"<имя>","params":{...}}`.
  `resp`: `params: {"ok": true, "result": {...}}` или `{"ok": false, "error": {"code":"<ErrorCode>","message":"..."}}`.
- Методы (★ — M1, ☆ — M2, ◇ — M3; M4/M5 — методы и аддитивные поля этих этапов):

| Метод | Params | Result | Этап |
|---|---|---|---|
| `hello` | `{client:"ui"\|"ctl", version}` | `{daemon_version, protocol:1, service:true}` | ★ |
| `get_state` | `{}` | `{core_state, mode, services:[...], health:{...}, telegram:{state, port, secret_configured, client_stats?, client_seen}, subscription:{...}, quic_policy: "fake"\|"block_udp443", pick?: PickProgress}` | ★ |
| `set_quic_policy` | `{policy:"fake"\|"block_udp443"}` | `{policy}` (сохраняет `config.json`; при активной DPI-стратегии перезапускает её; неверная политика — `BadRequest`) | M5 |
| `custom_sites.list` | `{}` | `{sites:[CustomSiteView...]}` | M5 |
| `custom_sites.add` | `{name, kind?:"site"\|"app", domains:"строка", enabled?:bool}` (`domains` — свободный текст: запятая, `;`, пробелы, переносы; `enabled` по умолчанию `true`) | `{site:CustomSiteView, sites:[CustomSiteView...]}` (ошибки валидации — `BadRequest` с русским текстом) | M5 |
| `custom_sites.remove` | `{id}` | `{sites:[CustomSiteView...]}` (`NotFound` для неизвестного id) | M5 |
| `custom_sites.set_enabled` | `{id, enabled}` | `{site:CustomSiteView, sites:[CustomSiteView...]}` | M5 |
| `custom_sites.probe` | `{id}` | `{result: ProbeResult}` (HTTP GET `https://<первый домен>/`, таймаут 5 с, учитывает текущий обход) | M5 |
| `custom_sites.update` | `{id, name?, kind?, domains?, enabled?}` (частичное; алиас `name` — `label`) | `{site:CustomSiteView, sites:[CustomSiteView...]}` (идемпотентно; `NotFound`/`BadRequest`) | M6.0 |
| `custom_sites.export` | `{}` | `{json, text, count}` (см. §5.1) | M6.0 |
| `custom_sites.import` | `{data}` (JSON или текст) | `{added, skipped, reasons:[{entry, reason}], sites:[CustomSiteView...]}` (`BadRequest` для битого JSON; sensitive) | M6.0 |
| `custom_sites.presets` | `{}` | `{presets:[{id, name, description, kind, domains, warning?}]}` | M6.0 |
| `subscribe` | `{topics:["state","service_status","probe_result","log","toast"]}` | `{ok:true}` | ★ |
| `set_mode` | `{mode:"auto"\|"dpi"\|"off"}` | `{state}` (во время подбора отменяет его) | ★ |
| `set_service` | `{id, enabled?, route?}` | `{service}` | ★ |
| `pick_strategy` | `{services?:[...]}` | `{job_id}` (события `probe_result`/`service_status`; прогресс — `get_state.pick`) | ★ |
| `cancel_pick` | `{}` | `{cancelled: bool}` (отменяет активный подбор, режим не меняет) | M4 |
| `probe_service` | `{id}` | `{result: ProbeResult}` | ★ |
| `diagnose` | `{service?:"youtube"}` **или** `{url?:"https://…"}` (ровно одно поле) | `DiagnosisReport` (шаги L0–L8, `verdict`, `verdict_text_ru`, `actions`, `evidence`, `timings?`, `checked_at`); ошибки: `BadRequest` (пусто/оба поля/некорректный URL), `NotFound` (неизвестный сервис) | M6.0 |
| `network_profiles` | `{}` | `{profiles:[NetworkProfile...], current_id?, current_label?}` (см. §5.3) | M6.0 |
| `network_rename_profile` | `{id, label}` (trim 1..=64, без control-символов) | `{profile:NetworkProfile}` (persist + toast; `NotFound`/`BadRequest`) | M6.0 |
| `metrics.get_state` | `{}` | `{latest: MeasurementRunSummary?, quality: QualityScore?}` (последний замер из `metrics/latest.json`; оценка сохранённая или `quality_score_v2`) | M6.1 |
| `metrics.history` | `{kind?: MeasurementKind, limit?: u32}` (`limit` 1..=500, default 50, `0` → `BadRequest`) | `{runs:[MeasurementRunSummary...]}` (свежие первыми; `kind`: `quick\|full\|ping_only\|speed_only\|dns_only\|route_only\|ab_compare`) | M6.1 |
| `metrics.compare` | `{a, b}` (id запусков или `"latest"`) | `CompareResult {delta: CompareDelta, verdict: "better"\|"worse"\|"same", summary}` (`BadRequest` пустой id, `NotFound` неизвестный) | M6.1 |
| `metrics.run` | `{suite:"quick"\|"full"\|"ping"\|"speed"\|"dns"\|"route"\|"ab", targets?:[string], samples?:u32}` | `{job_id}`; один job за раз (`Conflict`); `targets` ≤ 10 только для `ping`/`route`, `samples` 1..=20 только для `ping`; события `metrics.progress {job_id, stage, percent}`, `metrics.result {run}`, `metrics.error {job_id, message}` (тема `metrics`) | M6.1 |
| `pause` | `{minutes: 0\|30\|60\|...}` | `{state}` | ★ |
| `get_diagnostics` | `{}` | `{last_probes:[...], engine_status, netguard_snapshot_summary, preflight_warnings?:[...]}` (поле `preflight_warnings` — M6.0, `#[serde(default)]`) | ★ |
| `export_report` | `{}` | `{path}` (zip в reports, без секретов) | ★ |
| `telegram.connect` / `telegram.disconnect` | `{}` | `{state}` | ☆ |
| `telegram.get_link` | `{}` | `{link, port, state}` (только UI, не логируется) | ☆ |
| `telegram.status` | `{}` | `{state}` | ☆ |
| `proxy.import_subscription` | `{secret: SubscriptionInput}` | `{view: SubscriptionView}` | ☆ |
| `proxy.remove_subscription` | `{id?}` | `{ok:true}` | ☆ |
| `proxy.refresh_subscription` | `{id?}` | `{view: SubscriptionView}` | ☆ |
| `updates.check` / `updates.apply` | `{}` | `{available, version?}` / `{ok}` | ◇ |
| `stop_daemon` | `{confirm:true}` | `{ok:true}` (dev/ctl) | ★ (ctl) |

- Аддитивные поля `get_state`: `quic_policy` (старый JSON без поля → `fake`), `telegram.client_stats` (опционально,
  `skip_serializing_if=None`) и `telegram.client_seen` (старый JSON → `false`); `set_quic_policy` при неверном
  значении политики возвращает `BadRequest`.
- [M5] `CustomSiteView = {id: "custom-<n>", name, kind: "site"|"app", domains: [string], enabled: bool}`.
  `custom_sites.add/remove/set_enabled` сохраняют `custom-sites.json` и синхронизируют
  `list-general-user.txt` (см. §5.1); при активной DPI-стратегии запускается фоновое пере-применение
  (`SingleCandidate`, см. §6.2), результат возвращается до его завершения; `custom_sites.probe` — обычная
  HTTP-проба первого домена записи (ошибка `NotFound`/`BadRequest`, если записи/домена нет).
- [M6.0, T6.0.7] `custom_sites.update/import/export/presets` — см. §5.1. Контракт `custom_sites.probe` не
  менялся; классификацию причины провала (IP-блок/SNI) UI получает через существующий IPC `diagnose {url}`
  (например, `verdict = ip_blocked` → подсказка «сервер заблокирован по IP — DPI по имени не поможет; нужен
  резервный туннель (WARP/VPN)»). `custom_sites.import` входит в `SENSITIVE_METHODS`.
- `PickProgress` (аддитивное поле `get_state.pick`, отсутствует вне подбора, `skip_serializing_if=None`):
  `{job_id, state: "running"|"done"|"cancelled"|"failed", candidate_id?, candidate_index, candidate_total,
  run, runs_total, service_id?, probe_name?, started_at, finished_at?, message?}`; обновляется во время подбора
  без блокировки `get_state` (в т.ч. когда ядро занято подбором). `done`/`cancelled`/`failed` остаются до
  следующего подбора; `message` — краткий итог.
- События (`evt`): `state {core_state, mode}`, `service_status {id, runtime, strategy_id?, reason?}`,
  `probe_result {service_id, probe, result}`, `log {level, target, message}` (после redaction), `toast {level, text}`.
- Коды ошибок: `BadRequest`, `UnknownMethod`, `NotFound`, `NotAvailable` (этап/служба не готова),
  `Conflict` (транзакция идёт), `EngineError{code}`, `SubscriptionError{code}`, `Forbidden`, `Internal`.
- **Защита опасных методов (M6.0, T6.0.6):** `ErrorCode::Forbidden` (serde `forbidden`, текст «Команда доступна
  только из Perehod, запущенного в вашей сессии»). Опасные методы (`SENSITIVE_METHODS`): `optimize.apply`,
  `updates.apply`, `warp.register`, `warp.enable`, `warp.forget`, `dns.enable`, `dns.disable`,
  `custom_sites.import`. Проверка выполняется до диспетчеризации метода (даже для ещё не реализованных — тогда
  доверенный клиент получает `UnknownMethod`/`NotAvailable`, недоверенный — `Forbidden`). Идентичность клиента
  берётся из named pipe: `ClientIdentity { pid, session_id, image_path }`
  (`GetNamedPipeClientProcessId`/`GetNamedPipeClientSessionId`/`QueryFullProcessImageNameW`).
  Клиент доверенный, если: путь = `%ProgramData%\Perehod\bin\perehod.exe` (нормализация регистра/слэшей/`\\?\`)
  **или** dev-режим (канал ≠ `\\.\pipe\perehod-daemon-v1` либо env `PEREHOD_ALLOW_DEV_IPC=1`) с путём
  `current_exe()`; **и** `session_id` = активная интерактивная сессия (в dev — текущая сессия процесса);
  PID 0 / session 0 / чужой путь / чужая сессия → `Forbidden`. UI и `ctl` используют один `perehod.exe` в
  ProgramData и проходят проверку; в тестах провайдер идентичности инъецируется через
  `DaemonInit.client_identity_provider`.
- Секреты: `proxy.import_subscription` принимает секрет только внутрь; обратно — `SubscriptionView` (маска).
  `telegram.get_link` — единственный метод, возвращающий `tg://`-ссылку (UI); в события/логи она не попадает.

### 9.1 Диагностика `diagnose` (M6.0, T6.0.2)

`ctl diagnose <service_id|url> [--json]` → IPC `diagnose` → `DiagnosisReport` (синхронный вызов, общий бюджет
≤ 15 с внутри daemon; мьютекс ядра не удерживается во время сетевых шагов; `ctl` ждёт ответ до 20 с).
Сервис берёт URL: приоритет — HTTP-проба `kind:"http"`, иначе любая проба с `url`, иначе `https://<первый
домен>/`. Произвольный URL должен быть `http://`/`https://`; в отчёт попадает только маска (`mask_url`, без
пути/query/userinfo) и хост; секреты в `evidence`/логах не пишутся.

```json
{
  "id": "diag-1798365600000",
  "target": "service:youtube",
  "target_kind": "service",
  "checked_at": "2026-12-31T10:00:02Z",
  "started_at": "2026-12-31T10:00:00Z",
  "route": {"core_state": "active", "mode": "auto", "active_strategy": "general",
            "proxy_configured": false, "telegram_state": "stopped",
            "quic_policy": "fake", "engine_failed": false},
  "steps": [
    {"id": "l0_link", "title": "Локальная сеть и шлюз", "status": "pass", "detail": "…", "latency_ms": 2},
    {"id": "l1_internet", "title": "Доступ в интернет (контроль)", "status": "pass", "detail": "HTTP 200"},
    {"id": "l2_dns_system", "title": "Системный DNS", "status": "pass", "detail": "192.0.2.10"},
    {"id": "l2_dns_doh", "title": "Эталонный DoH", "status": "pass", "detail": "совпадает: 192.0.2.10"},
    {"id": "l3_tcp4", "title": "TCP-соединение (IPv4)", "status": "pass", "detail": "192.0.2.10:443 25 мс", "latency_ms": 25},
    {"id": "l3_tcp6", "title": "TCP-соединение (IPv6)", "status": "skip", "detail": "AAAA-записи нет"},
    {"id": "l4_tls", "title": "TLS/SNI-рукопожатие", "status": "pass", "detail": "TLS установлен (42 мс)", "latency_ms": 42},
    {"id": "l5_http", "title": "HTTP-ответ и TTFB", "status": "pass", "detail": "HTTP 200, TTFB 75 мс", "latency_ms": 80},
    {"id": "l6_quic", "title": "QUIC / UDP", "status": "skip", "detail": "UDP/QUIC-проба не выполнялась"},
    {"id": "l7_ipv6", "title": "IPv6 (AAAA)", "status": "skip", "detail": "AAAA-записи нет — IPv6 не используется"},
    {"id": "l8_route", "title": "Маршрут и обход", "status": "pass", "detail": "ядро: active; …"}
  ],
  "verdict": "ok_direct",
  "verdict_text_ru": "Доступ работает: проверка прошла успешно.",
  "actions": [{"id": "ok_direct-1", "title": "Ничего делать не нужно.", "kind": "none"}],
  "evidence": [{"label": "DNS (система)", "value": "192.0.2.10"}],
  "timings": {"dns_ms": 4, "connect_ms": 18, "tls_ms": 42, "ttfb_ms": 75, "total_ms": 80,
              "remote_ip": "192.0.2.10", "http_version": "2", "http_code": 200, "size_download": 16}
}
```

- `BlockerClass` (`verdict`, serde `snake_case` + `title_ru()`/`verdict_ru()`/`actions_ru()`):
  `ok_direct`, `dns_failure`, `dns_spoofed`, `ip_blocked`, `sni_reset`, `sni_timeout`, `tls_blocked`,
  `quic_blocked`, `ipv6_broken`, `captive_portal`, `geo_or_auth`, `throttled`, `no_internet`, `engine_failed`,
  `unknown`.
- Шаги: `l0_link` (интерфейс/шлюз + ICMP ping), `l1_internet` (контрольный `https://ya.ru/`, 4 с),
  `l2_dns_system` (системный резолв, 3 с), `l2_dns_doh` (эталонный DoH JSON через `curl.exe`, 3 с),
  `l3_tcp4` (TCP до 2 системных IP, при расхождении DNS/ошибке — до 2 эталонных IP; 2 с), `l3_tcp6`
  (IPv6 при AAAA), `l4_tls` (TLS/SNI: reset → `sni_reset`, таймаут → `sni_timeout`, ошибка
  сертификата/перехват → `tls_blocked`), `l5_http` (статус/TTFB; 403/451/капча → `geo_or_auth`;
  редирект на чужой хост/портал → `captive_portal`; ≥500 → `unknown`), `l6_quic` (UDP/QUIC: при
  недоступности пробы честно `skip`/«не проверялось», при явном провале → `quic_blocked`), `l7_ipv6`
  (AAAA есть, v6 не работает, v4 работает → `ipv6_broken`), `l8_route` (снимок DPI/VPN/Telegram/QUIC;
  `engine_failed` при `SafeMode` или `Active` без стратегии).
- Вердикт не делается по одному симптому: `dns_spoofed` — только если системный IP не работает, а
  эталонный (DoH) работает; при расхождении DNS без рабочего эталона и недоступном TCP → `ip_blocked`;
  `no_internet` — при отсутствии активного интерфейса или провале контроля вместе с недоступностью цели;
  успешная HTTP-проба важнее `engine_failed` (protected-сервис может работать напрямую). Тайминги основного
  HTTP-запроса — в `timings` (аддитивно, `skip_serializing_if=None`).
- Статусы шагов (`status`): `pass | warn | fail | skip`; `class` у шага — подсказка класса, если шаг его выявил.

## 10. Логи и отчёты

- `tracing` JSON/текст с полями `ts, level, target, message`, ротация 5×10 МБ (служба — `logs\daemon.log`,
  UI — `%LocalAppData%\Perehod\logs\ui.log`).
- Обязательный redaction-фильтр (до записи в файл/событие/отчёт): URL с query/токеном (`https?://…` в полях
  подписки), `incy://crypt1/[A-Za-z0-9_-]+`, `tg://proxy?…`, `secret(=|":\\s*")[0-9a-fA-F]{32}`, `dd<32hex>`,
  `ee<32hex>…`, поля `uuid`, `password`, `private_key`, `public_key`, `x-hwid`, `Authorization`.
- В `export_report` (zip): `state.json` (без секретов), `config.json` (без секретов), сводка проб/классификаций,
  версии движков/ОС, хвост логов (redaction), список установленных движков и их SHA-256. **Не включать**:
  `secrets\*`, `config.json`/`proxy.log` tg-ws-proxy и `TgWsProxy_data` целиком, `sing-box-*.json` из `run\`,
  переменные окружения, ключ/подписку INCY. Автотест: фиктивные секреты не встречаются в zip.

### 10.1 «Чёрный ящик» инцидентов (`incidents/`, M6.0 / T6.0.5)

`%ProgramData%\Perehod\incidents\incident-<YYYYMMDDTHHMMSSZ>[-N].json` (атомарная запись temp + `sync_all` +
rename; ≤ 64 КиБ на файл с обрезкой хвоста/сообщения/проб; хранятся последние 20, старые удаляются; дедуп
одинаковых инцидентов 30 с). Каталог битый/недоступный — ошибка в лог, служба не падает.

```json
{
  "schema_version": 1,
  "at": "2026-12-31T18:10:00Z",
  "network": {"id": "np-…", "label": "Wi-Fi Home"},
  "active_strategy": "general-mixed",
  "candidate": "general-fake-tls-auto",
  "probes": [
    {"service": "youtube", "probe": "canary", "status": "fail", "class": "timeout", "latency_ms": 3000}
  ],
  "action": "canary_failure",
  "outcome": "switched_standby",
  "message": "…",
  "engine_versions": {"winws2": "…", "sing-box": "…", "tg-ws-proxy": "…"},
  "log_tail": ["… ≤20 последних redacted строк лога …"]
}
```

- `action`: `canary_failure | control_failure | health_failure | engine_lost | standby_switch | full_pick |
  direct_fallback | rollback | no_internet | recovery`.
- `outcome`: `switched_standby | picked | restored | direct | failed | rolled_back | no_internet | ignored`.
- `probes[].status`: `ok | fail | unknown`; `class` — `ProbeClass` (для `fail`), `latency_ms`/`mbps` опционально.
- `log_tail` — кольцевой буфер последних ~20 строк лога (только после `redact_text`, без секретов);
  сырые `proxy.log`/секреты не читаются. `export_report` включает в `diagnostics.json` поле `incidents` —
  сводки последних инцидентов `{id, at, action, outcome, active_strategy, candidate, network_id}` (без
  хвоста лога и секретов).

## 11. Метрики и замеры (M6.1, T6.1.1)

Каталог `%ProgramData%\Perehod\metrics\` (ACL SYSTEM+Administrators; пишет только daemon; `DaemonPaths::metrics_dir()`):

- `runs.jsonl` — по строке `MeasurementRunSummary` (≤ 4096 байт; при превышении обрезается `fit_run_summary`:
  заметки → хвост трассы → DNS → серии пинга → цели PMTU → строки → speed/quality). Ротация при > 2 МиБ:
  `runs.jsonl.1`, `runs.jsonl.2` (старые `.2` удаляются); хранится ≤ 500 последних запусков; запуски старше 90 дней
  удаляются; при открытии/компактации битые строки, чужие id/просроченные пропускаются/схлопываются (с `warn`),
  компактация атомарна (temp + `sync_all` + rename). Append + `sync_all` при ротации/flush/Drop.
- `latest.json` — `MeasurementSnapshot { schema_version: 1, saved_at, latest: MeasurementRunSummary }` (≤ 256 КиБ),
  атомарная запись temp + `sync_all` + rename; битый/отсутствует/чужая версия → `None` без падения.
- `baselines\<network_profile_id>.json` — эталон «до» для A/B (≤ 128 КиБ), атомарно; id профиля
  `[A-Za-z0-9_-]{1,64}` (path traversal отклоняется); битый → `None`.

### 11.1 Типы (`common::metrics`)

- `MeasurementKind`: `quick | full | ping_only | speed_only | dns_only | route_only | ab_compare`.
- `RouteSnapshot { strategy_id?, recipe_id?, dpi: bool, backup?: "vpn"|"warp", quic_policy: "fake"|"block_udp443",
  dns_guard: bool, ipv6_mode: "system" }` (в корне `common` реэкспортируется как `MetricsRouteSnapshot` из-за
  коллизии с `diagnose::RouteSnapshot`).
- `PingSeries { target, kind?, family: "any"|"v4"|"v6", sent, recv, loss_pct, rtt_ms: {min, avg, p50, p95, max},
  jitter_ms, buckets_ms: [u16; 24]|[] }`. `kind` — фактический транспорт (`icmp`/`tcp`/`http`).
- `SpeedResult { down_mbps, up_mbps?, idle_rtt_ms?, loaded_rtt_ms?, bufferbloat_delta_ms?, grade?,
  endpoint, bytes, duration_ms }`; `BufferbloatGrade`: `A ≤ 30 мс`, `B ≤ 60`, `C ≤ 100`, `D ≤ 200`, `E ≤ 400`,
  `F > 400` (отрицательная прибавка → `A`, `NaN` → `F`; шкала S4/§5.3).
- `DnsBenchEntry { resolver, kind: "system"|"doh"|"dot", p50_ms?, p95_ms?, ok, mismatch, spoof_suspect, error? }`.
- `MtuResult { iface_mtu?, pmtu_by_target: {target: u32}, recommended? }`.
- `RouteResult { target, hops: [TraceHop { ttl, addr?, rtt_ms?, loss_pct? }], note? }`.
- `QualityScore { total: 0..10, components: {ping, jitter, speed, stability} (0..1) }`.
- `MeasurementRunSummary { id, kind, at, network_profile_id, route_snapshot, ping[], speed?, dns[], mtu?,
  trace?, quality?, notes[] }`. Лимиты: `MAX_PING_SERIES=16`, `MAX_DNS_ENTRIES=16`, `MAX_TRACE_HOPS=32`,
  `MAX_MTU_TARGETS=16`, `MAX_NOTES=8`, `MAX_NOTE_CHARS=200`, `MAX_TEXT_CHARS=128`, `MAX_RUN_SUMMARY_BYTES=4096`.
  `id` — `run-<unix_ms>-<n>` (или заданный `[A-Za-z0-9._-]{1,64}`, уникальный); `at` — RFC3339 UTC (пустой →
  `now`; старше 90 дней → `BadRequest`/`ExpiredTimestamp`).

### 11.2 Формулы (`core::metrics`)

- **Перцентили p50/p95** — R-7: `idx = p·(n−1)`, `x[lo] + (x[hi]−x[lo])·(idx−lo)`.
- **Джиттер** — `mean(|rtt_i − rtt_{i−1}|)` по успешным замерам в исходном порядке (0 при < 2).
- **24 бакета RTT**: `<1, 1–2, 2–5, 5–10, 10–15, 15–20, 20–30, 30–40, 40–50, 50–60, 60–80, 80–100, 100–120,
  120–150, 150–200, 200–250, 250–300, 300–400, 400–500, 500–600, 600–800, 800–1000, 1000–1500, ≥1500` мс.
  `build_ping_series`/`ping_stats`/`loss_pct` — для пинг-набора.
- **Оценка качества соединения** `quality_score_v2(run)` (0..10): `10·Σ(w·score)/Σw`, веса `ping 0.35`,
  `jitter 0.20`, `speed 0.25`, `stability 0.20`; `ping=(100−p50)/100`, `jitter=(30−jitter)/30`,
  `speed=down/100`, `stability=1−loss/100` (clamp 0..1); отсутствующие метрики исключаются из нормировки;
  `None` если метрик нет. Агрегат по сериям: потери `Σ(sent−recv)/Σsent`, p50/p95/джиттер — взвешенное по `recv`
  среднее.
- **Score стратегии v2** (0..1, `score_v2(ScoreV2Input)`): `0.40·latency + 0.25·jitter + 0.20·throughput +
  0.15·stability`, `latency=1−min(1,p50/500)`, `jitter=1−min(1,jitter/100)`, `throughput=min(1,max_mbps/50)`,
  `stability` — доля зелёных (подключение в pick — T6.1.6).
- **Сравнение** `compare_runs(a, b)` (дельты `b − a`): значимость `|Δ| ≥ max(floor, rel·|a|)`: пинг p50/p95
  `max(2 мс, 5%)`, джиттер `max(1 мс, 5%)`, потери `max(1 п.п., 5%)`, скорость `max(1 Мбит/с, 10%)`,
  bufferbloat `max(2 мс, 10%)`; голоса: p50×3, p95×1, джиттер×2, потери×2, down×3, up×2, bufferbloat×2;
  `better` при сумме ≥ 2, `worse` при ≤ −2; иначе tie-break по разнице оценки качества (порог ±0.3), иначе
  `same`. `summary` — по-русски («Стало лучше/хуже: …», «Без существенных изменений…»).

### 11.3 CLI

`perehod.exe ctl metrics [state]` — последний замер (оценка/компоненты, пинги, скорость/bufferbloat, DNS, MTU,
маршрут, заметки); `ctl metrics history [N]` / `--history [N]`; `ctl metrics compare <a> <b>` (id или `latest`) /
`--compare <a> <b>`; глобальный `--json`.
### 11.4 Пинг-набор, PMTU, трассировка и Wi‑Fi (M6.1, T6.1.2/T6.1.4)

**Seed `assets/seed/latency-targets.json`** (`schema_version: 1`): `gateway` (host `gateway`, ICMP, шлюз
автоматически), `dns` (1.1.1.1:443), `youtube`, `discord`, `twitch`, `steam` (TCP 443, включены), `google`,
`cloudflare` (TCP 443, выключены). Поля цели: `id` (`[a-z0-9][a-z0-9_-]*`, ≤ 32), `name` (≤ 64), `host`,
`port?`, `method` (`icmp|tcp|http`), `family` (`any|v4|v6`), `category` (`gateway|dns|service|custom`),
`enabled`, `description?`. Лимиты: всего ≤ 32 целей, `custom` ≤ 10, уникальные id, один gateway; URL для `http`
без `user:pass@`, `?`, `#`. Файл копируется установщиком в `%ProgramData%\Perehod\seed\`; seed также встроен
в бинарь (`common::ping::seed_latency_targets`).

**Пинг (`common::ping`, `core::ping`, `win::netdiag::SystemPingBackend`):**
- `PingOptions`: samples 10 (quick 6), interval 150 мс (quick 100), timeout 1200 мс (quick 1000), budget 9000 мс
  для quick; лимиты samples 1..=20, interval 50..=1000, timeout 100..=5000, budget 0.5..=120 с.
- `run_ping_targets(backend, targets, options) -> Vec<PingSeries>`: `target = id`, `kind` = фактический транспорт
  (`icmp`/`tcp`/`http`); для не-шлюза после 2 первых `Ok(None)` ICMP (недоступен) — fallback на TCP (порт цели
  или 443) с заметкой в `PingTargetOutcome.notes`; шлюз не резолвится → пустая серия `sent=0`; IPv6 не
  резолвится → `sent=N, recv=0, loss=100`; таймауты/ошибки = потери; бюджет режет таймаут текущего замера и
  останавливает серию. Формулы — `core::metrics::{ping_stats, build_ping_series, loss_pct}`.
- `win::netdiag`: `icmp_ping_rtt`, `resolve_host_family`, `tcp_connect_rtt` (общий дедлайн), `http_probe_rtt`
  (`curl.exe -sS [-4|-6] --noproxy * -o NUL -w '__PEREHOD_PING__|%{http_code}|…|%{time_starttransfer}|…'`,
  TTFB мс, любой HTTP 100..=599 = достижимость).

**PMTU/трассировка/Wi‑Fi (`common::netprobe`, `core::netprobe`, `win::netdiag`):**
- `run_mtu_probe(backend, iface_mtu, targets, timeout) -> MtuResult`: PMTU = payload + 28 (IPv4-only);
  `ping.exe -f -l <payload>`; сначала проба max (`iface_mtu`) и min (1280), затем бинарный поиск;
  `recommended = Some(min_pmtu)` только если `1280 ≤ min_pmtu < iface_mtu`, иначе `None` (S5).
- `run_traceroute(backend, target, max_hops, timeout) -> RouteResult` (`TraceHop { ttl, addr?, rtt_ms?,
  loss_pct? }`): `tracert.exe -d -h <h> -w <ms> -4`; парсер RU/EN (`<N ms` → N/2, `<1 ms` → 0.5, среднее по
  ответившим, `* * *` → `addr=None, rtt=None, loss=100`, 0% → `loss=None`, дедуп TTL, сортировка, ≤ 32).
- `WifiInfo { ssid?, bssid_hash?, signal_percent?, band_ghz?, channel?, link_speed_mbps? }` — `wlanapi`
  (`WlanQueryInterface`, `WlanGetNetworkBssList`); частота (МГц) → диапазон/канал: 2412→2.4/1, 2437→2.4/6,
  2484→2.4/14, 5180→5/36, 5745→5/149, 5955→6/1, 5925→6/1; при недоступности Wi‑Fi/API → `None`.
### 11.5 Скорость и bufferbloat (M6.1, T6.1.3)

**Seed `assets/seed/speedtest-endpoints.json`** (`schema_version: 1`, ≤ 8 эндпоинтов):
`cloudflare-download` (`https://speed.cloudflare.com/__down?bytes=10000000`, `size_bytes=10000000`,
`fallback_url=https://cachefly.cachefly.net/10mb.test`, `range=false`, `priority=1`), `cachefly-download`
(`https://cachefly.cachefly.net/10mb.test`, `size_bytes=10485760`, `priority=2`), `cloudflare-upload`
(`https://speed.cloudflare.com/__up`, `size_bytes=2500000`), `cloudflare-latency` (`1.1.1.1`, `timeout_ms=1500`).
Валидатор: id/provider `[a-z0-9][a-z0-9_-]*`, https-only URL без userinfo/fragment/секретных query (разрешён
`bytes=`), размеры 100 000..20 000 000 байт, таймауты 1000..60 000 (latency 200..10 000), priority 1..100.

**Контракт/алгоритм:** `common::speed::{SpeedEndpoint, SpeedtestBackend, DownloadOutcome, UploadOutcome,
LoadOutcome}`; `win::speedtest::SystemSpeedtestBackend` (curl.exe `-sS -4 --globoff --noproxy *`, тело в NUL,
upload из временного файла в `%TEMP%` с удалением в `Drop`, `Retry-After` из `-D`-дампа, кламп 86 400 с; exit 28
с 2xx и bytes>0 → частичный результат; latency — ICMP с fallback TCP 443); `core::speed::run_speedtest` /
`run_speedtest_at(..., &mut SpeedtestState, now_ms)`:
- `SpeedOptions`: default down 10 000 000, up 2 500 000, timeout 15 000 мс, interval 200 мс, max_latency_samples
  20, idle_samples 3; `quick()` — 1 000 000/1 000 000/4 000/150/8/2; лимиты 100 000..20 000 000 байт, timeout
  500..60 000 мс, interval 50..1000, samples 1..100, idle 1..10.
- `speed_mbps = bytes·8 / max(1, duration_ms)·1000/1e6` (0.01); idle/loaded RTT — медианы R-7 через
  `core::metrics::ping_stats`; `bufferbloat_delta_ms = loaded − idle` (может быть отрицательной), `grade =
  bufferbloat_grade(delta)` только при обоих RTT; `endpoint = provider` выбранного download; `bytes` — суммарный
  трафик; `duration_ms` — сумма idle-пауз + скачивания + отдачи.
- 429/503: `Retry-After` (целые секунды, иначе 60 с) → cooldown провайдера в `SpeedtestState`
  (до `now + secs`, переживает повторные запуски), заметка `"<provider>: HTTP 429 (Retry-After N с) —
  переключение на резерв"`, выбор следующего download-кандидата (fallback_url/другой endpoint); оба download
  упали → `result: None` + заметки; ошибка upload → результат с `up_mbps=None` + заметка. `down_bytes`
  подставляется в `bytes=` только для Cloudflare {1, 10, 20} МБ (иначе URL не меняется).

### 11.6 DNS-бенчмарк (M6.1, T6.1.5)

**Seed `assets/seed/dns-providers.json`** (`schema_version: 1`): `google` (`https://dns.google/dns-query`, host
`dns.google`, bootstrap `8.8.8.8`, `8.8.4.4`), `cloudflare` (`https://cloudflare-dns.com/dns-query`, host
`cloudflare-dns.com`, bootstrap `1.1.1.1`, `1.0.0.1`), `quad9` (`https://dns.quad9.net/dns-query`, host
`dns.quad9.net`, bootstrap `9.9.9.9`, `149.112.112.112`); `test_domains`: `youtube.com`, `discord.com`,
`google.com`, `cloudflare.com`, `ya.ru` (1..16 lowercase ASCII уникальных).

**DNS wire / DoH:** `core::dns_wire::{encode_query, parse_response}` (ID 0, RD, QDCOUNT 1, A/AAAA/CNAME,
compression pointers с лимитом 32 и детектом петель, RCODE/TC; ошибки `DnsWireError`); `core::doh::DohClient`
(TLS 1.2/1.3 `rustls 0.23.49` + `webpki-roots 1.0.12`, SNI = host провайдера, подключение по bootstrap IP,
keep-alive HTTP/1.1 POST `application/dns-message` с `Content-Length` ≤ 64 КиБ, заголовки ≤ 16 КиБ, таймаут
200..10 000 мс, один повтор на новом соединении при обрыве; non-200 → ошибка `DoH HTTP <code>`, chunked/без
длины → ошибка).

**Алгоритм `core::dns_bench`:** `DnsBenchOptions { timeout_ms=2500, budget_ms=12_000, min_success_ratio=0.8 }`;
`DnsBenchBackend` (mockable) / `LiveDnsBenchBackend` (`win::dnsbench::SystemDnsBackend` + `DohClient`);
`run_dns_benchmark(backend, providers, domains, options) -> Vec<DnsBenchEntry>` (system первым, затем DoH в
порядке seed; домен × {A, AAAA}; RTT замеряется ядром; p50/p95 R-7 по успешным; успех DoH — `rcode=0` и не `TC`;
`ok` = завершены все запросы, success > 0 и доля ≥ 0.8; частичный прогон из-за бюджета → `ok=false`, error
«превышен бюджет времени»; `resolver` = `"system"`/host провайдера, `kind` = `system|doh`).
**mismatch/spoof:** DoH `mismatch` — хотя бы по одному домену A-множества system и этого DoH различаются;
system `mismatch` — A расходятся с согласованным набором ≥ 2 DoH; system `spoof_suspect` = system mismatch
ИЛИ A содержит bogus-адрес (`0.0.0.0/8`, `127/8`, `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`,
multicast/`240/4`) при публичных A хотя бы у одного DoH; у DoH `spoof_suspect=false`.
### 11.7 Качество стратегии v2 (M6.1, T6.1.6)

- `core::scoring::{candidate_quality_input, candidate_score_v2}`: `p50_ms` — R-7 медиана задержек успешных целевых
  проб обоих прогонов (контрольные исключены); `jitter_ms = mean(|latency_i − p50|)` (0 при < 2 проб);
  `max_mbps` — максимум `mbps` успешных целевых проб (0 если нет); `stability = green_runs/runs` (у прошедшего
  pass-гейт = 1.0). Считается существующей `core::metrics::score_v2`; `score_v2` только у `passed && !flaky`.
- `CandidateVerdict.score_v2`/`score_v2_components`; в `PickProgress`/`PickProgressUpdate` добавлены `score:
  Option<f64>`, `score_v2: Option<f64>`; `PickOutcome::Dpi` — `score_v2: Option<f64>`; логи/итоги:
  `(score 0.92, score_v2 0.87)`.
- История: `ServiceHistory.best_score_v2: Option<f64>` (аддитивно, `skip_serializing_if=None`; обновляется при
  коммите победителя/standby, очищается вместе с `best_strategy`); `history_version` остаётся `2`.
- Полный подбор проверяет не более `PICK_MAX_PASSED_CANDIDATES = 2` прошедших кандидатов (первый + следующий);
  следующий запускается только если осталось ≥ `PICK_SECOND_CANDIDATE_MIN_REMAINING_MS = 7000` мс бюджета.
  Победитель: `score_v2` ↓ → старый `score` ↓ → меньшая средняя задержка → порядок seed.
- Бюджет `PICK_BUDGET_MS = 20_000`: отсчёт от начала `run_pick_inner` (в тестах — `set_pick_clock`); перед
  прогоном/пробой проверяется остаток, таймаут пробы сужается (`ProbeExecutor::run_with_timeout`,
  `PICK_PROBE_MIN_REMAINING_MS = 500`, `PICK_COMMIT_RESERVE_MS = 500`, `PICK_DEFAULT_PROBE_TIMEOUT_MS = 8000`);
  при исчерпании с прошедшим — коммит лучшего из прошедших; без прошедших — `Failed`/proxy-фолбэк/Direct без
  отравления истории (`pending_bad` не применяется, `target_streaks` откатываются). `SingleCandidate` других
  кандидатов не сканирует.
- Примечание: из-за `f64` в `ServiceHistory` снят derive `Eq` у `ServiceHistory`/`NetworkHistory`/
  `NetworkProfile`/`NetworkState`/`State` и зависимых IPC-структур (остался `PartialEq`), JSON совместим.
### 11.8 Runtime замеров `metrics.run` и CLI (M6.1, T6.1.8a)

- `daemon::metrics_runtime`: `MetricsBackend` (mockable) / `SystemMetricsBackend` (`SystemPingBackend`,
  `SystemSpeedtestBackend` + `Mutex<SpeedtestState>` cooldown 429, `LiveDnsBenchBackend`/`SystemDnsBackend`,
  `SystemPmtuBackend`, `SystemTracerouteBackend`, `wifi_info`, `iface_mtu`), поток `perehod-metrics`, один job
  (`Conflict`), события `metrics.progress {job_id, stage, percent}` (этапы `ping|speed|dns|mtu|route|quality|done`,
  ≤ 4 Гц), `metrics.result {run}`, `metrics.error {job_id, message}`; тема `SubscribeTopic::Metrics` (`"metrics"`).
- `get_state.metrics_job?: {job_id, state:"running"|"done"|"failed", suite, stage?, percent, started_at,
  finished_at?, message?}` (аддитивно, остаётся последний job).
- Наборы: `ping` (seed + custom targets/custom-1.., 10 замеров или `samples`, бюджет 20 с), `quick` (ping 4 целей
  `quick()` 6 замеров/9 с + DNS 3 домена/1.5 с/бюджет 8 с + PMTU 1 цель + trace 8 хопов, **без скорости**,
  мягкий бюджет 24 с, `kind=Quick`), `full` (все 6 целей 10 замеров/15 с + скорость default + DNS default/12 с
  + PMTU 2 цели + trace 12 хопов + Wi‑Fi + quality, мягкий бюджет 60 с, `kind=Full`), `speed`/`dns`/`route`
  (`SpeedOnly`/`DnsOnly`/`RouteOnly`), `ab` (quick-набор + сравнение с `baselines/<profile>.json`: есть эталон →
  `compare_runs` в `notes`; нет → эталон сохраняется, `kind=AbCompare`). `quality = quality_score_v2(&run)` для
  quick/full/ab/ping/speed. Заметки санитизируются/дедуплицируются (≤ 8×200), `route_snapshot` фиксируется на
  старте job, `network_profile_id` — текущий профиль. Seed при отсутствии/битом файле — встроенный fallback + note.
- CLI: `ctl measure <quick|full|ping|speed|dns|route|ab> [--json] [--timeout N]`, `ctl optimize measure
  --quick|--full [--json]` (алиас), `ctl ping <host> [--port N] [--count N] [--json]` (→ `metrics.run ping`,
  печать первой серии; прогон сохраняется в историю), `ctl dns bench [--json]` (→ `metrics.run dns`).
  `CtlTransport` получил аддитивные `wait_event`/`clear_pending_events` (очередь ранних событий).
- `export_report`: в zip добавляется `last_measurements.json` (`MeasurementSnapshot`, ≤ 256 КиБ, только если
  latest существует).
### 11.9 Оптимизатор: типы, план, оценка эффекта, state machine (M6.1, T6.1.7a)

`common::optimize` (реэкспорт из `perehod_common`): `OptimizeProposalKind` (`quic_policy | strategy | mtu |
tcp_defaults | dns_guard | prefer_ipv4 | server | game_exclude | qos_game`; в M6.1 поддерживаются первые 4),
`RiskLevel` (`low|medium|high`), `OptimizeAction` (serde tag `type`, snake_case: `set_quic_policy{policy}`,
`reapply_strategy{strategy_id?, recompose}`, `set_interface_mtu{interface_luid_hash, mtu}`, `reset_tcp_parameter
{name, value}`, `enable_dns_guard{upstreams, prefer_ipv4_domains}`, `set_prefer_ipv4{domains, enabled}`,
`select_server{tag}`, `set_game_exclusions{processes, enabled}`, `set_game_qos{process, dscp, enabled}`),
`OptimizeProposal { id, kind, title, reason, expected_effect, risk, reversible, requires_confirm, before, action }`,
`OptimizeState` (`applying|pending_keep|kept|rolled_back|rollback_failed`), `OptimizeOutcome` (`kept |
rolled_back_no_effect | rolled_back_error | rollback_failed` + аддитивные `rolled_back_timeout` (таймер/рестарт)
и `rolled_back_by_user`), `OptimizeRecord { id ("opt-<unix_ms>-<n>"), proposal, before_run_id, after_run_id?,
state, outcome?, applied_at, rollback_at?, finished_at?, error?, effect_confirmed?, effect_summary? }`,
`EffectVerdict { confirmed, summary, metrics }`.

`core::optimize`: константы `QUIC_SLOW_P50_MS=500.0`, `PING_IMPROVE_REL=0.10`, `PING_IMPROVE_FLOOR_MS=3.0`,
`CONTROL_DEGRADATION_PCT=0.05`, `SPEED_IMPROVE_REL=0.10`, `SPEED_IMPROVE_FLOOR_MBPS=1.0`, `QUALITY_IMPROVE_REL=0.10`,
`QUALITY_IMPROVE_FLOOR=0.3`, `STRATEGY_SCORE_IMPROVE_REL=0.10`, `MTU_LOSS_REDUCTION=0.5`, `MIN_OPTIMIZE_MTU=1280`,
`OPTIMIZE_ROLLBACK_SECS=120`, `OPTIMIZE_ROLLBACK_LOW_RISK_SECS=60`, `YOUTUBE_TARGET="youtube"`,
`CONTROL_TARGETS=["gateway","dns"]`, `MTU_TARGETS=["youtube","dns"]`.

**Планировщик** `plan_proposals(&PlanContext)` (порядок `QuicPolicy → Mtu → TcpDefaults → Strategy`, id
`prop-<run_id|now_ms>-<n>`):
- `QuicPolicy`: `quic_policy=fake` и серия `youtube` с `p50 > 500 мс` → `SetQuicPolicy{block_udp443}` (Low,
  confirm=false, `before {"quic_policy":"fake"}`).
- `Mtu`: `run.mtu.recommended = Some(m)`, `m ≥ 1280`, `iface_mtu > m` → `SetInterfaceMtu{iface_luid_hash или
  "active", m}` (Medium, confirm=true, `before {"interface_mtu": mt, "iface_luid_hash": …}`).
- `TcpDefaults`: `tcp_autotuninglevel` непустой и ≠ `normal` → `ResetTcpParameter{autotuninglevel, normal}`
  (Medium, confirm=true, `before {"autotuninglevel": v}`); `timestamps`/`rss`/`ecn`/`qos`/`restricted`/`disabled`
  не предлагаются (S5).
- `Strategy`: активная стратегия и `active_score_v2` известны, есть альтернатива с `score_v2 ≥ active·1.10`
  (лучшая, tie-break по id) → `ReapplyStrategy{Some(id), recompose=false}` (Low, confirm=false,
  `before {"strategy_id": active}`). Зарезервированные действия не предлагаются.

**Оценка эффекта** `evaluate_effect(proposal, before, after) -> EffectVerdict` (анти-плацебо §5.3):
- пинг: улучшение = `after ≤ before·0.90` **И** `after ≤ before − 3.0` мс (т.е. ≥ max(10%, 3 мс); допуск 1e-9);
- скорость: `after ≥ before·1.10` И `after ≥ before + 1.0` Мбит/с; качество: `after ≥ before·1.10` И `before + 0.3`;
- контроль (`gateway`/`dns`): взвешенный по `recv` p50 не хуже +5% (пропажа ответов — ухудшение; нет серий — не
  учитывается); нет данных → `confirmed=false` с причиной.
- `SetQuicPolicy` — p50 `youtube` (+контроль); `ReapplyStrategy` — оценка качества (сохранённая/вычисленная);
  `SetInterfaceMtu` — `after.mtu` обязателен: `recommended Some→None` ИЛИ снижение потерь `youtube`/`dns` ≥ 50%
  (при `before>0`), контроль не хуже 5%; `ResetTcpParameter` — агрегированный или `youtube` p50, либо down
  (контроль `gateway`/`dns`, при отсутствии — оценка качества); прочие действия — `confirmed=false`
  («не поддерживается в M6.1»). Summary по-русски с цифрами, `metrics` — ключи `youtube_p50_*`, `control_*`,
  `quality_*`, `mtu_recommended_*`, `target_loss_*`, `ping_p50_*`, `down_*`.
- **State machine** `OptimizeEngine`: `apply(proposal, before_run_id, confirm, backend, now)` —
  `confirm=false` → `ConfirmationRequired`; pending уже есть → `Conflict`; `backend.apply` ошибка → запись
  `RolledBack/RolledBackError` (или `RollbackFailed`) возвращается как Ok(record) (результат отката не
  ErrorCode); успех → `PendingKeep`, `rollback_at = now + 60 с` (QuicPolicy/Strategy) или `120 с` (Mtu/Tcp).
  `validate(record_id, before, after, backend, now)` → confirmed → остаётся `PendingKeep`; иначе
  `backend.rollback` → `RolledBack/RolledBackNoEffect` или `RollbackFailed`. `keep` → `Kept`; `rollback` (вручную)
  → `RolledBack/RolledBackByUser`; `tick(now, backend)` → по дедлайну авто-откат `RolledBack/RolledBackTimeout`;
  `recover_pending`/`recover` → откат `Applying`/`PendingKeep` после рестарта (`RolledBackTimeout`/
  `RollbackFailed`); `restore` — восстановление записи без side effects. `OptimizeActionBackend { apply, rollback }`.
### 11.10 Оптимизатор в daemon: хранилище, IPC, события, CLI (M6.1, T6.1.7b/T6.1.8b)

- **Файлы** `%ProgramData%\Perehod\optimization\`: `history.jsonl` — терминальные `OptimizeRecord` (`Kept |
  RolledBack | RollbackFailed`), ≤ 200 записей / 30 дней (по `finished_at`/`applied_at`), ротация 2 МиБ `.1`/`.2`,
  компактация атомарна, битые строки/дубли id пропускаются; `pending.json` — `{"schema_version":1,"record":…}`
  (текущая `Applying`/`PendingKeep`), атомарно temp+`sync_all`+rename, удаляется при завершении/откате.
- **IPC:** `optimize.plan {run_id?}` → `{proposals:[OptimizeProposal]}` (run по id или последний из `MetricsStore`;
  нет замеров → `NotFound`/`BadRequest`; `PlanContext`: конфиг/активная стратегия/`best_score_v2`, профиль сети,
  `iface_mtu`, текущий `autotuninglevel` из NetGuard-снимка/запроса); `optimize.apply {proposal_id, confirm:true}` →
  `{record: OptimizeRecord, rollback_at?}` (SENSITIVE; `confirm=false` → `BadRequest`; proposal не из текущего
  плана → `NotFound`; pending/валидация/идущий pick → `Conflict`; ошибки самого действия возвращаются в
  `record.state/outcome/error`, не как IPC-ошибка); `optimize.keep {record_id}` → `{record}`;
  `optimize.rollback {record_id}` → `{record}`; `optimize.status {}` → `{record?, pending?}`.
  Событие `optimize.state {record}` через EventBus, тема `SubscribeTopic::Optimize` (`"optimize"`).
- **`get_state.optimization`** (аддитивно, `skip_serializing_if`): `{active_record?, pending?, last_quality?}`
  (`last_quality` из последнего замера `MetricsStore`).
- **Действия/откаты:** `SetQuicPolicy` — `op_set_quic_policy` + persist config + reapply через ReapplyQueue;
  откат — прежняя политика из `before.quic_policy`. `SetInterfaceMtu` — перед изменением пере-снимается
  NetGuard-снимок (`netguard-snapshot.json`), применяется `netsh interface ipv4 set subinterface "<alias>"
  mtu=<m> store=persistent`, проверяется соответствие LUID/активного интерфейса; откат — прежний MTU; при
  `keep` снимок пере-снимается (новый MTU — эталон, не откатывается при остановке). `ResetTcpParameter` — только
  `autotuninglevel=normal` (`netsh interface tcp set global autotuninglevel=…`), откат возвращает
  `before.autotuninglevel` через таймер/pending-recovery (NetGuard restore autotune не расширялся).
  `ReapplyStrategy` — через `pick_job` (`SingleCandidate` для `Some(id)` / `All` для `None`), запись `Applying`,
  фоновый поток ждёт завершения ≤ 30 с → `PendingKeep` + валидация; провал/таймаут → откат на `before.strategy_id`.
- **Валидация:** фоновый `quick`-замер тем же `MetricsBackend` (без событий/слота `metrics_job`, `kind=Quick`,
  note «проверочный замер оптимизации <id>»), сохраняется в `MetricsStore`; `before_run` — из
  `optimize.plan`/`before_run_id`; `after_run` — проверочный; `evaluate_effect` + `engine.validate`; подтверждён →
  `PendingKeep` (`effect_confirmed=true`, `effect_summary`), нет эффекта → `RolledBack/RolledBackNoEffect` +
  откат; ошибка/паника/таймаут замера 45 с → откат `RolledBackError`. На время применения/валидации
  `apply/keep/rollback` → `Conflict`. Таймер: `optimize_tick(now)` (из `tick_once`, `network_tick`, старта) —
  `now ≥ rollback_at` (60 с QUIC/Strategy, 120 с MTU/TCP) → авто-откат `RolledBack/RolledBackTimeout` или
  `RollbackFailed`. Crash recovery в `initialize_startup`: `pending.json` → `engine.recover` (откат
  `Applying`/`PendingKeep`) → история, очистка pending, событие/тост/лог.
- **Отчёт:** `optimization.json` (`{"schema_version":1,"records":[…≤20]}`) включается в zip только при непустой
  истории (redaction применяется).
- **CLI:** `ctl optimize plan [--run <id>] [--json]`, `ctl optimize apply <proposal-id> --yes [--json]` (без
  `--yes` → код 2), `ctl optimize keep <record-id> [--json]`, `ctl optimize rollback <record-id> [--json]`,
  `ctl optimize status [--json]`, `ctl optimize measure --quick|--full` (ранее). Коды выхода: 0 — успех/исход в
  записи, 1 — ошибка, 2 — аргументы/BadRequest, 3 — Conflict/нет связи, 4 — RollbackFailed/ошибка протокола.
## 12. Mobile Phase 0: `crates/mobile-core` и экспорт `perehod-mobile.json` (M8, T8.0.1/T8.0.2)

- **Крейт `perehod-mobile-core`** (`crate-type = ["cdylib","staticlib","rlib"]`, только `perehod-common`/`perehod-core`/serde,
  без Windows-зависимостей; лицензия GPL-3.0 — см. `crates/mobile-core/LICENSE`, `README.md`, `include/perehod_mobile.h`):
  - `build_mobile_config(servers, &MobileOptions) -> Value` — мобильный `sing-box` JSON (шаблон проверен
    `sing-box 1.14.11 check`): `tun` (`172.19.0.1/30`, mtu 1500, `auto_route:true`, `dns_mode:"hijack"`, без
    `interface_name`/`strict_route`/`stack`/`mixed`), `outbounds`: серверы через `outbound_to_json` (`srv-001…`) +
    `selector proxy` + `direct` (без `block`), WireGuard → `endpoints[]`; `dns`: `local` + `https doh-proxy`
    (`dns.google`, `detour:"proxy"`), правила proxy-доменов → `doh-proxy`, `final:"local"`, `reverse_mapping:true`;
    `route`: `default_domain_resolver:"local"` (без `auto_detect_interface`), правила по порядку `sniff` →
    `hijack-dns` → `ip_is_private→direct` → direct-домены → proxy-домены → `TELEGRAM_CIDRS→proxy`, `final:"direct"`.
    `MobileOptions { direct_domains?, proxy_domains?, custom_proxy_domains?, telegram_cidrs?, doh_server?, mtu? }`:
    отсутствующее поле → дефолт (direct: gosuslugi/github/opencode/yandex/yandex.net/steamcommunity; proxy:
    youtube/googlevideo/ytimg/discord/discordapp/discord.gg/twitch/instagram/cdninstagram/fbcdn/telegram.org/t.me),
    явный список (в т.ч. пустой) заменяет дефолт, `custom_proxy_domains` добавляется к proxy; нормализация доменов
    (lowercase, без схемы/пути/порта/`*.`/`www.`, ASCII, ≤253, TLD ≥2; `@`/не-HTTP схемы отбрасываются), лимиты
    200 доменов/200 CIDR; без серверов → ошибка.
  - `parse_subscription_json(input)`: `{"incy_key"}` (decode `incy://crypt1/…`), `{"incy_key","response"}`,
    `{"response":{"url","status","headers","body"}}` (base64/plain/links/JSON/WG, заголовки `profile-title`/
    `subscription-userinfo`), `{"links":[…]}`, `{"singbox_json":…}` → `{"ok":true,"view":…,"servers":[…]}` /
    `{"ok":false,"error":"…"}` (сеть НЕ используется; ошибки без секретов).
  - C ABI: `perehod_mobile_version`, `perehod_mobile_free_string`, `perehod_mobile_redact`,
    `perehod_mobile_decode_incy`, `perehod_mobile_parse_subscription`, `perehod_mobile_build_config` (все под
    `catch_unwind`; NULL/не-UTF-8 → JSON-ошибка; `build_config` при успехе возвращает JSON-конфиг).
  - В `core::subscription`: аддитивная `parse_subscription_response(url, status, headers, body, updated_at) ->
    Result<ImportResult, SubscriptionError>` (разбор заранее скачанного ответа без сети; статусы 404/410/401/403/
    не-2xx, лимит 4 МиБ); `import_links`/`import_singbox_json` стали `pub`.
- **IPC `mobile.export_profile {}`** → `{config_json, filename:"perehod-mobile.json", servers_count,
  proxy_domains_count}`: читает серверы текущей подписки из DPAPI-хранилища (read-only), опции из seed (direct —
  protected-сервисы; proxy — включённые не-protected сервисы с маршрутом ≠ direct + включённые «Мои сайты»),
  собирает конфиг `mobile-core`; `config_json` не логируется, в `Debug` скрыт; метод в `SENSITIVE_METHODS`
  (недоверенный клиент → `Forbidden`). Ошибки: нет подписки/повреждена → `BadRequest` с русским текстом; нет
  proxy-admin → `NotAvailable`.
- **CLI `perehod.exe ctl mobile export [--out <file>] [--force] [--json]`**: по умолчанию пишет
  `perehod-mobile.json` в текущий каталог (атомарно; существующий без `--force` → ошибка, код 2); в stderr
  предупреждение «Файл содержит секреты подписки…»; `--json` — только метаданные `{path, filename, servers_count,
  proxy_domains_count}` (без `config_json`). Файл импортируется как локальный профиль в `sing-box for Android`
  (SFA) и `sing-box MT` (iOS, есть в RU App Store).
## 13. UI: вкладка «Оптимизация» (M6.1, T6.1.9)

- Навигация: 6 разделов — Главная (Статус), **Оптимизация** (`Tab::Optimize`, иконка графика), Сервисы, Telegram,
  Диагностика, Настройки. Адаптив < 900 pt — иконки/tooltip.
- Блоки: hero-сводка (оценка X.X/10, пинг p50 YouTube, скорость down, DNS p50; «Измерить всё» / «Быстрая проверка» /
  «Оптимизировать автоматически» / «Сравнить с прошлым»; прогресс `metrics_job`, ошибка с «Повторить»);
  пинг-таблица (имена целей, RTT avg/p95, джиттер, потери, family/kind, спарклайн 24 бакета Painter + текстовая
  альтернатива; «Проверить снова», «Монитор 60 с» — тики `metrics.run ping samples:1` раз в ~1.3 с, до 40 точек,
  «Стоп»; «Добавить цель» ≤ 10 (host/host:port/https://…); «Трассировка» → таблица хопов); скорость/bufferbloat
  (down/up, idle/loaded, grade, предупреждение о трафике перед запуском, Painter-полосы/шкала); DNS (таблица
  провайдеров, mismatch/spoof, «Проверить DNS», подсказка о будущем DNS-щите); стратегия (активная, score_v2 из
  `pick`, «Улучшить стратегию», «Сравнить кандидатов» по данным `PickProgress`); резерв (подписка/настройки,
  WARP — «позже M6.3», IP-блокировки); рекомендации (карточки `optimize.plan`: риск текстом+цветом, Low — 1 клик,
  Medium/High — модалка с чекбоксом «Понимаю риск», «Проверяем эффект…», «Оставить»/«Вернуть как было (MM:SS)»,
  откат/ошибка RollbackFailed, «Отклонить»; пусто — «Всё в порядке…»); история (30 последних, выбор A/B,
  `metrics.compare` diff-карточка, «Отчёт» → export_report).
- Интеграция: `ipc_client` команды `MetricsGetState/History/Compare/Run`, `OptimizePlan/Apply/Keep/Rollback/Status`,
  события `metrics.progress/result/error`, `optimize.state`, подписка на темы `metrics`/`optimize`;
  `OptimizeUi` в модели; Painter-графики в `widgets/chart.rs`; обновление ≤ 5 Гц в busy/мониторе, графики — только
  последние 40 точек/24 бакета, текстовые альтернативы/AccessKit.
- Ограничения M6.1: монитор 60 с пишет ping-прогоны в историю и меняет `latest` на ping-only (подпись в UI есть);
  timeline скорости не хранится (только итоговые полосы/шкала); «Сравнить кандидатов» показывает данные
  `PickProgress`, а не полный список кандидатов (отдельного IPC нет).
### 11.11 Сценарии (пресеты) — backend (M6.1, T6.1.10a)

- **Seed `assets/seed/scenarios.json`** (`schema_version: 1`, встроенный fallback `common::scenario::seed_scenarios()`,
  загрузка из `seed_dir()/scenarios.json`): `auto` (Авто: auto, youtube/discord, telegram вкл), `games` (Игры:
  discord, telegram выкл), `streaming` (Стриминг: youtube/twitch/spotify), `telegram` (telegram + мост), `work`
  (Работа: openai/anthropic/linkedin), `direct` (Напрямую: off, сервисы пусты, telegram выкл, `is_direct`). Поля
  сценария: `id, name, description, mode, enabled_services, telegram_enabled, quic_policy, is_direct, notes?,
  recommendations?`; валидация: id `[a-z0-9-]+`, сервисы существуют в seed и не protected; direct ⇒ mode off; при
  отсутствии/битом файле — warning + встроенный набор.
- **`config.json`:** аддитивно `scenario` (default `"auto"`) и `previous_scenario` (опционально, для «Вернуть …»
  после «Напрямую»); старые конфиги валидны, `config_version` не менялся.
- **Применение:** `common::scenario::{build_scenario_preview, apply_scenario_to_config,
  scenario_changes_effective_config}` — protected-сервисы никогда не выключаются и их записи не меняются; все
  не-protected сервисы получают `enabled` по пресету, включённые — `route=auto`; `mode`, `telegram.enabled`,
  `quic_policy`, `scenario`/`previous_scenario`. «Напрямую» запоминает текущий сценарий в `previous_scenario`
  (повторный direct сохраняет прежний), любой non-direct очищает `previous`. «Свои сайты», подписка, история сети,
  Telegram secret/порт не меняются. Ручные изменения сервисов живут до следующей смены сценария.
- **IPC:** `scenarios.list {}` → `{scenarios:[ScenarioView], current, previous?}`; `scenarios.preview {id}` →
  `{preview: ScenarioPreview}` (`services_enable/disable`, `mode_change?`, `telegram_enabled_change?`,
  `quic_policy_change?`, `scenario_change?`, `preserved_note`, `notes`, `recommendations`); `scenarios.apply {id}` →
  `{current, previous?, changed, preview}` (`NotFound`/`BadRequest`; не sensitive). `get_state` аддитивно: `scenario`
  (default `"auto"`) и `previous_scenario?`. После apply: persist `config.json`, state/toast; Telegram
  connect/disconnect вне мьютекса ядра (ошибки — warn); при `auto` с активным DPI — reapply/авто-подбор; при
  `direct` — `pick_cancel`, mode off, остановка движка/NetGuard; повторный apply без изменений — `changed=false`.
- **CLI:** `ctl scenario list|preview <id>|apply <id> [--json]`.
## 14. M6.2: компилятор/валидатор v2 и фрагменты (T6.2.1/T6.2.2)

- **`StrategyProfile` v2** (аддитивно; `schema_version: 1` по умолчанию, валидны 1 и 2; старые JSON и golden argv 9 профилей без изменений):
  - `FilterSpec.l3: Option<String>` (`ipv4|ipv6|any`) → `--filter-l3=ipv4|ipv6` (глобальный `--wf-l3` НЕ
    эмитится — no-op в winws2 2.0.0); при компиляции v6-правила ставятся раньше any/ipv4, порядок остальных
    сохраняется.
  - `opts`: `ip_ttl` (IPv4-only, 1..=255), `ip6_ttl` (IPv6-only, 1..=255), `midhost` (pos-маркер/число),
    `tcp_md5` (bool); `pos` принимает маркер `sld` (компилируется как `sld+0`); `ip_id`/`ip_ttl` запрещены при
    `l3=ipv6`, `ip6_ttl` — при `l3=ipv4`.
  - Blob `zero256` → `--lua-init=zero256=string.rep(string.char(0),256)`; шаг `quic_upgrade` →
    `--lua-init=@<engine>\lua\quic-upgrade.lua`.
  - `app_filter: Option<AppFilter { mode: "exclude"|"only", processes: [..], unknown?: "skip"|"bypass" }>`:
    процессы `[A-Za-z0-9._-]{1,64}.exe`, ≤100, без путей/пробелов/`:`, inline
    `--applist=<skip|only>:<lower,sorted>`; exclude — пустой профиль `-skip`, при `unknown=skip` ещё `-unknown
    --filter-app-status=unknown`; only — `-not-listed` (`--filter-applist=only --filter-applist-neg=1`) +
    `-unknown`, рабочие фильтры с `--filter-applist=only`; `only+bypass` отклоняется; преамбулы входят в лимит
    32 фильтров. **Внимание:** на пине winws2 2.0.0 (v1.0.7) applist не поддерживается (S7) — поле есть в
    компиляторе, но seed/рантайм его не используют до отдельного обновления движка (T6.2.7).
- **Фрагменты `assets/seed/fragments/*.json`** (30 файлов): `FragmentDef { schema_version: 2, id, title, description,
  provenance, priority: "high"|"normal"|"low", tags, for_services, filters: [FilterSpec], notes? }`,
  `deny_unknown_fields` (`raw_args` запрещён). Валидация: уникальные id, лимиты, теги, provenance, проверка
  `core::dpi` (без ipset/protected/raw_args). Загрузчик `core::fragments`: `seed_fragments()` (встроенные),
  `load_fragments_dir(dir, ctx)`, `validate_fragment`, `fragment_to_profile`, `FragmentError`.
  Состав: 9 seed-профилей разложены по правилам (youtube-7, general-tls-9, quic-general-4, discord-voice-2,
  discord-media-4) + курируемые S6 low (`youtube-alt14-multidisorder`, `youtube-faketls-auto-alt4`,
  `googlevideo-alt13`, `youtube-hostfakesplit-alt13-midhost`, `general-tls-ozon-tcp-md5`, `quic-general-rutube-upgrade`).