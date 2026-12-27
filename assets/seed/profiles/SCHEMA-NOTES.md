# Seed-профили `StrategyProfile` (M1)

Источник: распакованный релиз Flowseal **zapret-discord-youtube 2.0.0** (`winws2.exe` + Lua),
`general*.bat` → JSON. Списки и blob-имена сверены с архивом (`lists/`, `lua/blobs.lua`, `bin/`).

| Файл | Исходный `.bat` |
|---|---|
| `general.json` | `general.bat` |
| `general-alt.json` | `general (ALT).bat` |
| `general-fake-tls-auto.json` | `general (FAKE TLS AUTO).bat` |
| `general-fake-tls-auto-alt.json` | `general (FAKE TLS AUTO ALT).bat` |
| `general-simple-fake.json` | `general (SIMPLE FAKE).bat` |
| `general-simple-fake-alt.json` | `general (SIMPLE FAKE ALT).bat` |
| `general-alt2.json` | `general (ALT2).bat` |
| `general-alt3.json` | `general (ALT3).bat` |

## Что выброшено из пресетов

- IP-профили (`IP Quic`, `IP TLS`), `GameFilter TCP/UDP` — широкий `ipset-all.txt`, `out-range`, `payload=all`.
- YouTube WS (`Googlevideo`, `%YoutubeWSProfile%`, `%YoutubeWSOptions%`, `--wf-tcp-empty`, `--ipcache-hostname`,
  `wssize-*`).
- Шаблоны `--template=i/h` и `--import=i/h` — развёрнуты в явные поля; `--ipset`/`--ipset-exclude` не выводятся.
- `list-general-user.txt` / `list-exclude-user.txt` — в архиве 2.0.0 их нет (создаются `service.bat`), не включены.

## Принятые соглашения

- `capture.tcp_out` / `capture.udp_out` — производное объединение `filters[].ports`, в той же нотации
  (`число | [lo, hi]`), чтобы диапазоны `19294-19344` и `50000-50100` не терялись. Компилятор может считать
  union сам из `filters[].ports` и/или валидировать совпадение с `capture`.
- `hostlist_exclude: ["lists/list-exclude.txt"]` добавлен к каждому hostlist/hostlist-domains-фильтру
  (в т.ч. к `Youtube` и `Discord Media`, где в bat не было `--import=h`). `protected-exclude.txt` компилятор
  добавляет сам — в JSON его нет.
- `hostlist_domains` — массив доменов (`["discord.media"]` → `--hostlist-domains=discord.media`).
- `payload` задан на уровне фильтра (первая фаза). Если в bat payload меняется по ходу профиля
  (обычно `tls_client_hello` → `http_req`), у шагов второй фазы указан `payload`-override; он повторён на каждом
  шаге фазы, чтобы не зависеть от того, трактует ли компилятор override как «до следующего переопределения».
- `desync[].opts`: числа — JSON-числа (включая отрицательные `tcp_seq=-10000`, `tcp_ack=-66000`, `tcp_ts=-600000`);
  списки (`pos`) — JSON-массивы; флаги (`nofake4`, `tcp_ts_up`) — `true`; порядок ключей = порядок в bat.
- `out_range`/`in_range` отсутствуют: в оставшихся hostlist/L7-профилях 2.0.0 их нет. `payload=all` не используется.

## Особенности для компилятора

- **Глобальный blob `zero4:0x00000000`.** В bat он задан до профилей (`--blob=zero4:0x00000000`). Его используют:
  - `general-fake-tls-auto.json`: `fake.blob=zero4` (Discord Media, Youtube, Domain TLS) и `udplen.pattern=zero4`
    (Domain Quic);
  - `general-fake-tls-auto-alt.json`: `fake.blob=zero4` (Youtube).
  В JSON отдельного поля нет: если в `opts` встречается `zero4` (`blob` или `pattern`), компилятор должен
  добавить `--blob=zero4:0x00000000` в глобальный префикс (до `--lua-init`/профилей). Иначе эти шаги не выразить.
- **`fake_default_tls`** — встроенный blob `winws2.exe` (не из `blobs.lua`); разрешён схемой наряду с именами из
  `blobs.lua`.
- **`tls_mod`** содержит `sni=www.google.com` / `sni=ya.ru` (внутренний `=`): валидатор значений `opts` должен
  допускать `=` внутри значения `tls_mod`, иначе шаги `fake` с `tls_mod` не пройдут regex из §5.1.
- `general (FAKE TLS AUTO ALT4).bat` не включён: требует `--lua-init=quic-upgrade.lua` и шаг `quic_upgrade`,
  а фиксированный список `lua-init` в §5.2 его не содержит.
