# M6-спайки (краткие): S3/S8 — офлайн `rustls` + DoH; S4 — speedtest/bufferbloat; мини-спайки

- **Дата/время:** 31.12.2026, ~15:45–18:10 (местное время, UTC+2). **Автор:** субагент-исследователь (спайки M6).
- **Среда:** Windows 11 x64, сеть владельца; служба `perehod-daemon` работает, активна DPI-стратегия `general-mixed` (не трогали).
  Системный DNS — шлюз `192.168.0.1`; IPv6 сломан (`ping -6` и `curl -6` — 100% потерь/таймаут); RTT до `1.1.1.1` ~27–34 мс.
- **Инструменты:** `cargo/rustc 1.100.1`; `curl 8.23.0 (Windows) libcurl/8.23.0 Schannel zlib/1.3.2 WinIDN WinLDAP`,
  фичи: `alt-svc AsynchDNS HSTS HTTPS-proxy IDN IPv6 Kerberos Largefile libz SPNEGO SSL SSPI threadsafe Unicode UnixSockets`
  (**нет HTTP/2, HTTP/3, Brotli**); PowerShell 5.1.
- **Условия:** сетевые запросы — с `--noproxy '*'`; секретов нет; локальные IP скрыты. В репозитории создан только этот файл.
- **Временные артефакты (вне репо, переиспользуемы):** `%LOCALAPPDATA%\Temp\perehod-diag\m6-spikes\`
  - `doh-spike\` — cargo-проект DoH-клиента на `rustls` (`src\main.rs`: DNS wire encode/parse, TLS, HTTP/1.1 keep-alive);
    выводы: `doh-run2.txt`, `doh-run3-100.txt`;
  - `curl-doh.ps1` (POST `application/dns-message` к 3 DoH-эндпоинтам + заголовки), `curl-doh-bench.ps1`
    (бенч `--doh-url`, `%{json}`), `curl-json-sample.json`, `q.bin` (DNS-запрос wire-format);
  - `bufferbloat.ps1` (idle/loaded/after RTT + curl 10 МБ), `minispike.ps1` + `minispike-out.txt` (ping/tracert/PMTU);
  - `reqwest-spike\` (негативный тест офлайн-сборки), `up2500k.bin` (2,5 МБ нулей для `__up`).

---

## 1. S3 + S8 — офлайн-сборка `rustls` и DoH-клиент

### 1.1 Офлайн-кэш cargo и сборка

В кэше (`%USERPROFILE%\.cargo\registry\{cache,src}`, 681 `.crate`): `rustls 0.23.49`, `webpki-roots 1.0.12` и `0.26.11`
(шим к 1.0), `rustls-pki-types 1.16.0`, `rustls-webpki 0.103.17`, `ring 0.17.14`, `untrusted 0.9.0`, `zeroize 1.9.2`,
`subtle 2.6.1`, `once_cell 1.21.4`, `cfg-if 1.0.5`, `getrandom 0.2.17`, `cc 1.16.0`, `shlex 2.0.1`, `find-msvc-tools 0.1.18`,
`libc 0.2.192`, `windows-sys 0.52.0`. `aws-lc-rs` в кэше **нет** → `default-features = false` обязателен.

Минимальный `Cargo.toml` (проверен в `m6-spikes\doh-spike`):

```toml
rustls = { version = "=0.23.49", default-features = false, features = ["ring", "std", "tls12"] }
webpki-roots = "=1.0.12"
```

- `cargo build --offline` (dev, с нуля): **успех**, `Finished dev profile ... in 17.28s`, exit 0, сеть не использовалась.
  `cargo build --offline --release`: ~1,3 с инкрементально. `cargo tree --offline`: 27 пакетов (26 внешних + бинарь).
- В `Cargo.lock` репозитория уже есть `ring 0.17.14`, `untrusted 0.9.0`, `zeroize 1.9.2` (и `cc`, `once_cell`, `cfg-if`, `getrandom`,
  `shlex`, `find-msvc-tools`); **новых внешних пакетов относительно lock репозитория — 5**: `rustls 0.23.49`,
  `rustls-pki-types 1.16.0`, `rustls-webpki 0.103.17`, `subtle 2.6.1`, `webpki-roots 1.0.12`.
- **`reqwest 0.13.5` офлайн не собирается**: с features `["rustls","http2","json"]` →
  `error: no matching package named 'h2' found`; с `["rustls"]` → `error: no matching package named 'hyper-rustls' found`.
  В кэше отсутствуют: `h2`, `hyper`, `hyper-util`, `http-body`, `http-body-util`, `tower`, `tower-service`, `tokio-macros`,
  `hickory-proto`, `hickory-resolver`, `rcgen`. Вывод: `reqwest`/`hyper`/`hickory` офлайн недоступны, не тратить время.

### 1.2 DoH-клиент на `rustls` (прототип `doh-spike`)

Метод: `TcpStream::connect_timeout(ip:443)` → `rustls::ClientConnection` с SNI (`ServerName`) и `RootCertStore` из
`webpki_roots::TLS_SERVER_ROOTS` → HTTP/1.1 `POST /dns-query` (`Content-Type`/`Accept: application/dns-message`,
`Connection: keep-alive`) с DNS wire-запросом (ID, RD, QDCOUNT=1, QNAME, QTYPE, QCLASS), разбор ответа (ID, RCODE,
ANCOUNT, A/AAAA). Эндпоинты: `dns.google`→`8.8.8.8`, `cloudflare-dns.com`→`1.1.1.1`, `dns.quad9.net`→`9.9.9.9`.

**Валидность ответов (все HTTP 200, ID эхо):**

| Проверка | `dns.google` (8.8.8.8) | `cloudflare-dns.com` (1.1.1.1) | Системный DNS |
|---|---|---|---|
| `A www.youtube.com` | 8 адресов `142.251.150–157.4` | тот же набор из 8 | тот же набор из 8 |
| `AAAA www.youtube.com` | 8 адресов `2001:4860:482x:400::` | тот же набор из 8 | тот же набор из 8 |
| `A example.com` | `8.47.69.5`, `8.6.112.5` (GeoDNS) | `172.66.147.243`, `104.20.23.154` (GeoDNS) | `8.47.69.1` |
| `nonexistent.invalid` | RCODE=3 (NXDOMAIN), ANCOUNT=0 | RCODE=3, ANCOUNT=0 | — |

**Тайминги (мс; cold = 12 новых TCP+TLS+HTTP на запрос; keep-alive = 20/100 запросов в одном TLS-соединении):**

| Эндпоинт | Прогон | cold p50 (min–max) | p50 TCP / TLS / HTTP | keep-alive p50 | keep-alive p95 / max |
|---|---|---|---|---|---|
| `dns.google` 8.8.8.8 | 1 | 117,5 (104,2–124,0) | 37,0 / 42,0 / 37,7 | 39,19 (n=20) | 40,98 / 56,13 |
| | 2 | 115,2 (101,8–137,2) | 37,0 / 41,0 / 37,3 | 39,40 (n=20) | 40,61 / 41,18 |
| | 3 | 118,8 (103,2–129,1) | 38,0 / 43,0 / 37,9 | **34,36 (n=100)**, mean 34,50 | 35,74 / 36,56 |
| `cloudflare-dns.com` 1.1.1.1 | 1 | 99,7 (91,3–119,8) | 31,0 / 35,0 / 31,7 | 36,27 (n=20) | 55,24 / 55,31 |
| | 2 | 104,8 (92,1–124,9) | 31,0 / 37,0 / 35,5 | 44,26 (n=20) | 122,83 / 160,77 |
| | 3 | 110,1 (90,0–121,7) | 31,0 / 36,0 / 41,4 | 43,60 (n=100), mean 71,02 | **263,24 / 357,80** |
| `dns.quad9.net` 9.9.9.9 | 1–3 | 0/12 OK — **HTTP 505** | TCP/TLS ок (~29/60) | — (соединение рвётся) | — |

- **Quad9 по HTTP/1.1 не работает**: на POST отвечает `505 HTTP Version Not Supported` (и наш клиент, и `curl.exe`,
  у которого нет HTTP/2) → без `h2` Quad9 исключаем. `dns.google` и `cloudflare-dns.com` — рабочие.
- Cold p50 **100–119 мс ≤ 150 мс** (цель S3 выполнена): ~3 RTT (TCP+TLS+HTTP). Keep-alive по сети **34–44 мс**
  (RTT до edge 31–38 мс + 3–8 мс), т.е. цель «≤30 мс» для сетевого запроса не достигается — она достигается только
  для ответа из локального кэша DNS-щита (<1 мс by design). У Cloudflare на длинном keep-alive редкие хвосты
  263–358 мс; у Google p95 35,7 мс — **основной `dns.google`, резерв `cloudflare-dns.com`**.
- В спайке при ошибке Quad9 был panic на пустом веке таймингов — исправлено в спайке; в продукте ошибки/пустые ответы
  обрабатывать без паник. Утечек не замечено.

### 1.3 `curl.exe --doh-url` и `curl -w` (`%{json}`)

- `--doh-url` в сборке 8.23.0 **работает** (Schannel, HTTP/1.1). DoH POST к `dns.google`/`cloudflare-dns.com` через
  `curl.exe --doh-url …` и напрямую POST `application/dns-message` — HTTP 200, ответ 161 байт; Quad9 — 505.
- `%{json}` поддерживается: **69 полей** одним JSON-объектом. Ключевые: `time_namelookup`, `time_connect`,
  `time_appconnect`, `time_pretransfer`, `time_starttransfer`, `time_total`, `time_posttransfer`, `time_redirect`,
  `http_code`/`response_code`, `http_version`, `remote_ip`, `remote_port`, `local_ip`, `size_download`, `size_upload`,
  `speed_download`, `speed_upload`, `size_header`, `size_request`, `num_connects`, `num_headers`, `num_redirects`,
  `url_effective`, `scheme`, `exitcode`, `errormsg`, `curl_version` (+ `url.*`/`urle.*` с точками в именах).
  Пример (`curl.exe -sS --noproxy '*' --max-time 10 --doh-url https://dns.google/dns-query -o NUL -w '%{json}' https://example.com/`):
  `"time_namelookup":0.370705, "time_connect":0.414659, "time_appconnect":0.472083, "time_starttransfer":0.528469,
  "time_total":0.528531, "http_code":200, "http_version":"1.1", "remote_ip":"8.6.112.5", "size_download":577,
  "speed_download":1091, "num_connects":1, "exitcode":0, "errormsg":""`. Поля `%{exitcode}` и `%{errormsg}` работают
  и как обычные `-w`-подстановки. Время — секунды с 6 знаками, `speed_download` — байт/с.
- **p50 `time_namelookup` (n=5, цель `https://example.com/`, `--noproxy '*'`):**

| Резолвер | p50 namelookup | Комментарий |
|---|---|---|
| системный DNS (без DoH) | **0,013 с** | кэш ОС; 20 запросов: 0,184 с/вызов (вкл. TLS+HTTP) |
| `--doh-url https://8.8.8.8/dns-query` (IP в URL) | **0,133 с** | сертификат Google валиден для IP 8.8.8.8; 20 вызовов: 0,295 с/вызов |
| `--doh-url https://1.1.1.1/dns-query` (IP в URL) | 0,151 с | сертификат Cloudflare валиден для 1.1.1.1 |
| `--doh-url https://dns.google/dns-query` | 0,360 с | + bootstrap-резолв/TLS до DoH-хоста; 20 вызовов: 0,54 с/вызов |
| `--doh-url https://cloudflare-dns.com/dns-query` | 0,361 с | то же |
| `--doh-url https://dns.quad9.net/dns-query` | fail (~0,31 с) | `exit=6 Could not resolve host` (HTTP 505) |
| недоступный DoH `https://192.0.2.1/dns-query` | fail | `exit=28`, `errormsg="Resolving timed out after 8013 ms"` |

- Каждый вызов `curl.exe` — новый процесс и новое DoH-разрешение: **+120–190 мс** к system DNS при DoH по IP
  и **+345–350 мс** при DoH по имени. Ошибки: `nonexistent.invalid` → `exit=6`, `nl=0`, `total=0.034`,
  `errormsg="Could not resolve host: nonexistent.invalid"`.
- **Happy Eyeballs на сломанном IPv6:** `curl https://example.com/` без `-4`: `conn=0.263 с`, `total=0.371 с`;
  с `-4`: `conn=0.059 с`, `total=0.153 с`; с `-6`: таймаут 4 с (`conn=0`, `exit=28`). Т.е. dual-stack curl платит
  **~0,2 с** ожидания IPv6 до перехода на IPv4 (это же завышало `time_connect` у `speed.cloudflare.com`/`example.com`).
- Выигрыш нативного DoH vs curl (100 запросов, оценка по замерам): keep-alive `dns.google` 100 запросов ≈ **3,4–4,0 с**
  (p50 34–39 мс) vs 100 процессов curl: `--doh-url` по IP ≈ **30 с**, по имени ≈ **54 с** (20 вызовов 5,9 с / 10,8 с);
  системный DNS без DoH ≈ 18 с. Нативный клиент быстрее в 7–12 раз и даёт keep-alive/тайминги этапов.

### 1.4 Вердикт S3 / S8 и рекомендации

- **S3: Go** (офлайн-сборка проходит, ответы валидны, cold p50 100–119 мс ≤ 150 мс; keep-alive 34–44 мс — RTT-граница;
  кэш DNS-щита <1 мс). Условие: **разрешение владельца на 2 крейта** (`rustls 0.23.49` + `webpki-roots 1.0.12`;
  +5 записей в `Cargo.lock`) — вопрос §11.4 видения. Quad9 не использовать (HTTP 505).
- **S8: Go с ограничениями**: нативный DoH — на `rustls` + `webpki-roots` с ручным HTTP/1.1 (без `reqwest`/`hyper`/`hickory` —
  офлайн невозможны). Для HTTP-проб T6.0.3 нативный стек не обязателен — достаточно `curl -w`.
- **T6.0.3 (парсинг `curl -w`):** использовать `%{json}` + `-4` (иначе +200–300 мс на сломанном IPv6), `--noproxy '*'`,
  `-sS`, `--max-time`, `--connect-timeout`, `-o NUL`; для IPv6-диагностики отдельный вызов `-6` с таймаутом 3–5 с.
  Классификация по этапам: `exit=6`/`nl≈total & connect=0` → DNS; `connect>0 & appconnect=0 & st≈total` (exit 28/35/56) →
  TCP ок, TLS блок/обрыв (SNI/RST); `appconnect>0 & http_code=000 & st≈total` → TLS ок, HTTP-зависание (throttle);
  `http_code` 403/5xx/капча → WAF/блок-страница; `time_connect−nl` ≈ TCP RTT, `time_appconnect−connect` ≈ TLS,
  `time_starttransfer−appconnect` ≈ TTFB+1 RTT. Учесть: `http_code=000` при ошибке, `time_appconnect=0` без TLS,
  exit 60 = ошибка сертификата Schannel, `remote_ip` пуст при DNS-ошибке, HTTP/2 в этом curl нет.
- **T6.1.5 / T6.2.5 (DoH):** `Cargo.toml` — см. §1.1; `ClientConfig::builder()` с `ring`-провайдером (или
  `rustls::crypto::ring::default_provider().install_default()`), `RootCertStore` из `TLS_SERVER_ROOTS`, SNI `ServerName`,
  таймауты connect 4 с / read-write 5 с, `set_nodelay(true)`, разбор `Content-Length` (иметь fallback на новое
  соединение при неожиданном ответе), переподключение при ошибке/EOF, лимит размера ответа, ID/RCODE/ANCOUNT-валидация.
  Для DNS-бенчмарка M6.1 до готовности нативного клиента — curl-фолбэк:
  `curl.exe -4 -sS --noproxy '*' --max-time 8 --doh-url https://8.8.8.8/dns-query -o NUL -w '%{time_namelookup} %{http_code} %{exitcode}' https://example.com/`
  (или прямой POST `application/dns-message` к `https://dns.google/dns-query`/`https://cloudflare-dns.com/dns-query`);
  в UI пометить «ориентировочно», т.к. это разрешение+HTTP процесса, а не чистый DNS RTT; DoH по IP-URL быстрее
  hostname-URL на ~220 мс; при недоступном DoH — `exit=28` «Resolving timed out».

---

## 2. S4 — speedtest и bufferbloat через curl

### 2.1 Доступность кандидатов (активный DPI `general-mixed`, `--noproxy '*'`, `--max-time 15`)

| Кандидат | Результат | Вывод |
|---|---|---|
| `https://speed.cloudflare.com/__down?bytes=10000000` | **HTTP 200**, 10 000 000 Б, 1,43–2,04 с | основной download |
| `https://speed.cloudflare.com/__up` (POST 2,5 МБ) | **HTTP 200**, 1,72 с, 1,45 МБ/с | основной upload |
| `https://speed.cloudflare.com/meta` | **HTTP 403**, тело `{}` (2 Б) | не использовать (даже с UA) |
| `__down?bytes=` не из «белого списка»: `11000000`, `12500000` | **HTTP 403**, тело `0` | использовать только проверенные размеры: 10 000 000 (также 1 000 000, 20 000 000 — 200) |
| `Range` на Cloudflare `__down` | **игнорируется**: 200 и полный размер | не ограничивать трафик через `-r` |
| `https://cachefly.cachefly.net/10mb.test` (`-r 0-4999999`) | **HTTP 206**, 5 000 000 Б, 0,58 с | **fallback download** |
| `https://proof.ovh.net/files/{1,10}Mb.dat` | таймаут 8 с (`exit=28`) | недоступен |
| `https://ash-speed.hetzner.com/10MB.bin`, `https://speed.hetzner.de/10MB.bin` | `exit=56` (TLS-обрыв Schannel), DNS-несуществующий | не годятся |
| `https://ipv4.download.thinkbroadband.com/10MB.zip`, `https://download.thinkbroadband.com/10MB.zip` | cert mismatch (`exit=60`) / HTTP 403 | не годятся |
| `https://speedtest.tele2.net/10MB.zip` | таймаут 3 с | недоступен |

Примечание: эндпоинты скорости не входят в hostlist DPI, поэтому идут «напрямую» при активной службе; контрольный
`example.com`/`www.google.com` через DPI отвечают 200 (а `https://www.youtube.com/` в момент спайка дал таймаут TLS —
похоже на особенность текущей `general-mixed`, для S4 не использовался).

### 2.2 Скорость (один поток, `curl.exe -sS --noproxy '*' --max-time 15 -o NUL -w ...`)

| Тест | Прогон | HTTP | total, с | TTFB, с | Байт | `speed_download` (по total) | Мбит/с (по total) | Мбит/с (steady: без TTFB) |
|---|---|---|---|---|---|---|---|---|
| CF down 10 МБ | 1 | 200 | 1,43 | 0,386 | 10 000 000 | 7,00 МБ/с | 56,0 | 76,7 |
| CF down 10 МБ | 2 | 200 | 2,04 | 0,501 | 10 000 000 | 4,90 МБ/с | 39,2 | 51,9 |
| CF down 10 МБ | 3 | 200 | 1,86 | 0,676 | 10 000 000 | 5,39 МБ/с | 43,1 | 68,2 |
| CF down 10 МБ | 4 (bufferbloat) | 200 | 1,44 | 0,368 | 10 000 000 | 6,92 МБ/с | 55,4 | 74,1 |
| CF up 2,5 МБ (`__up`, POST) | 1 | 200 | 1,72 | 0,349 | 2 500 000 | 1,45 МБ/с | 11,6 | 14,7 |
| Cachefly 5 МБ (Range 0–4 999 999) | 1 | 206 | 0,584 | 0,114 | 5 000 000 | 8,56 МБ/с | 68,5 | 85,1 |
| Cachefly 5 МБ | 2 | 206 | 0,577 | 0,099 | 5 000 000 | 8,66 МБ/с | 69,3 | 83,7 |

- Cloudflare down (n=4): 39–56 Мбит/с по total, p50 43,1 (mean 46,1, CV ~19%); steady 52–77 Мбит/с.
  Cachefly (n=2): 68,5–69,3 Мбит/с по total (CV ~1%), steady 84–85 Мбит/с, TTFB ~0,10 с.
  Cloudflare стабильно **на ~30–40% ниже** Cachefly (другой CDN/маршрут; connect у CF 0,25–0,35 с против 0,04–0,06 с
  у Cachefly — частично Happy Eyeballs IPv6, частично маршрут). Корреляция ≥85% «c эталоном» на 3 повторах
  не подтверждена: 2 повтора дают лишь согласованность тренда, но систематическое смещение; цифры Cloudflare — «ориентировочно».
- Время: 3×10 МБ ≈ 5,3–6,2 с, 2,5 МБ up ≈ 1,7 с; полный цикл 2×down + 2×up + пинги ≈ 6–8 с (укладывается в 8–12 с);
  на медленной сети ограничивать `--max-time` и брать `size_download/time` (частичный результат).

### 2.3 Bufferbloat (ICMP до `1.1.1.1`, .NET `Ping` каждые ~100–120 мс, фоном `__down?bytes=10000000`)

| Фаза | n | lost | min | p50 | p95 | max | jitter (mean abs diff) |
|---|---|---|---|---|---|---|---|
| idle до нагрузки | 10 | 0 | 27 | **27** | 28 | 28 | 0,11 |
| под нагрузкой (1,67 с, скачано 10 МБ за 1,44 с, 6,92 МБ/с) | 7 (+1 timeout) | 1 | 27 | **28** | 30 | 30 | 0,50 |
| idle после | 10 | 0 | 27 | 28 | 31 | 31 | 0,44 |

- **Δ p50 (loaded − idle) = +1 мс → grade A** по шкале §5.3 (`A ≤ +30`, `B ≤ +60`, `C ≤ +100`, `D ≤ +200`, `E ≤ +400`,
  `F > +400`). Буферблоат на сети владельца практически отсутствует (канал 40–56 Мбит/с, запас есть).
- Формула для UI/`core::metrics`: `delta_ms = p50(loaded) − median(p50(idle_before), p50(idle_after))`,
  grade по порогам §5.3; `jitter_ms = mean(|rtt_i − rtt_{i−1}|)` по успешным подряд; `loss_pct` как в §5.3.
  Минимум 5–8 успешных замеров под нагрузкой (при 10 МБ их 7–12 при интервале 100 мс; для >10 замеров нужен
  20 МБ-чанк или 2×10 МБ подряд — но это +10–20 МБ трафика). Idle-база плавает между запусками (27–34 мс) — мерить
  idle непосредственно до и после. Воспроизводимость ±20% одним прогоном не проверить (нужны 2–3 прогона).
- `speed.cloudflare.com/meta` (geo/colo/IP) вернул 403 — в UI его не использовать.

### 2.4 Вердикт S4 и рекомендации для T6.1.3

- **S4: Go с ограничениями.** Cloudflare `__down`/`__up` работают через активный DPI, стабильны по доступности,
  укладываются в 8–12 с; но абсолютная скорость ниже Cachefly на 30–40%, разброс 39–56 Мбит/с, `meta` и произвольные
  `bytes` — 403; альтернативы почти все недоступны (работает только Cachefly Range). В UI — подпись «ориентировочно,
  зависит от сервера и маршрута», хранить имя эндпоинта.
- **Seed-эндпоинты (без секретов):**
  - primary down: `https://speed.cloudflare.com/__down?bytes=10000000` (ровно 10 000 000; `-o NUL`, `--max-time 15`);
  - primary up: `https://speed.cloudflare.com/__up` (POST `Content-Type: application/octet-stream`, 2 500 000 байт);
  - fallback down: `https://cachefly.cachefly.net/10mb.test` с `-r 0-4999999` (5 МБ, 206; только download);
  - fallback up: нет (показывать `N/A`/«не измерено»).
- **Формулы:** `down_mbps = size_download*8 / max(0.001, time_total − time_starttransfer) / 1e6`, если
  `time_total − time_starttransfer ≥ 0.3 с` (иначе `speed_download*8/1e6`); `up_mbps = size_upload*8 / max(0.001, time_total − time_starttransfer) / 1e6`;
  для устойчивости — медиана 2 прогонов (2×10 МБ down ≈ 3–4 с, 2×2,5 МБ up ≈ 3,4 с) или 1 прогон в quick-режиме;
  `bufferbloat_delta_ms` и grade — см. §2.3; `quality` — формула §5.3; порог эффекта — `≥10% и ≥1 Мбит/с` (§5.3).
- **Фактический трафик спайка:** ~130 МБ (перерасход против бюджета 40–60 МБ): ~66 МБ — непреднамеренный зонд
  допустимых значений `bytes` (Cloudflare `__down` игнорирует `Range`, поэтому `bytes=20000000` и `bytes=50000000`
  с `--max-time 5` скачали 20 МБ и 45,7 МБ). Вывод для T6.1.3: **не использовать `Range` для ограничения трафика
  Cloudflare и не перебирать `bytes` в продукте**; для урезания трафика — только выбор меньшего разрешённого размера
  (1 000 000) или fallback Cachefly с Range.

---

## 3. Мини-спайки (ping/tracert/PMTU)

| Вопрос | Результат |
|---|---|
| Формат `ping` (Windows, вывод в консоль) | Локализованный (CP866): `Ответ от 1.1.1.1: число байт=32 время=27мс TTL=59`, `время<1мс`, `Пакетов: отправлено = …, получено = …, потеряно = …`; при `chcp 65001` — английский: `Reply from 1.1.1.1: bytes=32 time=29ms TTL=59`, `Packets: Sent = 3, Received = 3, Lost = 0 (0% loss)`. Надёжный парсинг RTT: `[=<](\d+)\s*(ms|мс)`, `<1мс` → 0/0,5 мс; потери — по числу reply-строк или по строке статистики. |
| Коды возврата `ping` | 0 — есть хотя бы один ответ; 1 — 0 ответов (`192.0.2.1 -n 2 -w 500`: 1,91 с, exit=1, `Request timed out.`). |
| Интервал `ping.exe` | 1 с (10 пингов = 9,13 с); для 150–250 мс нужен `IcmpSendEcho2`/WinAPI (в службе уже есть `IpHelper`) или .NET `Ping`, не `ping.exe`. |
| `ping -6` | `ping -6 -n 2 -w 1500 2606:4700:4700::1111` → 100% потерь (`Request timed out.`), exit=1; `curl -6 --max-time 4` → exit 28, `conn=0`. IPv6 в сети владельца сломан. |
| `Test-Connection` (PS 5.1) | WMI `Win32_PingStatus`; 3 пинга = 2,21 с (накладные ~0,2 с + 1 с интервал); поля `ResponseTime=28,28,28`, `StatusCode=0`; свойства `.Latency`/`.Status` в PS 5.1 **пустые** (есть только в PS7) — не использовать. |
| `tracert -d -h 8 -w 1000 -4 1.1.1.1` | 8 хопов, **12,44 с**, exit 0; формат: `№  <1 ms  2 ms  <1 ms  IP`, таймаут-хоп `* * *  Request timed out.`; хоп 2 — `* * *`; локализован (при CP866 «Трассировка маршрута…»). Время ≈ hops × 3 × w; для бюджета 15 с — `-h 12 -w 700` или нативный ICMP с TTL (лучше). |
| `ping -f -l <size>` без админа (PMTU) | **Работает**: `-f -l 1472` (1472+28=1500) → ответ, 1464/1452/1400/1280 → ответ, `-f -l 1500` → `Packet needs to be fragmented but DF set`, exit=1. PMTU до `1.1.1.1` = 1500. Бинарный поиск 1280…1500 по exit/наличию reply без прав админа возможен; для целей без ICMP — fallback TCP-проба. |

---

## 4. Сводка вердиктов

| Спайк | Вердикт | Ключевые основания |
|---|---|---|
| **S3** (офлайн `rustls` + DoH) | **Go** (нужно разрешение владельца на 2 крейта) | `cargo build --offline` ок (17,3 с, +5 пакетов в lock); DoH-ответы валидны; cold p50 100–119 мс ≤ 150; keep-alive 34–44 мс (RTT-граница; кэш <1 мс); Quad9 — 505 по HTTP/1.1 |
| **S8** (нативный стек vs curl) | **Go с ограничениями** | `rustls`+`webpki-roots` офлайн работают; `reqwest`/`hyper`/`hickory` офлайн — No-Go (нет `h2`/`hyper-rustls`/…); `curl -w %{json}` и `--doh-url` работают, но +120–350 мс на вызов и нет keep-alive; нативный DoH в 7–12× быстрее на 100 запросах |
| **S4** (speedtest/bufferbloat) | **Go с ограничениями** | Cloudflare `__down`/`__up` работают через DPI, 39–56 Мбит/с (p50 43,1), 1,4–2,0 с на 10 МБ; ниже Cachefly (68–69) на 30–40%; bufferbloat +1 мс → grade A; `meta` 403; произвольные `bytes` 403; fallback — Cachefly Range; трафик спайка ~130 МБ (перерасход из-за зонда `bytes`) |

**Что переиспользовать в задачах:** `doh-spike\src\main.rs` — DNS wire encode/parse + rustls HTTP/1.1 keep-alive для
T6.2.5/T6.1.5; `curl-doh-bench.ps1` и `curl-json-sample.json` — поля `%{json}` и сценарии `--doh-url` для T6.0.3/T6.1.5;
`bufferbloat.ps1` — методика idle/loaded/after и формула grade для T6.1.3; `minispike-out.txt` — эталонные форматы
`ping`/`tracert`/`Test-Connection` для парсеров.
