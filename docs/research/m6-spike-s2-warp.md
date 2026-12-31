# S2 — Cloudflare WARP в сети владельца: `usque` (MASQUE) и WireGuard-вариант

- **Дата/время:** 31.12.2026, ~18:03–18:22 (местное время, UTC+2). **Автор:** субагент-исследователь (спайк S2 из `M6_VISION.md` §9).
- **Среда:** Windows 11 x64; сеть владельца (одна сеть — **ограничение**); служба `perehod-daemon` **работает**, активна
  DPI-стратегия `general-mixed` (`winws` PID 3888) + Telegram-мост; службу не останавливали/не перезапускали, настройки
  сети/системы не меняли. `curl 8.23.0` (Windows, Schannel; без HTTP/2/3), PowerShell 5.1.
- **Условия:** секреты (ключи/токены/ID/свои IP) в отчёт и чат не выводились; ключи остались только в temp. В репозитории
  создан только этот файл. Все временные артефакты — в `%LOCALAPPDATA%\Temp\perehod-diag\m6-spikes\s2-warp\` (см. §8).
- **Ограничения метода:** проверена **1 сеть** (у владельца); стабильность 6,5 мин (S2-критерий ≥10 мин, задание 5–8 мин);
  без отключения DPI (нельзя трогать службу) и без других сетей; WARP+ не проверялся; IPv6 отдельно не тестировался
  (в прошлом спайке v6 в сети не работал); GitHub API отдавал `403 rate limit exceeded` (общий IP, 60/ч) — версии/ассеты
  брали со страниц релизов и `checksums.txt`.

---

## 1. Версии, файлы, SHA-256, лицензии

| Компонент | Версия / дата | Файл (размер, B) | SHA-256 | Лицензия |
|---|---|---|---|---|
| **usque** (Diniboy1123) | **v5.0.0** (rel. 13.12.2026; commit `671805cc9fd54748ace710c886d556fb33bd0`, build 2026-12-13T20:51:44Z; `usque version` → v5.0.0) | `usque_5.0.0_windows_amd64.zip` (5 430 433) → `usque.exe` (13 523 456), `README.md`, `LICENSE.md` | zip: `0d0f9d9083386a3e73922839d9ade8bcdd1347d12534a5b944e1850865484dd3` = digest GitHub/`checksums.txt`; exe: `e4e2dad55da5527b40a726d7baa22684ceb389f25ad25a1987052b04703e59ff` | **MIT** (`LICENSE.md`, © 2025 Diniboy1123) |
| **wgcf** (ViRb3) — запасной WG | **v2.3.1** (последний релиз на 31.12.2026) | `wgcf_2.3.1_windows_amd64.exe` (15 426 560), `wgcf-profile.conf` (353), `wgcf-account.toml` (209) | exe: `e222fd9443d7cb3264d825a3e86967797fc9c938507c5d93e3cc21e4aed11dcc` = digest GitHub | **MIT** (© 2020 ViRb3) |
| **sing-box** (SagerNet) — только для WG-теста | 1.14.11 (уже установлен в `C:\ProgramData\Perehod\engines\sing-box\1.14.11\`, запуск только elevated, в репо не копировали) | `sing-box.exe` | не перепроверяли (см. `docs/THIRD_PARTY.md`) | GPL-3.0 + clause |

Дополнительно: `curl.exe --help` / `usque.exe <cmd> --help` использованы для точного синтаксиса; README предупреждает, что
Windows-сборка автором не тестировалась, а «native tunnel» в Windows не поддерживается (нам он не нужен — только прокси-режимы).

## 2. Регистрация и режимы `usque`

**Регистрация (успех):**
```powershell
usque.exe -c <temp>\usque-config.json register --accept-tos -n perehod-s2
# exit 0, ~2.1 s, лог: "Successful registration. Saving config..." → usque-config.json (710 B)
```
Конфиг создан в temp (10 полей: `private_key`, `endpoint_v4/v6`, `endpoint_h2_v4/v6`, `endpoint_pub_key`, `id`,
`access_token`, `ipv4`, `ipv6`); лицензия/ключ не запрашивались (бесплатный WARP). Значения не выводились.

**Проверенные режимы** (все — с `-c <temp>\usque-config.json`, bind только `127.0.0.1`, порты 18081–18088; процессы жили,
окон не показывали — `Start-Process -WindowStyle Hidden`):

| Режим | Команда (флаги) | Транспорт до CF | Результат |
|---|---|---|---|
| `l4-socks` | `l4-socks -b 127.0.0.1 -p 18081` | QUIC/HTTP/3, UDP 443 → `162.159.198.2:443`; TLS 1.3, `X25519MLKEM768` | работает; `trace`: `warp=on`, `colo=AMS` |
| `socks` (полный стек TCP+UDP) | `socks -b 127.0.0.1 -p 18082` | QUIC/HTTP/3 UDP 443; `X25519MLKEM768` | работает; `trace`: `warp=on`, `colo=ARN` |
| `http-proxy` (CONNECT) | `http-proxy -b 127.0.0.1 -p 18083` | QUIC/HTTP/3 UDP 443 | работает; `trace`: `warp=on`, `colo=ARN` |
| `l4-http-proxy` | `l4-http-proxy -b 127.0.0.1 -p 18086` | QUIC/HTTP/3 UDP 443 | работает; `trace`: `warp=on`, `colo=AMS` |
| `socks --http2` (TCP-fallback) | `socks --http2 -l --system-dns -b 127.0.0.1 -p 18084` | HTTP/2 over TCP+TLS 443 → `162.159.198.2:443`; `X25519MLKEM768` | работает с оговорками (см. ниже); `trace`: `warp=on`, `colo=AMS` |
| `http-proxy --http2` | `http-proxy --http2 -l --system-dns -b 127.0.0.1 -p 18085` | HTTP/2 TCP 443 | работает; `trace`: `warp=on`, `colo=AMS` |

Наблюдения:
- **Старт туннеля ленивый**: после запуска процесс слушает порт, но туннель поднимается на первом запросе (`Tunnel idle...
  Detected outbound activity... Reconnecting...`). Первый запрос: `l4-socks` ~1.0 с, `socks` ~5.2 с, `http-proxy` ~8.6 с,
  `--http2` ~3.3 с (включая повтор). Для `WarpRuntime` нужен прогрев/контрольная проба после старта.
- **`--http2` и DNS:** с DNS через туннель (по умолчанию) первый запуск завис на 20 с, в логе ICMP-ошибки для DNS-пакетов
  к `9.9.9.9`/`149.112.112.112`, процесс затем завершился. С `-l --system-dns` (резолв имён системным DNS) режим
  заработал. При первом подключении был один отказ pinning: `x509: ... remote endpoint has a different public key than
  what we trust in config.json`, через ~1 с повтор успешен (то же было у `http-proxy --http2`). Вывод: HTTP/2-фолбэк
  рабочий, но для интеграции запускать с `-l --system-dns` (или передавать IP) и с ретраем.
- В полном `socks`/`http-proxy` DNS по умолчанию идёт **внутрь туннеля** на Quad9; в логах периодически ICMP-ошибки для
  UDP/53 к `9.9.9.9`/`149.112.112.112`, что совпадает с редкими ~5-секундными задержками (см. §4–5). В `l4-socks`
  имена резолвятся локально (`-l` по умолчанию true, `-d 9.9.9.9`) — таких задержек нет.
- SNI по умолчанию — `consumer-masque.cloudflareclient.com` (QUIC/TLS); флаг `-s` позволяет сменить SNI (README), не тестировали.

## 3. Сервисы: напрямую (активный DPI) vs через WARP

`curl.exe -sS -m 10..15 -o NUL -w '%{http_code} %{time_total}'`; через прокси — `--socks5-hostname 127.0.0.1:<port>`
(для `--http2` — `--socks5`, локальный резолв), `-x http://127.0.0.1:<port>` для http-proxy. Время — первый запрос
после старта (включает установление туннеля/соединения); тела не выводились.

| URL | Напрямую (DPI `general-mixed`) | `l4-socks` (QUIC) | `socks` (QUIC) | `socks --http2` (TCP) |
|---|---|---|---|---|
| `cloudflare.com/cdn-cgi/trace` | **200** 0.35 с (`warp=off`, `colo=ARN`) | **200** 1.02 с → далее ~0.27 с, `warp=on`, `colo=AMS` | **200** 5.18 с → далее ~0.18 с, `warp=on`, `colo=ARN` | **200** 3.27 с → далее ~0.23 с, `warp=on`, `colo=AMS` |
| `www.youtube.com/` | **timeout 10 с** (000) | **200** 1.23 с (924 674 B) | **200** 0.58 с | **200** 0.79 с |
| `www.google.com/` | **200** 0.46 с | **200** 0.43 с | — | **200** 0.47 с |
| `discord.com/api/v9/gateway` | **200** 0.18 с | **200** 0.28 с (JSON, 35 B) | **200** 0.19 с | **200** 0.26 с |
| `cdn.discordapp.com/` | **403** 0.26 с (TLS ок) | **403** 0.27 с | — | **403** 0.25 с |
| `www.instagram.com/` | **timeout 10 с** (000; connect 0.000 — IP-блок) | **200** 0.80 с (403 335 B HTML) | **200** 0.70 с | **200** 1.26 с |
| `www.facebook.com/` | **timeout 10 с** (000; TCP ok, TLS timeout) | **200** 1.45 с (441 494 B) | — | **200** 1.36 с |
| `telegram.org/` | **timeout 10 с** (000; connect 0.000 — IP-блок) | **200** 0.64 с | **200** 0.38 с | **200** 0.39 с |

Итог: через WARP **все** проверенные сервисы отвечают ожидаемыми кодами, включая IP-блокированные в сети владельца
Instagram/Facebook (157.240.x) и Telegram.org, а также YouTube (напрямую при активном DPI — таймаут). `cdn.discordapp.com`
ожидаемо 403 (TLS проходит).

## 4. Скорость и задержка

Скорость: `https://speed.cloudflare.com/__down?bytes=10000000` (10 МБ), `curl -m 30 -w time_total/speed_download`.

| Режим | Прогоны 10 МБ (с → Мбит/с) | CPU `usque` за 10 МБ | RTT `trace` (p50 / p95 / max) |
|---|---|---|---|
| **напрямую** (DPI) | 1.70 с → **46.2 Мбит/с** (1 прогон) | — | (не замеряли серией) |
| **`l4-socks`** (QUIC) | 6.87 → **11.6**; 4.98 → **16.1**; 5.58 → **14.2**; 6.21 → **12.8** | 0.30–0.83 с | 10 запр. (hostname): p50 **266–270 мс** (min 263, max 277), без выбросов; `--socks5` (IP) p50 241 мс; стабильность (26): **p50 273 / p95 295 / max 309 мс** |
| **`socks`** (QUIC, полный стек) | 1.36 → **57.5**; 1.49 → **52.9** | 0.80–1.22 с | 10 запр. (hostname): p50 **188 мс** (min 178, max 5176 — холодный старт); `--socks5` (IP) p50 134 мс; стабильность (26): **p50 185 / p95 5079 / max 5188 мс** (4 выброса >1 с) |
| **`socks --http2`** (TCP) | 2.33 с → **33.9** (1 прогон) | 0.53 с | 10 запр.: p50 **233 мс** (min 226, max 257) |
| **`socks -l --system-dns`** (QUIC) | (не мерили) | — | 10 запр. trace: 1157 мс первый, далее **120–124 мс**; YouTube 5 запр.: 6.6 / 7.3 / 7.2 / 4.7 / 0.5 с |

Выводы: скорость WARP на этой сети — **11–16 Мбит/с (`l4-socks`), 53–58 Мбит/с (`socks` QUIC), 34 Мбит/с (`--http2`)**;
все ≥ 5 Мбит/с, `socks`/`--http2` ≥ 15. Полный `socks` в 3–4 раза быстрее `l4-socks` на этой сети (несмотря на совет README),
но заметно дороже по CPU (0.8–1.2 CPU-с на 10 МБ ≈ 60–90% одного ядра на 50+ Мбит/с) и имеет редкие 3–5-с паузы.
Задержка в установившемся режиме: `socks` ~120–190 мс, `--http2` ~233 мс, `l4-socks` ~240–275 мс (разница в значительной
степени — локальный/туннельный DNS при `--socks5-hostname`). Напрямую замер RTT до целевых доменов не проводился
(для IP-блокированных целей сравнение неприменимо — они недоступны).

## 5. Стабильность (6,5 мин, 26 сэмплов каждые ~15 с, 18:09:41–18:16:12)

Метод: параллельно `trace` + `youtube` через `socks` (18082) и `trace` через `l4-socks` (18081); `-m 12..15`,
`--socks5-hostname`; результат в `stability.csv`.

| Поток | Успешно | Mean | p50 | p95 | max | Выбросы >1 с |
|---|---|---|---|---|---|---|
| `socks` → `trace` (`warp=on`, 200) | **26/26 (100%)** | 786 мс | 185 мс | 5079 мс | 5188 мс | 4: 2.6 / 5.2 / 5.1 / 3.0 с |
| `socks` → `www.youtube.com/` (200) | **26/26 (100%)** | 1616 мс | 603 мс | 5613 мс | 5657 мс | 6: 5.6 / 5.6 / 5.7 / 5.5 / 1.6 / 5.4 с |
| `l4-socks` → `trace` (`warp=on`, 200) | **26/26 (100%)** | 275 мс | 273 мс | 295 мс | 309 мс | 0 |

- **Обрывов/перезапусков нет**: PID процессов не менялись (`socks` 18892, `l4-socks` 4544), `HasExited=False`, в
  `stability_curl_errors.log` пусто, все ответы 200, `warp=on` во всех 26 `trace`. В логах — только редкие ICMP-ошибки
  DNS-пакетов (см. §2), без переподключений туннеля.
- **CPU/RAM (Get-Process):** `socks` — WS 21.6→23.2 МБ (Private ~54–55 МБ), потоки 17→18, CPU 3.76 с за 391 с
  (~1% одного ядра в простое/на 1 запрос/15 с); `l4-socks` — WS 21.0→21.8 МБ, потоки 16→18, CPU 0.30 с за 391 с (~0.1%).
  `--http2` (разово): WS 23.1 МБ, потоки 17. Во время скачивания 10 МБ: 0.8–1.2 CPU-с (`socks`), 0.3–0.6 (`l4-socks`), 0.53 (`--http2`).
- Выбросы 3–5 с в полном `socks` — вероятно, таймауты DNS/повторные попытки внутри userspace-стека (совпадают с ICMP
  для 9.9.9.9 в логе); `l4-socks` с локальным DNS стабилен, но медленнее по throughput. Для `WarpRuntime`: считать
  p95, а не только среднее; ретраить контрольную пробу; не считать одиночный 5-с ответ признаком падения.

## 6. WireGuard-вариант (wgcf + sing-box 1.14.11) — не проходит

- `wgcf --config <temp>\wg\wgcf-account.toml register --accept-tos -n perehod-s2-wg` → exit 0 (~1 с), аккаунт создан;
  `wgcf --config ... generate --profile <temp>\wg\wgcf-profile.conf` → exit 0; профиль: `Endpoint = engage.cloudflareclient.com:2408`
  (резолв → `162.159.192.1`), `MTU 1280`, IPv4/IPv6 адреса WARP, `AllowedIPs = 0.0.0.0/0, ::/0`. Ключи не печатались.
- Временный конфиг `wg\singbox-wg.json`: inbound `socks` `127.0.0.1:18087`, endpoint `type=wireguard`, `tag=warp-wg`
  (поля из профиля, `mtu=1280`, `persistent_keepalive_interval=25`), `route.final=warp-wg`. `sing-box check` → exit 0.
  `sing-box.exe` запускали **elevated** (`Start-Process powershell -Verb RunAs`), т.к. каталог `ProgramData\Perehod\engines`
  недоступен обычному пользователю; из репо бинарь не копировали. Процесс стартовал (WS 36.6 МБ, 16 потоков), SOCKS слушал.
- `curl --socks5 127.0.0.1:18087 .../cdn-cgi/trace` → **timeout 15/25 с**; в debug-логе sing-box:
  `endpoint/wireguard[warp-wg]: ... handshake did not complete after 5 seconds, retrying (try 2/3)` — handshake так и не
  завершился. Вывод: **WireGuard WARP (UDP 2408) в текущей сети не работает** (блокируется DPI/провайдером), тогда как
  MASQUE (QUIC UDP 443 и HTTP/2 TCP 443) работает. Проверяли только дефолтный endpoint/порт 2408; альтернативные
  порты (500/1701/4500) и обфускацию не тестировали.

## 7. Совместимость с активным DPI

- Все тесты выполнены **при работающей службе и активном `winws`** (PID 3888, `general-mixed`); службу не трогали,
  системные адаптеры/TUN/маршруты не меняли. `perehod-daemon` остался `Running`, `winws` жив, Telegram-мост не затронут.
- WARP-подключения к `162.159.198.2:443` (QUIC UDP 443 и HTTP/2 TCP 443, SNI `consumer-masque.cloudflareclient.com`)
  **проходили при активном DPI** без конфликтов; `--http2` показал один кратковременный сбой pinning с успешным ретраем.
- Конфликт с hostlist не наблюдался, но и не проверялся при выключенном DPI (нельзя останавливать службу) — ограничение.
- WG (UDP 2408) не прошёл при активном DPI; причина (ISP или `winws`) не разделялась.

## 8. Очистка и временные файлы

- Все запущенные нами процессы остановлены по PID: `usque` (412, 4544, 5196, 16388, 17928, 18208, 18892), elevated
  `sing-box` (18596 — через elevated `Stop-Process -Id ... -Force`). Порт 18080–18090 не слушается; `usque`/`sing-box`
  в процессах отсутствуют; служба `perehod-daemon` — `Running`, `winws` — жив.
- В `%LOCALAPPDATA%\Temp\perehod-diag\m6-spikes\s2-warp\` осталось:
  - `usque_5.0.0_windows_amd64.zip`, `checksums.txt`, `usque-bin\` (`usque.exe`, `README.md`, `LICENSE.md`);
  - **`usque-config.json`** — конфиг WARP с секретами (`private_key`, `access_token`, `id`), в репозиторий не попадал;
  - `wgcf_2.3.1_windows_amd64.exe`, `wg\` — **`wgcf-account.toml`, `wgcf-profile.conf`, `singbox-wg.json`** (секреты WG),
    `launch-singbox.ps1`, `kill-singbox.ps1`, логи sing-box;
  - логи `*.log`, `stability.csv`, `stability.ps1`, `trace_*.txt` (в trace-файлах есть IP выхода WARP — в отчёте/чате их нет),
    `body_tmp.bin`, HTML-страницы релизов и скрипты замеров.
  Приватные файлы в temp не удаляли (для воспроизводимости); при необходимости удалить `usque-config.json` и `wg\wgcf-*`.
- В git ничего не коммитили; изменён только новый файл `docs/research/m6-spike-s2-warp.md`.

## 9. Вердикт и рекомендации

**Вердикт для сети владельца: Go с ограничениями.**
WARP через `usque` **проходит** при активном DPI, работает по QUIC/UDP 443 и по HTTP/2/TCP 443, даёт доступ к
IP-блокированным сервисам (Instagram/Facebook/Telegram.org) и YouTube, скорость 12–58 Мбит/с (в зависимости от режима),
стабильность 26/26 (100%) за 6,5 мин без обрывов/перезапусков, память ~22–25 МБ WS, CPU в простое ~0.1–1% ядра.
Ограничения: проверена **только 1 сеть** и 6,5 мин (<10 мин из S2), не проверены WARP+ / IPv6 / выключенный DPI;
WG-вариант (wgcf + sing-box, UDP 2408) в этой сети **не работает**. По критерию S2 (≥10 мин на сети владельца и ≥2 из 3
сетей) финальный Go — только после проверки ещё 1–2 сетей и согласия владельца (ToS Cloudflare).

**Рекомендация по интеграции (если решение Go после доп. проверок и согласия владельца):**
- **Основной кандидат — `usque` MASQUE** как внешний pinned-бинарь (`engines::warp` / `WarpRuntime`), а не sing-box WG:
  - пин в `assets/seed/engines.json`: `warp-usque` v5.0.0, `usque_5.0.0_windows_amd64.zip` (5 430 433 B) SHA-256
    `0d0f9d9083386a3e73922839d9ade8bcdd1347d12534a5b944e1850865484dd3` (или `usque.exe` 13 523 456 B
    `e4e2dad55da5527b40a726d7baa22684ceb389f25ad25a1987052b04703e59ff`), лицензия MIT, entry `usque.exe`;
  - режим: **`socks` (QUIC)** для скорости/полноты (TCP+UDP) либо **`l4-socks`** для минимального CPU и стабильной
    задержки (12–16 Мбит/с); как fallback при блокировке UDP 443 — **`socks --http2 -l --system-dns`** (TCP 443, ~34 Мбит/с),
    с ретраем первого подключения (единичный pinning-сбой); `l4-http-proxy`/`http-proxy` — при необходимости HTTP-прокси;
  - запуск: `-c <run>\warp\warp.json` (ACL SYSTEM+Admins, удалять при stop), `-b 127.0.0.1 -p <port>`, `CREATE_NO_WINDOW`
    + Job Object (SYSTEM, без UI), stdout/stderr в файл с redaction; **секреты** (`private_key`, `access_token`, `id`,
    `license`) — только DPAPI `warp` + временный конфиг, в логи/UI/аргументы не попадают;
  - `WarpRuntime`: состояния `Registering/Starting/Running/Degraded/Failed`; после старта — **прогрев/контрольная проба**
    (`trace`, ждать `warp=on`, первый запрос может занять 1–9 с); watchdog с учётом p95-выбросов 3–5 с (ретраи, не
    мгновенный рестарт), backoff 1/2/5/10/30 с; при 3 неудачах за 5 мин — `Failed` и откат WARP-маршрутов на Direct/подписку;
  - `build_config`: `SingboxOptions.extra_outbounds` + SOCKS-outbound на `127.0.0.1:<port>` (`warp-socks`) и
    `primary_outbound_tag`/маршрутизация только для IP-блокируемых доменов; DNS-трафик через sing-box/систему, а не
    через туннельный DNS `usque` (чтобы не ловить 5-с таймауты); при использовании `l4-socks` учитывать локальный резолв.
- **WG-вариант** (wgcf + sing-box WG endpoint) оставить как альтернативу на сетях, где UDP 2408 открыт, но не как
  основной путь: в текущей сети handshake не проходит; к тому же регистрация wgcf требует отдельного аккаунта/ключа.

**Риски:** блокировка/замедление Cloudflare/QUIC/SNI `consumer-masque.cloudflareclient.com` у других провайдеров
(есть `--http2` и `-s` для смены SNI, но не гарантия); ToS Cloudflare и неофициальный клиент (не аффилирован с Cloudflare,
не для анонимности/злоупотреблений); хранение ключей WARP (DPAPI + ACL, удаление временного конфига); GPL-3.0 у
sing-box (уже используется) и MIT у usque; зависимость от единственного провайдера (Cloudflare) — WARP только резерв,
не замена DPI/подписке; Windows-сборка `usque` автором не тестировалась (наша проверка — первая на этой машине).

**Что проверить на других сетях (для финального S2 Go/No-Go):**
1. 1–2 другие сети/провайдера (включая мобильную/другой Wi-Fi): `trace` (`warp=on`), YouTube, Instagram/Facebook,
   Telegram; UDP 443 и HTTP/2 TCP 443; стабильность ≥10 мин.
2. Блокировка UDP 443 (тогда `--http2 -l --system-dns`), блокировка SNI `consumer-masque...` (`-s`), другие endpoint IP.
3. Поведение при выключенном DPI/другом профиле `winws2` (нет ли конфликта hostlist), IPv6, WARP+ (если владелец захочет),
   альтернативные WG-порты (500/1701/4500) при необходимости; замер CPU/RAM на длительном прогоне и под нагрузкой.
4. Юридическая/продуктовая проверка: согласие владельца на WARP/ToS, текст согласия и отказ от анонимности в UI.
