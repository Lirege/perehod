# Spike C: tg-ws-proxy (Flowseal) — Telegram-мост

Дата исследования: 27.12.2026. Источники: GitHub API/raw для `Flowseal/tg-ws-proxy`, тег **v1.12.0**
(commit `3fc8b9ee984fc36f52d59b2323735dc8d681864d`, 23.11.2026). Бинарь не скачивался и не запускался
(ограничение спайка); всё, что помечено «по коду», проверено чтением исходников v1.12.0, а не прогоном.

## 1. Что это и как работает

`tg-ws-proxy` — локальный MTProto-прокси для Telegram Desktop (Python, MIT). Он принимает подключения
Telegram Desktop по MTProto на `127.0.0.1:1443` и переупаковывает тот же зашифрованный поток в WebSocket
поверх TLS к дата-центрам Telegram. Своих серверов у проекта нет; сторонние серверы — только резервные
маршруты (Cloudflare-домены автора / свой Cloudflare Worker / прямой TCP до DC).

Схема (по коду `proxy/tg_ws_proxy.py`, `proxy/pool.py`, `proxy/bridge.py`):

```
Telegram Desktop → MTProto-прокси 127.0.0.1:1443 (secret из конфига)
   → DC определяется из obfuscation-init пакета (dc + признак media)
   → WS-over-TLS :443 на IP из dc_ip с SNI/Host kws<dc>.web.telegram.org (media: kws<dc>-1...), path /apiws
   → если пул WS недоступен / ошибка: CF Worker (если задан) → CF-прокси-домены → прямой TCP :443 до DC
```

Детали по коду v1.12.0:

- Пул WS: `pool_size` (по умолч. 4) готовых WS-соединений на DC (обычные и media), время жизни
  соединения 120 с. Прямой WS идёт на `dc_ip` (по умолчанию `2:149.154.167.220`, `4:149.154.167.220`),
  HTTPS-сертификат проверяется по SNI `kwsN.web.telegram.org` (`certifi`). Есть режим «fronting»:
  тот же IP с SNI `sprinthost.ru` (используется, если обычное подключение не удалось).
- Резервные маршруты (`do_fallback`): `cf_worker` (если настроены worker-домены) → `cf` (Cloudflare-прокси:
  WS `kws<dc>.<cf-домен>/apiws`, а для media при включённом H2 — HTTP/2 POST `https://kws<dc>.<cf-домен>/api`)
  → `tcp` (прямое TCP-соединение :443 до DC из встроенной таблицы `DC_DEFAULT_IPS`).
- Список CF-доменов: 20 зашифрованных в коде доменов (декодируются в `*.co.uk`) + обновление из
  `https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt` раз в час
  (до 10 с таймаут, применяется, если валидных доменов ≥ 3). Это **mutable-ветка main**, не тег релиза.
  Пользовательские `--cfproxy-domain` отключают автообновление (в tray — `cfproxy_user_domain_enabled`).
- «Официальные» WS-эндпоинты: `kws{1..5,203}.web.telegram.org` (для media ещё `kwsN-1.web.telegram.org`),
  path `/apiws`; прямые IP DC: `149.154.175.50`, `149.154.167.51`, `149.154.175.100`, `149.154.167.91`,
  `149.154.171.5`, `91.105.192.100` (порт 443).

## 2. Релиз и установка

- Репозиторий: `https://github.com/Flowseal/tg-ws-proxy` (создан 04.03.2026, default branch `main`,
  последний push 13.12.2026; язык — Python; лицензия **MIT**, `Copyright (c) 2026 Flowseal`).
- Последний релиз: **v1.12.0** от **23.11.2026 09:29 UTC**, `immutable: true`, prerelease=false.
  Тег указывает на commit `3fc8b9ee984fc36f52d59b2323735dc8d681864d` («Version bump»).
  `immutable: true` и поле `digest` в API — признак того, что GitHub зафиксировал ассеты релиза.
- Артефакт для Perehod (Windows 10/11 x64): **`TgWsProxy_windows.exe`** — один самодостаточный
  PyInstaller one-file exe (GUI, без консоли), Python и зависимости внутри; **Python на машине не нужен**.

| Ассет | Платформа | Размер, байт | SHA-256 (digest из GitHub API) |
|---|---|---:|---|
| **TgWsProxy_windows.exe** | **Windows 10+ x64 — целевой** | **21 843 941** | `859575ced24c65fadfa189bef8c75611f3f0a149633e553320434625fa84d67a` |
| TgWsProxy_windows_7_64bit.exe | Windows 7 x64 (функционально идентичен, запасной при ложных срабатываниях AV) | 17 833 293 | `da923b8834e51304cdf70d4bd34da6f6ffad0ed8dfab500c9b3489b42bc55b4a` |
| TgWsProxy_windows_7_32bit.exe | Windows 7 x32 | 15 115 668 | `8b48206b9276e0ad1611300a05de09c034bd1c8be81f8408b8bef3b50e48bf38` |
| TgWsProxy_windows_arm64.exe | Windows 10+ ARM64 | 21 566 568 | `45f9641694572463f4d399e8080b31b9a0f6c2e5927a8cc54eef4eeae2cb8101` |
| TgWsProxy_macos_universal.dmg | macOS | 36 082 089 | `566c470e6eafef5c7d37dfb7d2829863c4e1666f00b888f248b619e793be334d` |
| TgWsProxy_linux_amd64 | Linux x64 | 57 387 040 | `abbd37b12cf0acadeacc893a2d5b2612545b6aa4637863f2008c8503dda29e87` |
| TgWsProxy_linux_amd64.deb | Debian/Ubuntu | 56 568 022 | `2d340a155c710f3c39df7583ed88922e070bb9d4c4b362d4e3fd89b5f9b2f6dd` |
| TgWsProxy_linux_amd64.rpm | RHEL/Fedora | 56 830 232 | `700ba7761c6b34459675059398d49b9d0a99467bb7debdc8f385f599f82fc2dd` |

URL загрузки целевого ассета:
`https://github.com/Flowseal/tg-ws-proxy/releases/download/v1.12.0/TgWsProxy_windows.exe`

Хэши взяты из поля `digest` (`sha256:...`) GitHub Releases API; **локально не перепроверялись**, т.к.
скачивать exe запрещено условиями спайка. При добавлении в `assets/seed/feed.json` хэш всё равно
считать/сверять на этапе загрузки (и один раз сверить вручную при первом наполнении feed).

Сборка и подпись (по `.github/workflows/build.yml`):

- Windows-сборки: PyInstaller (`packaging/windows.spec`, вход `windows.py`, `console=False`, onefile),
  Rich PE header намеренно вырезается (обход ложных срабатываний AV).
- В workflow есть шаг подписи **SignPath** (`sign_windows`, по умолчанию `true` для release-запуска),
  в релиз кладётся каталог `signed`, если подпись включена. Подписан ли фактически `v1.12.0` и кем —
  без скачивания файла не проверено; это пункт ручной проверки.
- README прямо предупреждает о ложных срабатываниях антивирусов («из-за упаковщика») и предлагает
  Win7-сборку как запасную. Упаковщик/PyInstaller onefile — главный источник AV-рисков.
- Зеркало из release notes: `https://sourceforge.net/projects/tg-ws-proxy.mirror/files/` (не пиннится).

Зависимости:

- Для готового exe — **никаких** (Python 3.11, PyInstaller 6, `cryptography`, `httpx[http2]`+`h2`,
  `certifi`, `psutil`, `Pillow`, `customtkinter`, `pystray`, `pyperclip` внутри).
- Для запуска из исходников (`pip install -e .`): Python ≥ 3.8 + зависимости из `pyproject.toml`;
  консольная точка входа `tg-ws-proxy` (`proxy/tg_ws_proxy.py:main`) и tray-точки
  `tg-ws-proxy-tray-win/macos/linux`. Для Perehod этот путь не подходит (NFR: без Python).

## 3. Запуск и аргументы

### 3.1 Что именно запускается на Windows

`TgWsProxy_windows.exe` — **tray-приложение** (PyInstaller-обёртка вокруг `windows.py:main`), не CLI:

- **CLI-аргументы (`--port`, `--secret`, `--host`, `--log-file` и т.д.) exe НЕ поддерживает** — они
  есть только у консольной Python-точки входа `tg-ws-proxy`. В `windows.py` / `utils/tray_common.py`
  из `sys.argv` читается только флаг **`--portable`**.
- Конфигурация — только через `config.json` в каталоге данных приложения.
- Один экземпляр: мьютекс `Local\TgWsProxy_SingleInstance` + lock-файл `<APP_DIR>\<pid>.lock`
  (содержит `create_time` процесса). Повторный запуск показывает MessageBox «уже запущено»
  (`_show_info`) и завершается — **без записи в лог**.
- При старте поток «cleanup-old» через 3 с удаляет рядом с exe `TgWsProxy_oldtgws.exe` (остаток
  самообновления).
- `run_tray()`: `load_config()` → `bootstrap()` (сохраняет config, **удаляет старый `proxy.log`**,
  настраивает логирование, пишет `TG WS Proxy версия <ver> starting`, `Config: {...}` — **включая secret**)
  → `start_proxy()` (поток asyncio, поднимает слушатель) → `check_update_async()` → `_show_first_run()`
  (модальное окно, если нет маркера `.first_run_done_mtproto`; ждёт нажатия кнопки без таймаута) →
  `check_ipv6_warning()` (MessageBox, если есть IPv6 и нет маркера `.ipv6_warned`) → иконка в трее.

### 3.2 Каталог данных (portable-режим — то, что нужно Perehod)

`APP_DIR` определяется при импорте `utils/tray_common.py`:

1. Если рядом с exe есть папка **`TgWsProxy_data`** — используется она (portable-режим; при пустой
   папке туда копируются файлы из `%APPDATA%\TgWsProxy`, логи не копируются).
2. Если в `sys.argv` есть `--portable` — папка создаётся и используется.
3. Иначе — `%APPDATA%\TgWsProxy` (у SYSTEM-службы это
   `C:\Windows\System32\config\systemprofile\AppData\Roaming\TgWsProxy`).

Файлы в `APP_DIR`:

| Файл | Назначение |
|---|---|
| `config.json` | вся конфигурация, включая `secret` |
| `proxy.log` | лог; при старте удаляется, затем RotatingFileHandler (`log_max_mb`, по умолч. 5 МБ, 1 бэкап `proxy.log.1`) |
| `.first_run_done_mtproto` | маркер, что окно первого запуска показано |
| `.ipv6_warned` | маркер, что предупреждение об IPv6 показано |
| `<pid>.lock` | lock одноэкземплярности; «протухший» lock от мёртвого PID удаляется при следующем старте |

Portable-режим даёт предсказуемые пути: `...\engines\tg-ws-proxy\1.12.0\TgWsProxy_data\{config.json, proxy.log}`.

### 3.3 config.json (tray, v1.12.0)

Значения по умолчанию (`utils/default_config.py` + `TrayConfig.md`):

```json
{
  "host": "127.0.0.1",
  "port": 1443,
  "secret": "<32 hex, генерируется os.urandom(16).hex() при первом запуске>",
  "dc_ip": ["2:149.154.167.220", "4:149.154.167.220"],
  "verbose": false,
  "check_updates": true,
  "log_max_mb": 5,
  "buf_kb": 256,
  "pool_size": 4,
  "cfproxy": true,
  "h2": true,
  "cfproxy_user_domain_enabled": false,
  "cfproxy_user_domain": [],
  "cfproxy_worker_enabled": false,
  "cfproxy_worker_domain": [],
  "force_test_dc": false,
  "no_secure": false,
  "appearance": "auto",
  "language": "ru",
  "autostart": false
}
```

Важные нюансы:

- `load_config()` дополняет отсутствующие ключи значениями по умолчанию и `bootstrap()` сразу
  перезаписывает `config.json`.
- `secret` — ровно 32 hex-символа (16 байт). Невалидный secret приводит к падению потока прокси
  (`bytes.fromhex` в `_run`), без понятного диалога.
- `dc_ip` — список `"DC:IPv4"`; невалидный список → `apply_proxy_config()` возвращает false и
  показывает MessageBox об ошибке, прокси не стартует.
- **Fake TLS (`ee`-секрет) через tray недоступен**: ключа `fake_tls_domain` в tray-конфиге нет,
  `apply_proxy_config()` его не задаёт, `tg_proxy_url()` всегда формирует `dd`-ссылку. `--fake-tls-domain`
  есть только в консольном CLI.
- `check_updates: true` (по умолчанию) — при старте через 1.5 с запрос к GitHub API
  `releases/latest`; при наличии новой версии — диалог с предложением скачать и **самообновить exe**
  (скачивание ассета, проверка SHA-256 из `digest`, замена exe, бэкап `TgWsProxy_oldtgws.exe`,
  перезапуск с `DETACHED_PROCESS`). Для Perehod: `check_updates: false` (обновлениями управляет feed).
- `autostart` в `config.json` сам по себе при старте не применяется (реальный автозапуск —
  запись в `HKCU\...\Run` только при сохранении настроек в GUI). Автозапуск не включаем.
- `language` влияет только на GUI/тексты; `appearance` — тема.

### 3.4 Консольный CLI (только для справки / исходников / Docker)

`python -m proxy.tg_ws_proxy` (или `tg-ws-proxy` после `pip install -e .`), argparse:

| Аргумент | По умолч. | Смысл |
|---|---|---|
| `--host` | `127.0.0.1` | адрес прослушивания |
| `--port` | `1443` | порт MTProto-прокси |
| `--secret` | random 32 hex | секрет MTProto-прокси (проверяется: 32 hex) |
| `--dc-ip DC:IP` | `2:149.154.167.220`, `4:149.154.167.220` | целевой IP для DC (повторяемый); `--dc-ip` без значения — отключить прямые подключения |
| `--pool-size` | `4` | размер пула WS на DC (0 — отключить прямой WS) |
| `--buf-kb` | `256` | размер буфера сокета |
| `--cfproxy-domain` | — | свой CF-домен (повторяемый; отключает автообновление списка) |
| `--cfproxy-worker-domain` | — | домен Cloudflare Worker (повторяемый) |
| `--no-cfproxy` | выкл. | отключить CF-фолбэк |
| `--no-h2` | выкл. | отключить HTTP/2-мультиплексирование media через CF |
| `--no-secure` | выкл. | порт 80 для CF proxy/worker |
| `--fake-tls-domain DOMAIN` | — | Fake TLS (`ee`-секрет = secret + hex(domain)) |
| `--force-test-dc` | выкл. | весь трафик в тестовые DC Telegram |
| `--proxy-protocol` | выкл. | принимать PROXY protocol v1 (за nginx/haproxy) |
| `--log-file PATH` | stderr | файл лога с ротацией |
| `--log-max-mb`, `--log-backups` | `5`, `1` | ротация лога |
| `-v`, `--verbose` | выкл. | DEBUG-лог |

Консольный режим печатает ссылку `tg://proxy?...` в stdout/лог:

```
============================================================
  Telegram MTProto WS Bridge Proxy
  Listening on   127.0.0.1:1443
  Secret:        <32hex>
  ...
  Connect:
    tg://proxy?server=127.0.0.1&port=1443&secret=dd<32hex>
============================================================
```

(если задан `--fake-tls-domain`, печатается `ee`-ссылка: `secret=ee<32hex><hex(domain)>`).

Docker-образ использует именно этот CLI и переменные `TG_WS_PROXY_HOST/PORT/SECRET/DC_IPS/CF_WORKER/...`.
Для Perehod на Windows это не основной путь (нужен Python), но CLI фиксирует семантику полей.

### 3.5 Порты и внешние соединения

- Входящий: TCP `127.0.0.1:1443` (настраивается `host`/`port`).
- Исходящие: TCP 443 (или 80 при `no_secure`) к IP DC Telegram и к CF-доменам/worker-доменам;
  DNS-резолв `kws*.web.telegram.org`, CF-доменов; HTTPS к `api.github.com` (проверка обновлений, если
  `check_updates`), `raw.githubusercontent.com` (список CF-доменов раз в час; для GitHub-хостов
  используется жёстко прописанный IP `185.199.109.133` с откатом на обычный DNS). При `host=0.0.0.0`
  ещё делается UDP-connect к `8.8.8.8:80` для определения адреса в ссылке (при `127.0.0.1` не нужно).

## 4. Получение `tg://`-ссылки и подключение Telegram Desktop

У tray-приложения **нет HTTP/API/CLI-канала**, через который можно «попросить» ссылку. Доступные способы:

1. **Из `TgWsProxy_data\config.json` (основной, детерминированный).** Ссылка вычисляется по коду
   `tg_proxy_url(cfg)`:
   `tg://proxy?server=<host>&port=<port>&secret=dd<secret>`
   (при `host=0.0.0.0` server = локальный IP; при `127.0.0.1` — `127.0.0.1`).
   Если secret и порт пишет сам адаптер Perehod, ссылка известна сразу и не зависит от парсинга логов.
2. **Из `proxy.log`.** `_run()` при старте пишет баннер с `Listening on <host>:<port>`, `Secret: <hex>`
   и строку ссылки `tg://proxy?server=...&port=...&secret=dd<hex>` после `Connect:`. Годится как
   подтверждение/резервный источник. В трее действия «Открыть в Telegram»/«Скопировать ссылку» также
   логируются (`Opening tg://...`, `Copying link: tg://...`).
3. В трее ссылка отдаётся только через меню: «Открыть в Telegram» (`webbrowser.open(url)`; при неудаче —
   буфер обмена + MessageBox) и «Скопировать ссылку» (буфер обмена). Нам это меню недоступно без GUI.

Подключение Telegram Desktop (по README):

- Передать ссылку обработчику `tg://` в **пользовательской сессии** (Telegram Desktop регистрирует
  обработчик при установке): `ShellExecuteW("tg://proxy?...")` / `start "" "tg://..."` / `webbrowser.open`.
  Telegram Desktop показывает подтверждение подключения прокси.
- Если ссылка не открылась: отправить её в «Избранное» в Telegram и кликнуть по ней; либо вручную:
  Настройки → Продвинутые настройки → Тип подключения → Прокси → MTProto, сервер `127.0.0.1`,
  порт `1443`, secret из конфига/лога.
- В UI Perehod по плану: кнопка «Подключить», ссылка/QR, статус моста. Открывать `tg://` должен UI
  (не-админ процесс в сессии пользователя); daemon через IPC отдаёт ссылку/статус, но **секрет**
  является локальным секретом прокси — в общие логи/отчёты не попадает (см. §7).

## 5. Health-check, watchdog, остановка, следы

### 5.1 Признаки готовности и здоровья

- **Готовность (startup):** процесс жив + TCP-connect к `127.0.0.1:<port>` успешен + в `proxy.log`
  появилась строка `Listening on   <host>:<port>` (логгер `tg-mtproto-proxy`; до этого логгер
  `tg-ws-tray` пишет `Starting proxy on ...`). Учесть распаковку PyInstaller onefile (21.8 МБ) —
  таймаут готовности 8–10 с. Порт слушается до `ws_pool.warmup()`, поэтому «порт открыт» ещё не значит
  «трафик идёт».
- **Здоровье (watchdog):** процесс жив + периодический TCP-connect к `127.0.0.1:<port>`.
  Косвенно — отсутствие в хвосте `proxy.log` повторяющихся `WS pool refill failed`, `CF WebSocket failed`,
  `no fallback available`, `timeout during handshake`. Сам прокси внутри следит за слушающим сокетом
  (каждые 5 с, при «смерти» сокета пересоздаёт его, лог `Listening socket died, restarting server` /
  `Server restored`). Глубокая проверка «Telegram реально грузит» without Telegram — только через
  MTProto-пробу с secret (нетривиально); в M2 достаточно процесса+порта, а реальную проверку делает
  владелец/пользователь в Telegram.
- **Ошибки старта:** bind-ошибки (`EADDRINUSE`/`EACCES`/неверный host) ловятся в `_run_proxy_thread`
  → `diagnose_listen_error` → `show_error()` → **MessageBoxW** (блокирует поток до закрытия окна;
  в сессии 0/headless окно никто не закроет). Ошибка `dc_ip` — MessageBox до старта потока.
  Повторный запуск — MessageBox «уже запущено». Вывод: адаптер обязан **до запуска** проверить, что
  порт свободен, валиден конфиг, нет другого `TgWsProxy*`/lock, и при неуспехе старта убивать процесс.

### 5.2 Остановка

- Штатная остановка есть только через меню трея «Выход» (`_on_exit`: `stop_proxy()` → `icon.stop()`;
  `stop_proxy()` взводит `asyncio.Event`, ждёт поток до 5 с, закрывает сервер, WS-пулы и клиентские
  задачи; через 3 с fallback-поток делает `os._exit(0)`).
- Внешнего сигнала/команды остановки нет. Для адаптера: **TerminateProcess всего дерева процесса**
  (Job Object с `KILL_ON_JOB_CLOSE` — если процесс запущен в той же сессии; для межсессионного запуска
  job не разделяется, тогда kill по PID/имени) → ожидание выхода (до 3–5 с) → проверка, что порт
  `127.0.0.1:<port>` больше не слушается и процессов `TgWsProxy*.exe` не осталось. Прокси не хранит
  состояние на диске, кроме конфига/лога, поэтому жёсткое завершение безопасно.
- Если процесс завис в MessageBox (порт занят/дубль), TerminateProcess — единственный выход.

### 5.3 Следы в системе

- `TgWsProxy_data\config.json` (секрет!), `TgWsProxy_data\proxy.log` (секрет в строках `Config: {...}`,
  `Secret: <hex>`, `Connect: tg://...`), `proxy.log.1` (бэкап предыдущего запуска, тоже может содержать
  старый секрет), `<pid>.lock` (при жёстком kill остаётся; чистится при следующем старте), маркеры
  `.first_run_done_mtproto`, `.ipv6_warned`.
- `TgWsProxy_oldtgws.exe` рядом с exe — остаётся после самообновления (удаляется при следующем старте);
  при `check_updates: false` самообновления не будет.
- Временный каталог PyInstaller onefile `%TEMP%\_MEI*` — при штатном выходе удаляется, при
  TerminateProcess может остаться (особенность PyInstaller onefile).
- Реестр: только `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\TgWsProxy`, и только если
  пользователь включал автозапуск в настройках GUI. Службы, задачи планировщика, правила firewall
  приложение не создаёт.
- Фильтрация доменов в логах: `DomainCensorFilter` цензурирует домены (кроме `*.telegram.org`),
  но **не** цензурирует secret и `tg://`-ссылку.

## 6. Контракт адаптера для `perehod-engines::telegram`

Ниже — предлагаемый контракт по итогам спайка (не код). Ключевое ограничение: **Windows-exe — это
GUI/tray-приложение, а не headless-демон**; запускать его нужно в интерактивной сессии пользователя
(см. риск R1). Всё остальное (конфиг, ссылка, порт, teardown) от этого не зависит.

### 6.1 Seed-манифест (предложение для `assets/seed/feed.json`)

```json
{
  "id": "tg-ws-proxy",
  "version": "1.12.0",
  "url": "https://github.com/Flowseal/tg-ws-proxy/releases/download/v1.12.0/TgWsProxy_windows.exe",
  "size": 21843941,
  "sha256": "859575ced24c65fadfa189bef8c75611f3f0a149633e553320434625fa84d67a",
  "license": "MIT",
  "install_dir": "engines\\tg-ws-proxy\\1.12.0",
  "entry": "TgWsProxy_windows.exe",
  "source": "https://github.com/Flowseal/tg-ws-proxy",
  "commit": "3fc8b9ee984fc36f52d59b2323735dc8d681864d",
  "fallback_url": "https://github.com/Flowseal/tg-ws-proxy/releases/download/v1.12.0/TgWsProxy_windows_7_64bit.exe",
  "fallback_sha256": "da923b8834e51304cdf70d4bd34da6f6ffad0ed8dfab500c9b3489b42bc55b4a"
}
```

Установка: скачать по pinned URL, проверить SHA-256, положить в
`%ProgramData%\Perehod\engines\tg-ws-proxy\1.12.0\` (exe + `LICENSE` из репо; в `docs/THIRD_PARTY.md`
внести MIT / `Copyright (c) 2026 Flowseal`), рядом создать `TgWsProxy_data\`.

### 6.2 Входы

`TelegramAdapter::start(&self, cfg: TelegramConfig) -> Result<TelegramBridge, EngineError>`:

- `install_dir` (откуда exe), `port: u16` (по умолч. 1443; проверяется на свободу до старта),
  `host`: всегда `127.0.0.1` (не `0.0.0.0`).
- `secret: [u8; 16]` → 32 hex; **генерирует Perehod** (`os.urandom`) или переиспользует из прошлого
  запуска; валидируется `len == 32 && is_ascii_hexdigit`.
- Опции с дефолтами: `dc_ip = ["2:149.154.167.220", "4:149.154.167.220"]`, `cfproxy = true`, `h2 = true`,
  `pool_size = 4`, `buf_kb = 256`, `log_max_mb = 5`, `check_updates = false`, `verbose = false`,
  `language = "ru"`, `appearance = "auto"`, `force_test_dc = false`, `no_secure = false`,
  `cfproxy_user_domain_enabled = false`, `cfproxy_worker_enabled = false`, `autostart = false`.
- Перед запуском адаптер создаёт/перезаписывает:
  - `<install_dir>\TgWsProxy_data\` (каталог обязан существовать до старта — включает portable-режим);
  - `config.json` (полный объект, все ключи выше, никаких комментариев);
  - пустые `.first_run_done_mtproto` и `.ipv6_warned` (иначе модальное окно первого запуска
    заблокирует старт без таймаута, а предупреждение об IPv6 покажет MessageBox);
  - чистит `proxy.log.1` (старый секрет) по желанию; `proxy.log` приложение удалит само.
- Запуск: `CreateProcess` (exe + `--portable` не обязателен, если каталог `TgWsProxy_data` уже создан;
  можно передать `--portable` для явности), `CREATE_NO_WINDOW` (exe GUI, консоль не нужна),
  cwd = `install_dir`, в **пользовательской сессии** (вариант — из UI; см. R1).
- Предусловия (проверяет адаптер): порт свободен (пробный bind/connect), нет процесса `TgWsProxy*.exe`
  и чужого экземпляра в `%APPDATA%\TgWsProxy` (если пользователь уже запускал его вручную — иначе
  MessageBox «уже запущено»), на месте exe и `LICENSE`.

### 6.3 Выходы (результат и события)

- `port: u16`, `link: String` = `tg://proxy?server=127.0.0.1&port=<port>&secret=dd<secret>`,
  `pid: u32`, `data_dir: PathBuf`.
- Статус (`TelegramBridgeState`): `Stopped | Starting | Running | Degraded(reason) | Stopping | Failed`.
- События в UI/лог (без секрета!): старт, готовность, рестарт watchdog, остановка, ошибка.
  Ссылка хранится в памяти; в UI показывается по запросу (кнопка «Подключить»/QR), в общий лог и
  `export_report` не пишется — при сборе отчёта `proxy.log`/`config.json` не включать либо вычищать
  `secret`, `dd<32hex>`, `ee<32hex>...`, `tg://proxy?...`.

### 6.4 Ошибки (`EngineError`-варианты)

| Вариант | Когда |
|---|---|
| `EngineNotInstalled` | нет exe/`LICENSE` в `install_dir` |
| `HashMismatch` | SHA-256 скачанного exe ≠ seed (ошибка загрузки, не этого адаптера) |
| `ConfigWriteFailed` | не удалось создать `TgWsProxy_data`/записать `config.json` (ACL, read-only) |
| `PortBusy` | порт уже занят (предпроверка или `proxy.log` содержит `port_busy`/`Address already in use`); процесс убить |
| `AlreadyRunning` | обнаружен другой `TgWsProxy*.exe`/lock/мьютекс (сообщение «already running» — только MessageBox, в лог не пишется; проверять до старта) |
| `SessionUnavailable` | нет интерактивной сессии пользователя/рабочего стола (запуск из службы невозможен) |
| `StartTimeout` | за 8–10 с нет TCP-connect к `127.0.0.1:port` или строки `Listening on` в логе |
| `ProcessExited { code, log_tail_redacted }` | процесс завершился до готовности/во время работы; хвост `proxy.log` без секретов |
| `StopTimeout` | после kill порт всё ещё слушается / процесс жив |

### 6.5 Watchdog

- Периодически (например, каждые 15–30 с; отдельно от общего Health Monitor 45 с): процесс жив
  (handle/`GetExitCodeProcess`) + TCP-connect к `127.0.0.1:<port>` ≤ 1 с.
- Падение/недоступность → до N рестартов с backoff (1 с, 2 с, 5 с, 10 с; максимум 3–5 за 5 мин),
  затем `Failed` + статус в UI; **fail-open**: Telegram-мост не влияет на DPI/Proxy/Direct, сеть
  машины он не меняет (только слушает localhost). После `Failed` — фолбэк M2: CIDR Telegram через
  proxy-outbound, если подписка есть.
- После рестарта с новым secret — перегенерировать ссылку и попросить UI переоткрыть/перепоказать
  (Telegram Desktop хранит старый secret → старый прокси перестанет работать). Проще: **сохранять
  secret постоянным** между рестартами (генерировать один раз и хранить в конфиге Perehod/DPAPI-хранилище
  или в `config.json`), чтобы ссылка не менялась.

### 6.6 Teardown (идемпотентно)

1. Остановить watchdog-задачу.
2. Завершить процесс (Job Object kill / `TerminateProcess` по PID; межсессионный вариант — kill по
   имени+PID, предварительно убедившись, что это наш exe из `install_dir`).
3. Ждать выхода ≤ 3–5 с; при необходимости повторить kill.
4. Проверить: порта `127.0.0.1:<port>` нет в listen, процессов `TgWsProxy*.exe` нет.
5. Удалить «протухший» `<pid>.lock` при необходимости (следующий старт чистит сам).
6. Runtime-файлы (`TgWsProxy_data`) при обычной остановке оставить (быстрый рестарт, тот же secret),
   но при деинсталляции/смене версии — удалить каталог целиком (там `config.json` и `proxy.log*`
   с секретом). `TgWsProxy_oldtgws.exe` — удалить, если остался.
7. Реестр/службы/задачи/firewall не трогаем (приложение их не создаёт, автозапуск выключен).
8. Убедиться, что PID больше не существует; повторный вызов teardown — no-op `Ok`.

### 6.7 Тесты

- Юнит-тесты адаптера — на mock-реализации (trait), без реального exe/сети: генерация `config.json`,
  формула `tg://`-ссылки, redaction секретов, классификация ошибок по фикстурам логов, teardown-идемпотентность.
- Интеграционный тест с реальным exe — только ручной/opt-in (владелец), не в `cargo test`.

## 7. Риски и что проверить вручную владельцу позже

**Архитектурные риски**

- **R1. Tray-exe в сессии службы (session 0).** `TgWsProxy_windows.exe` — GUI-приложение
  (pystray + customtkinter/Tk): модальное окно первого запуска (`_show_first_run` ждёт без таймаута),
  MessageBox на ошибки/дубль/IPv6/обновление, `Local\`-мьютекс, `%APPDATA%` пользователя, `webbrowser.open`
  для `tg://`. Из SYSTEM-службы (session 0) это либо не работает, либо показывает невидимые окна и
  вешает старт; открыть `tg://` в Telegram пользователя из session 0 нельзя. **Нужно решение Директора:**
  (а) адаптер/запуск `tg-ws-proxy` живёт в пользовательской сессии (например, в `perehod-ui`, а статус
  идёт в daemon по IPC), либо (б) служба запускает процесс в сессии активного пользователя через
  `WTSQueryUserToken`/`CreateProcessAsUser` (сложнее, только при активной сессии), либо (в) отдельный
  user-session helper. Отказаться от exe в пользу Python-CLI нельзя без нарушения NFR «без Python».
  Это главный открытый вопрос спайка.
- **R2. Один экземпляр и чужие данные.** Если пользователь уже запускал tg-ws-proxy вручную
  (`%APPDATA%\TgWsProxy` или свой portable), запуск из Perehod даст MessageBox «already running» или
  конфликт порта 1443. Адаптер должен обнаруживать чужой процесс/порт до старта; portable-каталог
  изолирует конфиг, но не мьютекс/порт.
- **R3. Внешние WS-эндпоинты и CF-домены.** Работоспособность зависит от `kws*.web.telegram.org` и
  Cloudflare-доменов, которые автор может менять/закрывать (лимиты CF на соединения, блокировка CF
  в РФ — README сам советует заворачивать CF-домены в zapret). Список CF-доменов тянется с
  **mutable `main`** (raw.githubusercontent.com, пинг IP `185.199.109.133`), а не из тега v1.12.0:
  поведение установленного exe может измениться без смены версии. Снижение риска: свой домен/worker
  (вне спайка), фиксация версии бессмысленна против обновления списка доменов; отметить в мониторинге.
- **R4. Секреты в логах/конфиге.** `config.json` и `proxy.log` содержат `secret` и `tg://`-ссылку
  открытым текстом; лог не цензурирует секрет. Каталог `%ProgramData%\Perehod` имеет ACL
  SYSTEM+Administrators — если exe запускается в пользовательской сессии, пользователю нужен доступ
  к `TgWsProxy_data` (или каталог данных в пользовательском `%LocalAppData%`). В отчёты/логи Perehod
  секрет и ссылку не включать (redaction обязательна).
- **R5. Офлайн-обновление и самообновление.** По умолчанию `check_updates: true` → запрос в GitHub и
  предложение самообновления (перезапись exe, `DETACHED_PROCESS`-перезапуск, бэкап
  `TgWsProxy_oldtgws.exe`). В адаптере жёстко `check_updates: false`; обновление — только через feed
  с проверкой SHA-256. Но учтите: список CF-доменов всё равно обновляется с GitHub раз в час (R3).
- **R6. Отсутствие headless-режима и API.** Ни порта управления, ни stdout у GUI-exe; статус/ссылка —
  только через `config.json`/`proxy.log`. Ошибки часто показываются только MessageBox (не в логах) —
  отсюда обязательные предпроверки и kill при зависании.

**AV/безопасность**

- **R7. Ложные срабатывания антивирусов/SmartScreen** (PyInstaller onefile + намеренно вырезанный Rich
  header; README сам предупреждает). В CI предусмотрена подпись SignPath; фактическая подпись v1.12.0
  не проверена. Нужна ручная проверка на целевой машине; запасной ассет — `TgWsProxy_windows_7_64bit.exe`.
- **R8. Загрузка с GitHub** может блокироваться провайдером/DPI (release notes советуют hosts
  `185.199.109.133 release-assets.githubusercontent.com` или зеркало SourceForge). У Perehod загрузка
  идёт через свой downloader с таймаутами/повторами; зеркало SourceForge не пиннится по SHA-256.

**Функциональные ограничения Telegram-моста**

- Только текст/медиа Telegram Desktop; звонки (voice/video) мост не адресует и не гарантирует.
- Известные проблемы с медиа на аккаунтах без Premium (README: оставить `4:149.154.167.220` или очистить
  `dc_ip`, либо свой CF-домен/worker). Медиа-загрузка зависит от CF-прокси и HTTP/2-мультиплексирования.
- Через tray доступен только `dd`-секрет (без Fake TLS `ee`); для `ee` нужен консольный CLI (Python),
  что для нас неприемлемо — считаем, что `dd` на localhost достаточно (трафик до Telegram всё равно
  в MTProto-шифровании; secret защищает локальный порт от использования другими локальными процессами).
- Прокси не меняет системные маршруты/DNS — это плюс для fail-open; подключение Telegram Desktop к
  прокси остаётся ручным/по ссылке (пользователь должен один раз подтвердить/включить прокси в TG).
- Если Telegram Desktop не использует прокси (пользователь не активировал), мост бесполезен; статус
  «подключён ли TG» извне не виден (только по логам `handshake ok`/`stats`).

**Что проверить вручную владельцу (после спайка, на Windows 10/11 x64, сети Билайн/Ростелеком/ТИС Диалог):**

1. Скачать `TgWsProxy_windows.exe` v1.12.0, сверить SHA-256 с таблицей §2 (`Get-FileHash -Algorithm SHA256`),
   проверить подпись (`Get-AuthenticodeSignature`), прогнать VirusTotal, запустить без admin.
2. Запуск в пользовательской сессии с преднастроенным `TgWsProxy_data\config.json` (`check_updates:false`,
   свои `port`/`secret`, маркеры созданы): убедиться, что нет диалогов первого запуска/IPv6, в
   `proxy.log` появляются `Listening on`, `Connect: tg://...`, TCP-порт слушается.
3. Открыть `tg://`-ссылку в Telegram Desktop (кнопка/ShellExecute из UI): подтверждение прокси, приём
   и отправка текста/фото/видео (в т.ч. на аккаунте без Premium — проверить `dc_ip`).
4. Поведение при запуске из session 0 (служба/задача «от SYSTEM»): подтвердить, что не работает/висит —
   и зафиксировать выбранный вариант запуска (R1).
5. Порт 1443 занят / второй экземпляр / невалидный `dc_ip` / только чтение на каталог: убедиться, что
   адаптерные предпроверки ловят это без MessageBox-зависания.
6. Остановка: kill процесса → порт закрыт, процессов нет, `proxy.log`/lock-следы; следующий старт с
   тем же secret и конфигом работает; Telegram переподключается.
7. Сетевые условия: работает ли прямой WS (`kws*.web.telegram.org`) и CF-фолбэк на целевых ISP; что в
   логах при блокировках; нужен ли для CF-доменов обход DPI (zapret/Perehod DPI) и не конфликтует ли
   это с TUN sing-box (M2).
8. Расход памяти/CPU (PyInstaller onefile + aiohttp-пулы) и размер `%TEMP%\_MEI*`; остаются ли `_MEI*`
   после kill.
9. Самообновление при `check_updates:true` (на тестовой копии): заменяет ли exe, создаёт ли
   `TgWsProxy_oldtgws.exe`; убедиться, что при `false` запросов в GitHub API нет (кроме списка CF-доменов).
10. Открытие `tg://` из UI-процесса без admin; поведение, если Telegram Desktop не установлен/не
    зарегистрирован обработчик `tg://` (фолбэк: показать ссылку + QR).

## 8. Ссылки на изученные файлы/релизы и дата

Дата: 27.12.2026. Всё изучалось через GitHub API/raw (сеть доступна), без скачивания и запуска бинарей.

- Репозиторий: `https://github.com/Flowseal/tg-ws-proxy` (API `repos/Flowseal/tg-ws-proxy`)
- Релизы: `https://api.github.com/repos/Flowseal/tg-ws-proxy/releases` (v1.12.0, v1.11.4, v1.11.3, …)
- Релиз v1.12.0: `https://github.com/Flowseal/tg-ws-proxy/releases/tag/v1.12.0`
- Тег/коммит: `https://api.github.com/repos/Flowseal/tg-ws-proxy/git/ref/tags/v1.12.0`
  → `3fc8b9ee984fc36f52d59b2323735dc8d681864d` (23.11.2026 09:17:31Z, «Version bump»)
- Дерево v1.12.0: `https://api.github.com/repos/Flowseal/tg-ws-proxy/git/trees/v1.12.0?recursive=1`
- README/доки (raw, тег v1.12.0):
  - `docs/README.md` (RU), `docs/EN/README.md`
  - `docs/RU/README.windows.md`, `docs/RU/README.linux.md`, `docs/EN/BuildFromSource.md`
  - `docs/RU/TrayConfig.md`, `docs/RU/CfProxy.md`, `docs/RU/CfWorker.md`, `docs/RU/FakeTlsNginx.md`
- Исходники (raw, тег v1.12.0):
  - `proxy/tg_ws_proxy.py` (argparse CLI, `_run`, ссылка `tg://`, лог-баннер)
  - `proxy/config.py` (`ProxyConfig`, CF-домены, `CFPROXY_DOMAINS_URL`, refresh раз в час)
  - `proxy/utils.py` (`ws_domains`, `DC_DEFAULT_IPS`, `DC_TEST_IPS`, `WS_PATH`, `get_link_host`,
    `DomainCensorFilter`, pinned GitHub IP)
  - `proxy/pool.py` (пул WS, fronting `sprinthost.ru`, CF worker pool)
  - `proxy/bridge.py` (`do_fallback`: cf_worker → cf → tcp)
  - `proxy/raw_websocket.py` (WS-over-TLS :443), `proxy/cf_websocket.py`, `proxy/cf_h2.py`
  - `windows.py` (tray: mutex, `--portable`, первый запуск, трей-меню, `_on_exit`)
  - `utils/tray_common.py` (`APP_DIR`, `CONFIG_FILE`, `LOG_FILE`, portable-миграция, lock, `tg_proxy_url`,
    `start_proxy`/`stop_proxy`, `check_update_async`)
  - `utils/default_config.py` (дефолты tray-конфига), `utils/update_check.py`, `utils/windows_update.py`,
    `utils/diagnostics.py`, `utils/logging_setup.py`
  - `proxy/__init__.py` (`__version__ = "1.12.0"`)
- Сборка/лицензия:
  - `packaging/windows.spec` (PyInstaller onefile, `console=False`, вход `windows.py`)
  - `.github/workflows/build.yml` (сборка Windows/ARM64/Win7/macOS/Linux, подпись SignPath, release)
  - `LICENSE` (MIT, Copyright (c) 2026 Flowseal), `pyproject.toml` (зависимости, точки входа)
  - `Dockerfile`, `.github/cfproxy-domains.txt`
- Обсуждения/issue (контекст, не обязательны для контракта): #886 (fake-tls/config в tray),
  #1761/#1536/#1702 (логи v1.12.0, жалобы на работу), #891 (headless — только Linux/systemd).
