# Spike A: Flowseal zapret-discord-youtube и winws2

- **Дата исследования:** 27.12.2026
- **Статус:** исследование завершено; бинари **не запускались**, сеть и система не менялись.
- **Что читалось:**
  - локальная установка `C:\zapret` (только чтение) — Flowseal **1.10.4** (ядро `winws.exe`);
  - официальный релиз **2.0.0** (ядро `winws2.exe` + Lua): скачан `zapret-discord-youtube-2.0.0.zip` в
    `C:\Users\gents\AppData\Local\Temp\opencode\zapret-2.0.0\`, SHA-256 сверен с digest GitHub API, архив распакован
    и изучен (бинари не запускались);
  - GitHub API/raw `Flowseal/zapret-discord-youtube`, `bol-van/zapret2`, `bol-van/zapret`;
  - `.director/PLAN.md` (§3, §5.2, §6, §7) и `.opencode/skills/exec-engines/SKILL.md`.

Обозначения достоверности: **[локально]** — прочитано/посчитано на этой машине; **[онлайн]** — проверено через
GitHub API/raw 27.12.2026; **[не проверено]** — не проверялось (причина указана).

---

## 1. Что лежит в локальном `C:\zapret` и в релизе 2.0.0

### 1.1 Версии

| Что | 1.10.4 (локально `C:\zapret`) | 2.0.0 (GitHub release, 03.12.2026) |
|---|---|---|
| Ядро | `bin\winws.exe` (zapret 1, «winws1») | `bin\winws2.exe` (zapret2, «winws2») + `lua\*.lua` |
| Признак версии | `service.bat:2`: `set "LOCAL_VERSION=1.10.4"` **[локально]** | `service.bat:2`: `set "LOCAL_VERSION=2.0.0"`; `.service/version.txt` = `2.0.0` **[онлайн]** |
| Пресеты | 22 `general*.bat` + `service.bat` | 24 `general*.bat` + `service.bat` (добавлены `ALT14`, `FAKE TLS AUTO ALT4`) |
| Запуск из bat | `winws.exe --wf-tcp=... --wf-udp=... --dpi-desync-*` | `winws2.exe --wf-tcp-out=... --wf-udp-out=... --lua-init=@... --lua-desync=...` |
| Lua | нет каталога `lua\` | `lua\`: `blobs.lua`, `zapret-lib.lua`, `zapret-antidpi.lua`, `quic-upgrade.lua`, `wssize-compensate.lua`, `wssize-retry.lua` |
| `bin\` | 27 файлов (EXE + 2 WinDivert + cygwin1 + 23 `.bin`-фейка) | 31 файл (те же + 4 новых `.bin`: `*_www_google_com_2/3`) |
| `lists\ipset-all.txt` по умолчанию | **0 байт** → режим `any` (любой IP) | `203.0.113.113/32` (18 байт) → режим `none` |
| `lists\ipset-all.txt.backup` | 572 927 байт, 33 048 строк | 577 240 байт (список «loaded») |
| User-листы | `ipset-exclude-user.txt`, `list-exclude-user.txt`, `list-general-user.txt` уже созданы | В архиве отсутствуют; `service.bat :load_user_lists` создаёт их при первом запуске |
| `utils\` | `check_updates.enabled`, `game_filter.enabled` (**`mode=all`, TCP/UDP `1024-65535`**), `targets.txt`, `test zapret.ps1`, `test results\test_results_2026-11-26_18-16-17.txt` | `check_updates.enabled`, `targets.txt`, `test zapret.ps1`; `game_filter.enabled` и `youtube_ws.enabled` отсутствуют (Game Filter выключен, YouTube WS по умолчанию `ws-disorder`) |
| README/LICENSE в архиве | нет | нет (лежат в репозитории, не в release zip) |

Release notes 2.0.0 (GitHub API, `published_at: 2026-12-03T11:34:31Z`) **[онлайн]**: переход на ядро zapret2,
YouTube WS включён по умолчанию, новые стратегии FAKE TLS AUTO ALT4/ALT14.

### 1.2 Содержимое `bin\` и SHA-256

Локальный `C:\zapret\bin\winws.exe`, `WinDivert.dll` (47616 B), `WinDivert64.sys` (94144 B), `cygwin1.dll`
(2954293 B) **[локально]**:

| Файл | Размер | SHA-256 |
|---|---:|---|
| `winws.exe` (1.10.4) | 203 776 | `AFFB4F69D2EA302A7ABCCD5325D81826E140DDAE014F1E070BC4A6C0DD555188` |
| `winws2.exe` (2.0.0) | 657 408 | `9F25492575FF7C3F9E0D6211DAAC85704C309A0CA695423F0276D9EBDE3156AA` |
| `WinDivert.dll` 1.10.4 | 47 616 | `C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2` |
| `WinDivert.dll` 2.0.0 | 47 616 | `16ABD6A029E65557C6A309BEA7B13BF81FFF4E193567582E1CDDBF6719F323E0` |
| `WinDivert64.sys` (обе версии) | 94 144 | `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2` |
| `cygwin1.dll` (обе версии) | 2 954 293 | `103104A52E5293CE418944725DF19E2BF81AD9269B9A120D71D39028E821499B` |

Lua-файлы 2.0.0 **[локально, извлечено из zip]**:

| Файл | Размер | SHA-256 |
|---|---:|---|
| `lua\blobs.lua` | 3 464 | `7442F8F32D4D72EF6B24B754F02C9DBBA2E40B0C609865350178A21AC984B18E` |
| `lua\quic-upgrade.lua` | 870 | `3442B4A6A2CF17231750EA679A46F3F555A664F53B8FBF7D1B4CFB9B6D23C6B1` |
| `lua\wssize-compensate.lua` | 2 840 | `C35F447284ECA0C3F17AC8520E004EF88230A74BE3863E5DD6ECE2D9A8E7B02A` |
| `lua\wssize-retry.lua` | 3 231 | `E4B9C19CE54F1FF5A6E8CD775147FC6E43D8BFEB6F1865210EE67A264A67608E` |
| `lua\zapret-antidpi.lua` | 53 116 | `E4E07321921E8F28D2E93844D51674EDDFF19901D04F8F659AE06D589EDD7CE7` |
| `lua\zapret-lib.lua` | 96 453 | `030C92F6B42D98348C4F7D2FFA1A27AF6743BAA0BB38FA45CC0A08D6B02EA150` |

`zapret-lib.lua:1-4` **[локально]**:
```lua
NFQWS2_COMPAT_VER_REQUIRED=6
if NFQWS2_COMPAT_VER~=NFQWS2_COMPAT_VER_REQUIRED then
	error("Incompatible NFQWS2_COMPAT_VER. Use pktws and lua scripts from the same release !")
```
— версия EXE и Lua должны быть строго из одного релиза.

Фейки в `bin` (`*.bin`): `ACTIVE_DISCORD_UDP.bin` (1200 B, `2FE18B3B...FDDCF`), `ACTIVE_GAME_UDP.bin` (1250 B,
`E065870C...A56E`), `quic_initial_www_google_com.bin` (1200 B, `F4589C57...AC50A`), `stun.bin` (100 B,
`9CD54693...59641`), `stun2.bin` (120 B, `B7C24974...58813`), `tls_clienthello_www_google_com.bin` (681 B,
`936C2BEE...4275C`), `tls_clienthello_4pda_to.bin` (284 B), `tls_clienthello_www_sferum_ru.bin` (661 B) и др.
**Важно:** все старые `.bin` в 1.10.4 и 2.0.0 побайтово совпадают (SHA-256 одинаковые); 2.0.0 добавляет только
`quic_initial_www_google_com_2.bin` (1250 B, `0A396C1C...AD`), `_3.bin` (1200 B, `790EBC8B...CE8`),
`tls_clienthello_www_google_com_2.bin` (717 B, `B307219D...F55`), `_3.bin` (600 B, `05E92AA4...CBC`).

`lua\blobs.lua` загружает бинарники в Lua-переменные по именам **[локально]**:
`ACTIVE_DISCORD=ACTIVE_DISCORD_UDP.bin`, `ACTIVE_GAME=ACTIVE_GAME_UDP.bin`, `quic_google=quic_initial_www_google_com.bin`,
`quic_google2=..._2.bin`, `quic_google3=..._3.bin`, `tls_google`, `tls_google2`, `tls_google3`, `tls_sferum`,
`tls_4pda`, `stun`, `stun2`, `quic_4pda/5ka/lemana/rutube/steam_*`, `tls_steam_*`, `tls_teamspeak` и т.д.
Поиск файлов: `{"", "bin/"}` относительно cwd + `EXEDIR` + `EXEDIR/bin`; поэтому при запуске `bin\winws2.exe`
фейки находятся и при `cwd=bin`, и при `cwd=корень движка`. Комментарии в Lua-файлах не в UTF-8 (похоже на GBK),
копировать/редактировать их с перекодировкой нельзя.

### 1.3 Списки (`lists\`)

- `list-general.txt` (1.10.4: 59 строк, 2.0.0: 60): Discord-домены (`discord.com`, `discord.gg`, `discord.media`,
  `discordapp.net`…), Cloudflare/CDN (`cloudflare-*.com`, `cloudfront.net`), DNS-хосты с `^` (`^dns.google`,
  `^cloudflare-dns.com` — `^` отключает автоматический поддомен-матчинг), `live-video.net` и др.
- `list-google.txt`: YouTube (`youtube.com`, `youtu.be`, `ytimg.com`, `googlevideo.com`, `yt3.ggpht.com`,
  `youtubei.googleapis.com`…), `google.ru`, `play.google.com`.
- `list-exclude.txt` (129 строк): защита RU/сервисов — `yandex.*`, `gosuslugi.ru`, `steampowered.com`,
  `steamcommunity.com`, `mail.ru`, `twitch.tv`, `nvidia.com`, VS Code Marketplace и др.
- `list-general-user.txt` содержит `# Never leave this file empty` + `domain.example.abc` (заглушка, чтобы
  включённый hostlist-фильтр не стал «пустым» = без фильтра; по `manual.md`: пустой включающий лист без
  автохостлиста приравнивается к отсутствию фильтра по хостлисту).
- `ipset-exclude.txt`: `0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`,
  `224.0.0.0/4`, `100.64.0.0/10`, `::1`, `fc00::/7`, `fe80::/10`.
- `ipset-all.txt.backup`: 33 048 строк CIDR (включая Cloudflare/Google/AWS/хостеров) — это широкий список,
  именно он даёт сопутствующий ущерб при `loaded`/`any` (см. §4).

---

## 2. Анатомия аргументов запуска

### 2.1 Оболочка `.bat` (1.10.4, `general.bat`)

```bat
@echo off
chcp 65001 > nul
cd /d "%~dp0"
call service.bat status_zapret
call service.bat check_updates
call service.bat load_game_filter
call service.bat load_user_lists
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
cd /d %BIN%
start "zapret: %~n0" /min "%BIN%winws.exe" --wf-tcp=80,443,2053,2083,2087,2096,8443,%GameFilterTCP% --wf-udp=443,19294-19344,50000-50100,%GameFilterUDP% ^
--filter-udp=443 --hostlist="%LISTS%list-general.txt" ... --dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin" --new ^
...
```

- `cd /d "%~dp0"` → `cd /d %BIN%`: рабочая директория процесса — `bin\`; пути в пресетах абсолютные через `%BIN%`/`%LISTS%`.
- `%GameFilterTCP%`/`%GameFilterUDP%`: из `utils\game_filter.enabled`. Если файла нет — `12`; в локальном 1.10.4
  файл содержит `mode=all`, `tcp=1024-65535`, `udp=1024-65535`, т.е. в `--wf-tcp/--wf-udp` и GameFilter-профили
  подставляется весь диапазон `1024-65535` (огромная поверхность перехвата; в 2.0.0 архив поставляется без файла).
- `--new` — разделитель профилей multi-strategy; каждый профиль начинается со своих фильтров.
- `^!` — экранирование `!` из-за delayed expansion cmd: `--dpi-desync-fake-tls=^!` (означает «стандартный фейк TLS»,
  см. readme zapret: `--dpi-desync-fake-tls=...[+ofs]@<file>|0xHEX|![+offset]`). `service.bat` при установке службы
  заменяет `!` на маркер `EXCL_MARK` и возвращает обратно.

### 2.2 Оболочка `.bat` (2.0.0, `general.bat`)

```bat
@echo off
chcp 65001 > nul
cd /d "%~dp0"
call service.bat status_zapret
call service.bat check_updates
call service.bat load_game_filter
call service.bat load_youtube_ws
call service.bat load_user_lists
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
set "LUA=%~dp0lua\"
cd /d %BIN%
start "zapret: %~n0" /min "%BIN%winws2.exe" --wf-tcp-out=80,443,2053,2083,2087,2096,8443,%GameFilterTCP% --wf-udp-out=443,19294-19344,50000-50100,%GameFilterUDP% %YoutubeWSOptions% ^
--lua-init=@"%LUA%blobs.lua" ^
--lua-init=@"%LUA%zapret-lib.lua" ^
--lua-init=@"%LUA%zapret-antidpi.lua" ^
--template=i ^
--ipset-exclude="%LISTS%ipset-exclude.txt" --ipset-exclude="%LISTS%ipset-exclude-user.txt" ^
--new ^
--template=h ^
--hostlist-exclude="%LISTS%list-exclude.txt" --hostlist-exclude="%LISTS%list-exclude-user.txt" ^
--import=i ^
--new ^
%YoutubeWSProfile% ^
--name="Domain Quic" --filter-udp=443 ^
--hostlist="%LISTS%list-general.txt" --hostlist="%LISTS%list-general-user.txt" ^
--import=h --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=6 --new ^
...
```

Отличия 2.0.0:
- WinDivert-фильтр задаётся `--wf-tcp-out=`/`--wf-udp-out=` (в `manual.md` есть также `-in`-варианты);
- глобальные `--lua-init=@<файл>` (порядок важен: `blobs` → `zapret-lib` → `zapret-antidpi`) загружают Lua один раз;
- шаблоны `--template=i` (ipset-excludes) и `--template=h` (`hostlist-excludes` + `--import=i`) — сами не работают,
  реальные профили подключают их через `--import=i|h`; списочные параметры при импорте дополняются, скалярные
  перезаписываются (см. `manual.md`, «Шаблоны профилей»);
- `%YoutubeWSProfile%` / `%YoutubeWSOptions%` из `utils\youtube_ws.enabled` (если файла нет — `service.bat` создаёт
  `mode=ws-disorder`):
  - `YoutubeWSOptions=--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@"..\lua\wssize-compensate.lua" --lua-init=@"..\lua\wssize-retry.lua"`
  - `YoutubeWSProfile=--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --in-range=-s1 --lua-desync=wssize_first_retry --lua-desync=wssize_compensate --in-range=x --lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello %YoutubeWSActions% --new`
  - режимы: `disabled`; `ws-fake` (`fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5` + `multidisorder:pos=1,midsld:ip_id=zero`, глобально `--blob=gz:0x00000000`); `ws-disorder` (`multidisorder:pos=1,midsld-1:ip_id=zero`); `ws-disorder2` (`multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero`).
  - пути `..\lua\...` в `YoutubeWSOptions` жёстко относительны `bin\` (потому что `cd /d %BIN%`).

### 2.3 Параметры `winws.exe` (1.10.4) — фактические из пресетов

| Группа | Параметры (встречаются в 22 local bat) | Смысл (readme zapret) |
|---|---|---|
| WinDivert | `--wf-tcp=80,443,2053,2083,2087,2096,8443,%GameFilterTCP%`, `--wf-udp=443,19294-19344,50000-50100,%GameFilterUDP%` | какие порты перехватывать |
| Профиль | `--filter-tcp=`, `--filter-udp=`, `--filter-l7=discord,stun` | порты/L7-протокол потока |
| Домены | `--hostlist=`, `--hostlist-exclude=`, `--hostlist-domains=discord.media` | include/exclude домены; повторяемые |
| IP | `--ipset="%LISTS%ipset-all.txt"`, `--ipset-exclude=`, `--ip-id=zero` | фильтр по IP; `--ip-id` — политика IP ID |
| Desync | `--dpi-desync=fake`, `fake,fakedsplit`, `multisplit`, `fake,multidisorder`, `fake,hostfakesplit`, `hostfakesplit`, `fake,fakedsplit`, `fake,multisplit` | последовательность техник |
| Повторы/фейки | `--dpi-desync-repeats=6..12`, `--dpi-desync-fake-quic=`, `-fake-tls=`, `-fake-http=`, `-fake-discord=`, `-fake-stun=`, `-fake-unknown=`, `-fake-unknown-udp=` | файлы `.bin` или `0xHEX`/`!` |
| Сегментация | `--dpi-desync-split-pos=1` / `1,midsld`, `-split-seqovl=568/652/681/664`, `-split-seqovl-pattern=`, `-fakedsplit-pattern=0x00`, `-hostfakesplit-mod=host=www.google.com[,altorder=1]` | позиции/перекрытие/паттерн |
| Модификация | `--dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com` | runtime-модификация фейка |
| Фулинг | `--dpi-desync-fooling=ts` (54 раза), `badseq` (30), `ts,md` (1); `--dpi-desync-badseq-increment=2/1000/10000000` | см. ниже |
| Область | `--dpi-desync-any-protocol=1`, `--dpi-desync-cutoff=n2` / `n3` / `n4` / `n5` | все непустые пакеты; ограничение по счётчику conntrack |

Фулинг/autottl в документации zapret1 (`bol-van/zapret/docs/readme.md`, **[онлайн]**):
- `--dpi-desync-fooling=<fooling>` — `none md5sig badseq badsum datanoack ts hopbyhop hopbyhop2`
  (в локальных пресетах Flowseal реально используются только `ts`, `badseq`, `ts,md`; `md5sig`/`hopbyhop`/`autottl`
  в локальных bat **не встретились**);
- `--dpi-desync-autottl=[<delta>[:<min>[-<max>]]|-]` — авто-TTL по входящему TTL (по умолчанию `1:3-20`);
- `--dpi-desync-repeats=N` — послать каждый сгенерированный пакет N раз;
- `--dpi-desync-cutoff=[n|d|s]N` — применять desync только к исходящим пакетам с номером `<N` (`n` — номер пакета,
  `d` — пакет с данными, `s` — относительный sequence);
- `--filter-l7`: `http tls quic wireguard dht discord stun unknown`.

Сопоставление типовых профилей 1.10.4 (`general.bat`):
1. UDP 443 + hostlist `list-general`/`list-general-user`, exclude `list-exclude*` → `fake`, `repeats=6`,
   `fake-quic=quic_initial_www_google_com.bin`;
2. UDP `19294-19344,50000-50100` + `--filter-l7=discord,stun` → `fake`, `fake-discord`/`fake-stun=ACTIVE_DISCORD_UDP.bin`,
   `repeats=6` (без hostlist — L7-сигнатура);
3. TCP `2053,2083,2087,2096,8443` + `hostlist-domains=discord.media` → `multisplit pos=1 seqovl=681` с паттерном
   `tls_clienthello_www_google_com.bin`;
4. TCP 443 + `list-google` + `ip-id=zero` → `multisplit pos=1 seqovl=681`;
5. TCP 80,443 + `list-general*` → `multisplit pos=1 seqovl=568`, pattern `tls_clienthello_4pda_to.bin`;
6–8. IP-профили `--ipset=%LISTS%ipset-all.txt` (UDP 443, TCP 80/443/8443) — те же desync-техники;
9–10. GameFilter TCP/UDP (`--filter-tcp=%GameFilterTCP%`/`--filter-udp=%GameFilterUDP%`, ipset-all,
   `--dpi-desync-any-protocol=1`, `cutoff=n3/n2`, `fake-unknown-udp=ACTIVE_GAME_UDP.bin`).

### 2.4 Параметры `winws2.exe` (2.0.0) — фактические из пресетов и `manual.md`

Глобальные (до первого профиля):
- `--wf-tcp-out=`, `--wf-udp-out=` — список портов/диапазонов для перехвата (в 2.0.0: `80,443,2053,2083,2087,2096,8443,...`
  и `443,19294-19344,50000-50100,...`); в manual есть также `--wf-tcp-in/--wf-udp-in`, `--wf-tcp-empty=0|1`
  (по умолчанию 0 — пустые ACK не перехватываются), `--wf-dup-check` (защита от второго экземпляра с тем же фильтром);
- `--ipcache-hostname=1` — кэш IP→hostname для профилей с hostlist (включается YouTube WS);
- `--lua-init=@<file>` — выполнить Lua-файл при старте; поддерживается gzip (`file` затем `file.gz`);
- `--blob=<name>:0xHEX` — hex-блоб в Lua-переменную (например `--blob=zero4:0x00000000` в `FAKE TLS AUTO.bat`);
- `--chdir[=path]` — сменить cwd; без аргумента = каталог EXE (`EXEDIR`); служба Flowseal добавляет `--chdir`;
- `--version`, `--dry-run` (проверка аргументов и наличия файлов, Lua-скрипты не проверяет), `--debug=0|1|@<file>`,
  `--intercept=0|1` (в manual); в Perehod не использовать сервисный режим Flowseal, но `--dry-run` полезен для
  интеграционных тестов.

Профиль:
- имя/границы: `--name="Domain Quic"`, `--new` (начать новый профиль; допускается `--new=name`), `--template[=name]`,
  `--import=<name>`, `--skip`;
- фильтры профиля: `--filter-tcp=`, `--filter-udp=`, `--filter-l7=discord,stun`, `--hostlist=`, `--hostlist-domains=`,
  `--hostlist-exclude=`, `--hostlist-exclude-domains=`, `--ipset=`, `--ipset-exclude=`, `--filter-l3=ipv4|ipv6`
  (в 2.0.0-пресетах также `--ipset-exclude` через шаблоны i/h);
- внутрипрофильные фильтры (действуют на последующие `--lua-desync` до переопределения):
  - `--payload=type[,type]|all|known` — по умолчанию `all`; фактические значения: `quic_initial`, `tls_client_hello`,
    `http_req`, `tls_client_hello,http_req`, `discord_ip_discovery,stun`, `unknown`, `all`;
  - `--out-range=`/`--in-range=` — диапазоны счётчиков conntrack: `a` всегда, `x` никогда, `n` номер пакета,
    `d` пакет с данными, `b` байтовая позиция, `s` relative sequence, `p` конец пакета. По умолчанию `out-range=a`,
    `in-range=x` (входящие не обрабатываются). В пресетах: `--out-range=-n3|-n4|-n2`, `--in-range=-s1`, `--in-range=x`;
- desync-инстансы: `--lua-desync=<function>[:arg=val[:flag[:arg=val]]]` — вызываются **строго в порядке перечисления**;
  фактические функции в 2.0.0 bat: `fake` (338), `multisplit` (73), `multidisorder` (24), `hostfakesplit` (23),
  `fakedsplit` (18), `udplen` (8), `quic_upgrade` (4), `send` (4), `syndata` (4); библиотеки добавляют
  `wssize_first_retry`, `wssize_compensate`, `wssize`, `drop`, `rst` и др.;
  фактические аргументы: `blob=`, `repeats=`, `pos=`, `seqovl=`, `seqovl_pattern=`, `ip_id=zero`, `tcp_seq=`,
  `tcp_ack=`, `tcp_ts=`, `tcp_ts_up`, `tls_mod=rnd,dupsid,sni=www.google.com`, `nofake4`, `payload=all`, `dir=out`,
  `increment=32:pattern=zero4:min=1200:max=1300` (udplen).

Семантика Lua-функций (из `manual.md`, **[онлайн]**):
- `fake` — отдельный фейковый пакет/группа; не блокирует оригинал; аргументы `blob`, `repeats`, `tls_mod`,
  фулинг (`ip_ttl`, `ip6_ttl`, `ip_autottl`, `ip6_autottl`, `ip6_hopbyhop`, `ip6_hopbyhop2`, `ip6_destopt`,
  `ip6_routing`, `ip6_ah`, `tcp_seq`, `tcp_ack`, `tcp_ts`, `tcp_md5`, `tcp_flags_set/unset`, `tcp_ts_up`, `tcp_nop_del`),
  ipid (`ip_id=seq|rnd|zero|none`, `ip_id_conn`), reconstruct (`badsum` и др.), rawsend (`repeats`);
- `multisplit`/`multidisorder` — режут payload на позиции `pos` (числа или маркеры `host`, `endhost`, `midsld`,
  `sld+N`, `endhost-N`, `midsld-1` и т.п.), `seqovl` + `seqovl_pattern`, `blob`, `nodrop`; `multisplit` отправляет
  сегменты по порядку, `multidisorder` — в обратном;
  `seqovl` — «скрытый фейк» в реальном сегменте: к первому сегменту слева приписывается `seqovl_pattern` размером
  `seqovl`, `tcp.th_seq` уменьшается на `seqovl`; перекрытие вне окна сервером отбрасывается (не требует фулинга);
- `fakedsplit`/`fakeddisorder` — одна точка разреза + вставка фейков между реальными частями, `nofake1..4`,
  `pattern`;
- `hostfakesplit` — разрез вокруг имени хоста (`host`, `endhost`, `midhost`, `disorder_after`), фейк хоста;
- `udplen` — изменение длины UDP-пакета (`increment`, `pattern`, `min`, `max`) — встречается в ALT-пресетах QUIC;
- `send`/`drop`/`rst` — отправка/дроп/RST; `quic_upgrade` — в ALT-пресетах (обвязка QUIC-апгрейда);
- `repeats` в `rawsend` — повторная отправка бинарно идентичного пакета N раз;
- `payload`/`in-range`/`out-range` — фильтры C-кода, а не Lua; manual отдельно предупреждает, что в nfqws2/winws2
  по умолчанию `payload=all` и `out-range=a`, поэтому фильтрация целиком на совести автора профиля (в отличие от
  winws1, где техники были зашиты в C и сами знали, какие пейлоады им нужны).

Типовые профили 2.0.0 (`general.bat`):
- `Domain Quic`: UDP 443, `list-general*`, `import=h`, `payload=quic_initial`, `fake:blob=quic_google:repeats=6`;
- `Discord Voice`: UDP `19294-19344,50000-50100`, `filter-l7=discord,stun`, `payload=discord_ip_discovery,stun`,
  `fake:blob=ACTIVE_DISCORD:repeats=6` (без hostlist);
- `Discord Media`: TCP `2053,2083,2087,2096,8443`, `hostlist-domains=discord.media`, `payload=tls_client_hello`,
  `multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google`;
- `Youtube`: TCP 443, `list-google.txt`, `payload=tls_client_hello`,
  `multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero`;
- `Domain TLS`: TCP 80,443, `list-general*`, `import=h`, `payload=tls_client_hello,http_req`,
  `multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda`;
- `IP Quic`, `IP TLS`, `GameFilter TCP`, `GameFilter UDP` — с `--ipset="%LISTS%ipset-all.txt"`, `import=h|i`,
  `out-range=-n3|-n4|-n2`, `payload=all` и `payload=all` внутри `lua-desync`.

`FAKE TLS AUTO.bat` дополнительно использует глобальный `--blob=zero4:0x00000000` и двухфейковые профили:
`fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:repeats=11` + `fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:...:repeats=11`
+ `multidisorder:pos=1,midsld`.

---

## 3. Служба и teardown

### 3.1 Что делает `service.bat` Flowseal

Обе версии (`service.bat` 1.10.4 и 2.0.0):
- при запуске без admin перезапускают себя через UAC:
  `powershell -NoProfile -Command "Start-Process 'cmd.exe' -ArgumentList '/c \"\"%~f0\" admin\"' -Verb RunAs"`;
- `:tcp_enable`: `netsh interface tcp set global timestamps=enabled` (если выключено). В `:service_remove` откат
  timestamps **не выполняется** (в файле нет обратной команды) — Perehod должен сам снимать снапшот
  `netsh interface tcp show global` и восстанавливать при teardown/NetGuard;
- установка службы (`:service_install`):
  - 1.10.4: парсит выбранный bat от строки с `winws.exe`, подставляет абсолютные пути, экранирует `!`; затем
    `sc create %SRVCNAME% binPath= "\"%BIN_PATH%winws.exe\" !ARGS!" DisplayName= "zapret" start= auto`,
    `sc description zapret "Zapret DPI bypass software"`, `sc start zapret`,
    `reg add "HKLM\System\CurrentControlSet\Services\zapret" /v zapret-discord-youtube /t REG_SZ /d "<bat>" /f`;
  - 2.0.0: `call :youtube_ws_status`, `set "args=--chdir"`, читает строки bat от `start ... winws2.exe`, заменяет
    `%BIN%` → `.\`, `%LISTS%` → `..\lists\`, `%LUA%` → `..\lua\`, подставляет `%GameFilter*%`, `%YoutubeWSOptions%`,
    `%YoutubeWSProfile%`, затем экранирует кавычки `"` → `\"` и делает
    `sc create zapret binPath= "\"<...>\bin\winws2.exe\" --chdir ..." DisplayName= "zapret" start= auto`;
    служба запускается от LocalSystem (обычное поведение `sc create`), `start= auto` — автозапуск при загрузке ОС;
  - `service.bat` также читает/пишет `lists\*`, `utils\game_filter.enabled`, `utils\youtube_ws.enabled`,
    обновляет `ipset-all.txt` и `hosts` с `raw.githubusercontent.com/.../main/...` (непинованный `main`).
- удаление (`:service_remove`, 2.0.0):
  `net stop zapret`, `sc delete zapret`, `taskkill /IM winws.exe /IM winws2.exe /F`,
  `net stop WinDivert` + `sc delete WinDivert` (если служба существует), `net stop WinDivert14` + `sc delete WinDivert14`.
- статус/диагностика: проверяют службы `zapret` и `WinDivert`, процесс `winws.exe`/`winws2.exe`, наличие
  `WinDivert64.sys`, BFE, системный прокси, TCP timestamps, Adguard, Killer, Intel, CheckPoint, SmartByte,
  кириллицу/OneDrive в пути, VPN, DNS DoH, записи YouTube в `hosts`, конфликтующие службы
  `GoodbyeDPI discordfix_zapret winws1 winws2`; очищают кэш Discord; в 1.10.4 есть `:run_tests`
  (`utils\test zapret.ps1`).

### 3.2 Teardown и проверка чистоты

Факты из Flowseal README **[онлайн]**:
- «При удалении с помощью `service.bat`, WinDivert остается в службах» — рекомендация:
  `driverquery | find "Divert"`, затем остановить/удалить службу;
- WinDivert — драйвер с подписью; антивирусы часто удаляют/карантинят `WinDivert64.sys`
  (`Not-a-virus:RiskTool.Multi.WinDivert`); для античитов есть `bol-van/zapret-win-bundle/windivert-hide`.

Что должен делать teardown Perehod (проектные требования, **не проверено вживую**, т.к. движок не запускался):
1. Убить процесс `winws2.exe` через job object (`CREATE_NO_WINDOW`, kill-on-close) и дождаться завершения;
2. Проверить, что процессов `winws2.exe`/`winws.exe` нет (`tasklist /FI "IMAGENAME eq winws2.exe"`), а наш
   временный/постоянный WinDivert-фильтр снят (следующий контрольный пробный запрос/соединение идёт напрямую);
3. **Снапшот до старта** (NetGuard): `sc query WinDivert`, `sc query WinDivert14`, `driverquery | findstr /I Divert`,
   `netsh interface tcp show global`, `sc query zapret`. Если `WinDivert` уже существовал до нас (другой продукт,
   GoodbyeDPI и т.п.) — не удалять чужую службу; если создан нами и после остановки остался — остановить/удалить
   только при совпадении со снапшотом;
4. Восстановить `netsh interface tcp set global timestamps=...` до значения из снапшота;
5. Не вызывать `service.bat` Flowseal и не создавать службу `zapret` — Perehod запускает движок как дочерний процесс
   из `perehod-daemon` (job supervisor); это исключает автозапуск и чужие обновления, но требует тех же прав
   администратора для загрузки WinDivert-драйвера (WinDivert.dll при старте `winws2` устанавливает/загружает
   `WinDivert64.sys` через службу — **[не проверено]**, т.к. запуск запрещён; проверить на живом тесте владельца).

Команды проверки (read-only):
```powershell
tasklist /FI "IMAGENAME eq winws2.exe"
sc query zapret
sc query WinDivert
sc query WinDivert14
driverquery | findstr /I Divert
netsh interface tcp show global | findstr /I timestamps
```
Наблюдение **[локально]**: в `C:\zapret\utils\test results\test_results_2026-11-26_18-16-17.txt` все проверки
Discord/YouTube (HTTP/TLS) — `ERROR`, Google/Cloudflare — OK; тесты не перезапускались, сеть не проверялась.

---

## 4. ipset и QUIC

### 4.1 Режимы `ipset-all.txt` в Flowseal

`:ipset_switch_status` (`service.bat:1.10.4` и 2.0.0) **[локально]**:
```bat
for /f %%i in ('type "%listFile%" 2^>nul ^| find /c /v ""') do set "lineCount=%%i"
if !lineCount!==0 (
    set "IPsetStatus=any"
) else (
    findstr /C:"203.0.113.113/32" "%listFile%" >nul
    if !errorlevel!==0 ( set "IPsetStatus=none" ) else ( set "IPsetStatus=loaded" )
)
```
и README **[онлайн]**:
- `none` — «никакие айпи не попадают под проверку» (`203.0.113.113/32` — фиктивный IP-заглушка);
- `loaded` — «айпи проверяется на вхождение в список» (содержимое `ipset-all.txt`, 33 тыс. CIDR в backup);
- `any` — «любой айпи попадает под фильтр» (пустой файл; `:ipset_switch` пишет пустой файл, а при переходе
  `loaded→none` переименовывает текущий список в `ipset-all.txt.backup` и пишет `203.0.113.113/32`).

**Локальный 1.10.4 сейчас в режиме `any`** (`ipset-all.txt` = 0 байт) — это самый опасный режим: IP-профили
(`--ipset=%LISTS%ipset-all.txt` на UDP 443, TCP 80/443/8443 и GameFilter TCP/UDP `1024-65535`) применяют desync
ко **всему** трафику на этих портах (с исключениями только `ipset-exclude`/`list-exclude`). README прямо
предупреждает: «при включении `ipset any` появятся проблемы с открытием многих сайтов… не используйте `ipset any`
на постоянной основе», и советует для игр/приложений держать `Game Filter disabled` и `IPSet Filter none`.
В 2.0.0 дефолт исправлен на `none` (`203.0.113.113/32`), но аргументы `--ipset="%LISTS%ipset-all.txt"` в пресетах
остались — при `none` эти профили просто не матчат ни один IP.

Отдельных `ipset-cloudflare.txt` / `ipset-discord.txt` в локальном 1.10.4 и в 2.0.0 нет — только `ipset-all.txt`
(+ backup) и `ipset-exclude*.txt`.

### 4.2 Требования Perehod

- `PLAN.md` §3: «широкие ipset-фильтры (Cloudflare/Google/AWS и т.п.) по умолчанию выключены; hostlist-first».
- `exec-engines`: «ipset-фильтры по умолчанию ВЫКЛ (hostlist-first); широкие Cloudflare/Google/AWS ipset запрещены
  без явного разрешения».
- Кейс OpenCode (§6 PLAN): причина сопутствующего ущерба — широкие ipset на 443 и/или агрессивный desync.
- Практика для движка Perehod: в `engines\zapret\<ver>\lists\ipset-all.txt` держать `203.0.113.113/32` (none),
  **не** копировать локальный 0-байтовый `ipset-all.txt` и `game_filter.enabled`; компилятор не генерирует
  `--ipset`/`--ipset-exclude` и IP/GameFilter-профили, пока профиль явно не opt-in с узким списком и разрешением.

### 4.3 QUIC и Discord Voice

- Flowseal **не блокирует** UDP/443: профиль `Domain Quic` шлёт фейковые QUIC Initial (`quic_google` =
  `quic_initial_www_google_com.bin`, `repeats=6` в 2.0.0 / `repeats=6..11` в 1.10.4) по hostlist
  `list-general`/`list-general-user`; реальный QUIC-поток продолжает идти (функция `fake` не дропает оригинал).
  ALT-пресеты 2.0.0 добавляют `quic_google2/3` и `udplen:increment=32:pattern=zero4:min=1200:max=1300`; в некоторых
  ALT есть `quic_upgrade`.
- `IP Quic` (UDP 443 + ipset-all) — опасный широтой вариант, в Perehod не использовать.
- Discord Voice: UDP `19294-19344,50000-50100`, `--filter-l7=discord,stun`, payload `discord_ip_discovery,stun`,
  фейки `ACTIVE_DISCORD` (STUN/Discord IP discovery), `repeats=6`. Это узкий L7-профиль без hostlist и без ipset —
  важно для валидатора: у UDP-голоса нет домена, поэтому нужен whitelisted-исключённый тип профиля
  (`filter_l7` + фиксированный диапазон портов), иначе правило «профиль без hostlist отклоняется» его сломает
  (вопрос Директору, см. §8).
- Альтернатива по `PLAN.md` §6: для DPI-целей либо fake-QUIC (как Flowseal), либо блок UDP/443 с переходом на TCP
  по переключателю в настройках. В Flowseal готового пресета «блокировать UDP/443» нет; `drop`/firewall-правило
  придётся делать отдельным профилем/механизмом (вне Spike A).
- YouTube WS (2.0.0): WSS-загрузка YouTube через TCP 443, профиль `GooglevideoWS` (`hostlist-domains=googlevideo.com`)
  с `wssize_first_retry`/`wssize_compensate`/`wssize`, `--wf-tcp-empty=1`, `--ipcache-hostname=1`, активен по
  умолчанию (`utils\youtube_ws.enabled` создаётся как `mode=ws-disorder`). Это дополнительная нагрузка/сложность;
  в Perehod по умолчанию не включать, пока не появятся тесты.

---

## 5. Модель `StrategyProfile` и правила компиляции (winws2)

### 5.1 Предлагаемая схема JSON (развитие `PLAN.md` §5.2 по итогам Spike A)

Компилятор `perehod-core` принимает только валидированные поля; `raw_args` в feed запрещён (в профиле — только
`null`). Пути к Lua-библиотекам и шаблоны — фиксированные для версии движка, не из feed.

```json
{
  "id": "general-quic-tls",
  "engine": "winws2",
  "title": "General: fake QUIC + split TLS (hostlist)",
  "for_services": ["youtube", "discord", "general"],
  "isp_hints": ["beeline", "rostelecom", "tis-dialog"],
  "capture": {
    "tcp_out": [80, 443, 2053, 2083, 2087, 2096, 8443],
    "udp_out": [443, 19294, 19344, 50000, 50100]
  },
  "filters": [
    {
      "proto": "udp", "ports": [443],
      "hostlist": ["lists/list-general.txt", "lists/list-general-user.txt"],
      "hostlist_exclude": ["lists/list-exclude.txt", "lists/list-exclude-user.txt"],
      "ipset": null,
      "payload": ["quic_initial"],
      "desync": [
        {"type": "fake", "opts": {"blob": "quic_google", "repeats": 6}}
      ]
    },
    {
      "proto": "udp", "ports": [[19294, 19344], [50000, 50100]],
      "filter_l7": ["discord", "stun"],
      "hostlist": null,
      "ipset": null,
      "payload": ["discord_ip_discovery", "stun"],
      "desync": [
        {"type": "fake", "opts": {"blob": "ACTIVE_DISCORD", "repeats": 6}}
      ]
    },
    {
      "proto": "tcp", "ports": [443],
      "hostlist": ["lists/list-google.txt"],
      "hostlist_exclude": ["lists/list-exclude.txt", "lists/list-exclude-user.txt"],
      "ipset": null,
      "payload": ["tls_client_hello"],
      "desync": [
        {"type": "multisplit", "opts": {"pos": [1], "seqovl": 681, "seqovl_pattern": "tls_google", "ip_id": "zero"}}
      ]
    }
  ],
  "raw_args": null
}
```

Семантика полей:
- `ports` — массив чисел (`[80, 443]`) или пар `[lo, hi]` (`[[19294, 19344], [50000, 50100]]`);
  `capture.tcp_out`/`capture.udp_out` — объединение портов всех фильтров; компилятор сам добавляет их в
  глобальные `--wf-tcp-out=`/`--wf-udp-out=` (или вычисляет union из `filters[].ports`); никаких
  `1024-65535` из GameFilter.
- `hostlist` — массив путей относительно каталога движка (`lists/...`), повторяется как отдельные `--hostlist=`;
  `hostlist_domains` — статический список (один `--hostlist-domains=`); `hostlist_exclude` — `--hostlist-exclude=`;
- `ipset` — `null` по умолчанию; ненулевое значение `{ "file": "lists/...", "approved": true }` только после
  явного разрешения (см. валидатор);
- `filter_l7` — `--filter-l7=discord,stun` (whitelisted значения: `http`, `tls`, `quic`, `wireguard`, `dht`, `discord`, `stun`, `unknown`);
- `payload` — массив типов (`tls_client_hello`, `http_req`, `quic_initial`, `discord_ip_discovery`, `stun`, `unknown`, `all`, `known`),
  компилируется в `--payload=` перед соответствующим `--lua-desync`; в примере задан на уровне фильтра (общий для
  всех шагов); при необходимости `payload`/`out_range`/`in_range` допускаются и на уровне элемента `desync[]`
  (переопределяют фильтр для последующих шагов, как в `manual.md`);
- `desync[]` — упорядоченный список шагов; `type` — whitelisted имя Lua-функции (`fake`, `multisplit`,
  `multidisorder`, `fakedsplit`, `fakeddisorder`, `hostfakesplit`, `udplen`, `syndata`, `send`, `quic_upgrade`,
  `drop`, `rst`, `wssize*` — только для соответствующих lua-библиотек); `opts`:
  - скаляр → `:key=value`; boolean `true` → `:key`; `false`/отсутствие → не выводится;
  - массив → значения через запятую (`pos=[1,"midsld"]` → `pos=1,midsld`);
  - значения проходят regex `^[A-Za-z0-9_.+-]+$` (плюс запятые для списков); запрещены `:` `@` `%` `#` `"` пробелы
    и переводы строк — защита от инъекции в формат `lua-desync=func:arg=val`;
  - `blob`/`seqovl_pattern` — только имена из `blobs.lua` + `fake_default_tls`/`fake_default_http`
    (плюс `zero4`, если компилятор сам добавит глобальный `--blob=zero4:0x00000000`, но лучше ограничиться
    именованными блобами из `blobs.lua`).

### 5.2 Правила компиляции в argv

1. **Запуск без shell:** `Command::new(<engine_dir>\\bin\\winws2.exe)` с массивом аргументов; cwd —
   `<engine_dir>\\bin` (как Flowseal `cd /d %BIN%`) либо `--chdir` без значения (EXEDIR=bin). Пути в аргументах —
   абсолютные (`<engine_dir>\\lua\\blobs.lua`, `<engine_dir>\\lists\\list-general.txt`) либо относительные от
   `bin` (`..\\lua\\...`, `..\\lists\\...`) — согласовать одно поведение; в feed хранить `lists/...`/`lua/...`
   относительно корня движка, компилятор разворачивает в абсолютные пути (движок ставится в ASCII-путь
   `%ProgramData%\\Perehod\\engines\\zapret\\<version>\\`, без пробелов/кириллицы/OneDrive).
2. **Глобальный префикс (до первого профиля):**
   - `--wf-tcp-out=<union TCP>` `--wf-udp-out=<union UDP>` (никаких `--wf-tcp/--wf-udp` — это синтаксис 1.10.4);
   - `--lua-init=@<engine_dir>\\lua\\blobs.lua` → `--lua-init=@<engine_dir>\\lua\\zapret-lib.lua` →
     `--lua-init=@<engine_dir>\\lua\\zapret-antidpi.lua` (строго в этом порядке; тот же релиз, что и EXE —
     `NFQWS2_COMPAT_VER_REQUIRED=6`);
   - при включённом YouTube WS: `--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@<...>\\wssize-compensate.lua
     --lua-init=@<...>\\wssize-retry.lua`; по умолчанию выключено;
   - опциональные `--blob=name:0xHEX` до профилей.
3. **Профили:** для каждого фильтра:
   - `--name=<id>` (ASCII, без пробелов/кавычек) → фильтры (`--filter-tcp=80,443` / `--filter-udp=443`,
     `--filter-l7=...`, `--hostlist=...`, `--hostlist-domains=...`, `--hostlist-exclude=...`, `--ipset=...` только
     при явном разрешении);
   - **flatten вместо шаблонов:** компилятор сам добавляет к каждому hostlist-профилю
     `--hostlist-exclude=<lists/list-exclude.txt>` и `.../list-exclude-user.txt` (аналог `--import=h`), к IP-профилям —
     `--ipset-exclude=...` (аналог `--import=i`); шаблоны `--template`/`--import` в генерируемый argv не выводить
     (меньше скрытой магии: по manual шаблоны не исполняются, списки при импорте дописываются, скаляры
     перезаписываются; ошибка в порядке `--new`/`--template` легко ломает весь запуск);
   - внутри профиля: `--payload=...` → `--out-range=...` → `--in-range=...` → `--lua-desync=...` в точном порядке
     шагов `desync[]`; каждый `--lua-desync` собирается как `type[:k=v|:flag...]`;
   - завершать профиль `--new` (между профилями; после последнего можно без `--new`, но единообразно — с `--new`).
4. **Дефолты winws2, которые компилятор обязан перекрыть явно:** `--payload=all`, `--in-range=x`, `--out-range=a`.
   Для каждого desync-шага всегда выводить `--payload=<...>` (даже если `all` — для читаемости и валидации);
   для «широких» профилей (`payload=all`, например GameFilter) всегда выводить `--out-range=-n2|-n3|-n4`
   (аналог `--dpi-desync-cutoff` winws1); `in-range` не включать без необходимости (`--in-range=x` по умолчанию).
5. **Пути/файлы:** `--lua-init=@...`, `--hostlist=...`, `--ipset=...` — отдельные argv-элементы; в Windows
   `Command` сам сделает корректное quoting. В `cmd`-эквиваленте (для документации/ручного запуска) пути с пробелами
   требуют кавычек (`@"..."` у Flowseal); в Rust-массиве кавычки не добавлять, `@` остаётся частью значения:
   `--lua-init=@C:\ProgramData\Perehod\engines\zapret\2.0.0\lua\blobs.lua`.
6. **`--ipset` по умолчанию не выводится вообще:** если `ipset=null`, IP-профили отсутствуют; никаких
   `--ipset="lists/ipset-all.txt"`, `--ipset-exclude` и GameFilter-профилей. Файл `lists/ipset-all.txt` в движке
   должен быть `203.0.113.113/32` (none), а не пустой (any).
7. **Валидатор профиля (до компиляции и в runtime при загрузке feed):**
   - запрет `raw_args != null` в feed (и вообще поля `raw_args` в рантайм-профиле; только debug-режим вне feed);
   - обязательный hostlist-фильтр (`hostlist`/`hostlist_domains`) для целевых сервисов (`youtube`, `discord`,
     `general`); исключение — только явно whitelisted узкие L7-профили (Discord Voice: `proto=udp`, фиксированные
     порты `19294-19344,50000-50100`, `filter_l7=["discord","stun"]`); решение за Директором;
   - запрет фильтров на protected-домены (`opencode.ai`, GitHub, Yandex, Госуслуги, Steam — см. PLAN §5): проверять
     `hostlist_domains` и эффективное содержимое всех hostlist-файлов (с учётом `^`/`!`-префиксов); при пересечении
     с protected-списком — ошибка компиляции; также требовать наличие protected-доменов в `hostlist-exclude`
     (или отдельном гарантированном exclude-файле, который компилятор добавляет сам);
   - ipset: `null` по умолчанию; `approved=true` только для узкого списка (лимит CIDR, запрет `0.0.0.0/0`, `::/0`,
     пустого файла = any, и списков с Cloudflare/Google/AWS-диапазонами без явного разрешения); `ipset-all.txt`
     с 0 байт или > N строк (например > 256 CIDR) отклонять;
   - whitelist `type` desync-функций и ключей `opts` (неизвестные → ошибка); проверка типов (числа, bool, enum);
     лимиты: `repeats` 1..12 (как в пресетах), `pos`/`seqovl`/`seqovl_pattern` в разумных границах; `blob` только
     из списка `blobs.lua` + `fake_default_*`;
   - запрет `..`/абсолютных путей и выхода за пределы `engine_dir` для `hostlist`/`ipset`/`lua`; расширения
     только `.txt`/`.lua`/`.bin`; файл существует; пути только ASCII, без пробелов/кавычек/`%`/`#`/`:`/переводов строк;
   - запрет значений с `:` `@` `%` `#` `"` `\n` в `lua-desync` (иначе ломается формат и возможна подстановка
     `%var`/`#var` из manual);
   - порты 1..65535, диапазоны `lo<=hi`, union `capture` не пуст; число профилей/аргументов ограничено (защита
     от переполнения командной строки Windows ~32k символов);
   - при компиляции проверять, что для каждого целевого сервиса профиль содержит hostlist, а в `capture` нет
     портов вне разрешённых (80/443/2053/2083/2087/2096/8443/TCP + 443/19294-19344/50000-50100/UDP).
8. **Изменяемость списков:** `winws2` автоматически перечитывает hostlist/ipset при изменении файлов (manual
   «Фильтрация по листам»), поэтому Perehod должен владеть файлами в `%ProgramData%\\Perehod\\engines\\...` и не
   позволять Flowseal-обновлениям менять их; иначе protected-исключения могут «поехать» без перезапуска.

---

## 6. Минимальный пример команды winws2 (не запускать)

Пример для ручной проверки владельцем (от администратора) на установленном движке 2.0.0 в
`C:\ProgramData\Perehod\engines\zapret\2.0.0\` — только hostlist, **без ipset**, **без GameFilter**, **без YouTube WS**.
В рамках Spike A команда **не запускалась**. Перед запуском владелец должен понимать, что WinDivert перехватывает
трафик и создаёт/использует службу драйвера; остановка — `Ctrl+C`/закрытие консоли или `taskkill /IM winws2.exe /F`,
затем проверка чистоты (§3.2). Для проверки синтаксиса/файлов можно предварительно (после установки движка) выполнить
`winws2.exe --dry-run <те же аргументы>` (manual: проверяет валидность аргументов и наличие файлов; Lua не проверяет).

```bat
cd /d C:\ProgramData\Perehod\engines\zapret\2.0.0\bin
winws2.exe ^
  --wf-tcp-out=80,443,2053,2083,2087,2096,8443 ^
  --wf-udp-out=443,19294-19344,50000-50100 ^
  --lua-init=@..\lua\blobs.lua ^
  --lua-init=@..\lua\zapret-lib.lua ^
  --lua-init=@..\lua\zapret-antidpi.lua ^
  --name="Domain_Quic" --filter-udp=443 ^
    --hostlist="..\lists\list-general.txt" --hostlist="..\lists\list-general-user.txt" ^
    --hostlist-exclude="..\lists\list-exclude.txt" --hostlist-exclude="..\lists\list-exclude-user.txt" ^
    --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=6 ^
  --new ^
  --name="Discord_Voice" --filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun ^
    --payload=discord_ip_discovery,stun --lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6 ^
  --new ^
  --name="Discord_Media" --filter-tcp=2053,2083,2087,2096,8443 --hostlist-domains=discord.media ^
    --hostlist-exclude="..\lists\list-exclude.txt" ^
    --payload=tls_client_hello ^
    --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google ^
  --new ^
  --name="Youtube" --filter-tcp=443 --hostlist="..\lists\list-google.txt" ^
    --hostlist-exclude="..\lists\list-exclude.txt" ^
    --payload=tls_client_hello ^
    --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero ^
  --new ^
  --name="Domain_TLS" --filter-tcp=80,443 ^
    --hostlist="..\lists\list-general.txt" --hostlist="..\lists\list-general-user.txt" ^
    --hostlist-exclude="..\lists\list-exclude.txt" --hostlist-exclude="..\lists\list-exclude-user.txt" ^
    --payload=tls_client_hello,http_req ^
    --lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda
```

Эквивалент для компилятора (argv, cwd = `...\bin`, без `cmd`-кавычек; пути можно сделать абсолютными):
```
winws2.exe
  --wf-tcp-out=80,443,2053,2083,2087,2096,8443
  --wf-udp-out=443,19294-19344,50000-50100
  --lua-init=@..\lua\blobs.lua
  --lua-init=@..\lua\zapret-lib.lua
  --lua-init=@..\lua\zapret-antidpi.lua
  --name=Domain_Quic --filter-udp=443
    --hostlist=..\lists\list-general.txt --hostlist=..\lists\list-general-user.txt
    --hostlist-exclude=..\lists\list-exclude.txt --hostlist-exclude=..\lists\list-exclude-user.txt
    --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=6
  --new
  --name=Discord_Voice --filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun
    --payload=discord_ip_discovery,stun --lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6
  --new
  --name=Discord_Media --filter-tcp=2053,2083,2087,2096,8443 --hostlist-domains=discord.media
    --hostlist-exclude=..\lists\list-exclude.txt
    --payload=tls_client_hello
    --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google
  --new
  --name=Youtube --filter-tcp=443 --hostlist=..\lists\list-google.txt
    --hostlist-exclude=..\lists\list-exclude.txt
    --payload=tls_client_hello
    --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero
  --new
  --name=Domain_TLS --filter-tcp=80,443
    --hostlist=..\lists\list-general.txt --hostlist=..\lists\list-general-user.txt
    --hostlist-exclude=..\lists\list-exclude.txt --hostlist-exclude=..\lists\list-exclude-user.txt
    --payload=tls_client_hello,http_req
    --lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda
```

Замечания к примеру:
- cwd=`bin` обязателен для относительных `..\lua\` и `..\lists\`; `blobs.lua` сам ищет `.bin` в `""`, `"bin/"`,
  `EXEDIR`, `EXEDIR/bin` — при `cwd=bin` и `EXEDIR=bin` фейки находятся;
- `--hostlist-exclude=..\lists\list-exclude.txt` содержит `yandex.*`, `gosuslugi.ru`, Steam и др. (но **не**
  `opencode.ai`/GitHub — protected-список Perehod должен добавлять свой exclude-файл);
- `Discord Voice` — намеренное исключение без hostlist (L7+порты); см. вопрос в §8;
- если нужен только один сервис (например, YouTube), достаточно оставить `Youtube` (и при необходимости `Domain Quic`).

---

## 7. Версии, SHA-256, лицензии, риски

### 7.1 Релиз 2.0.0 (GitHub API, 27.12.2026)

- Тег/страница: `https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.0`
- `published_at`: `2026-12-03T11:34:31Z`

| Asset | Размер | SHA-256 | Проверка |
|---|---:|---|---|
| `zapret-discord-youtube-2.0.0.zip` | 1 795 254 | `D684DD566FF286A4C4FC5615E06455058859F01E98142E2853468A9509AC3D70` | скачан в temp, хеш посчитан локально, совпал с digest GitHub API |
| `zapret-discord-youtube-2.0.0.rar` | 1 542 139 | `62967A19AF4662D7ACAD3B1E3CDFB476B9A22D0567A154C050E4ACD2BDD72F96` | **[не проверено]** взят digest GitHub API, файл не скачивался |
| `zapret-discord-youtube-2.0.0.tar.gz` | 1 766 465 | `9227BF569827CB7DEB9B36A0FCC63F1616539D25E23E18D1A1307E9C3F2366E3` | **[не проверено]** digest GitHub API, файл не скачивался |

URL: `https://github.com/Flowseal/zapret-discord-youtube/releases/download/2.0.0/zapret-discord-youtube-2.0.0.{zip,rar,tar.gz}`.
Локальная копия 1.10.4: `LOCAL_VERSION=1.10.4` в `service.bat`; release-ассет 1.10.4 не скачивался, SHA-256
установленного архива **[не проверено]**.

### 7.2 Лицензии

- `Flowseal/zapret-discord-youtube` `LICENSE.txt` **[онлайн]**: **MIT**, `Copyright (c) 2016-2026 bol-van` и
  `2024-2026 Flowseal`; дополнительно указано, что бинарники bol-van распространяются по MIT, а WinDivert —
  LGPLv3/GPLv2. GitHub API поле `license` показывает `Other/NOASSERTION` из-за дополнительного текста.
- `bol-van/zapret2` `docs/LICENSE.txt` **[онлайн]**: MIT, `Copyright (c) 2016-2026 bol-van`.
- `bol-van/zapret` `docs/LICENSE.txt` **[онлайн]**: MIT, `Copyright (c) 2016-2024 bol-van`.
- В release zip 2.0.0 `LICENSE.txt`/README отсутствуют — текст лицензии и copyright-уведомления нужно брать из
  репозитория и фиксировать в `docs/THIRD_PARTY.md` (требование MIT — сохранять copyright/permission notice при
  распространении бинарников).

### 7.3 Риски и ограничения

1. **Нестабильность API/пресетов Flowseal.** 1.10.4 → 2.0.0 сменил ядро (`winws.exe` → `winws2.exe` + Lua):
   аргументы `--dpi-desync-*`, `--wf-tcp/--wf-udp`, `--dpi-desync-cutoff` не совместимы с winws2; пресеты 2.0.0
   полностью переписаны на `--lua-init`/`--lua-desync`/`--template`/`--import`/`--payload`/`--out-range`.
   `PLAN.md` §7 прямо закладывает pinned-версии + адаптер + обновления feed.
2. **Связка EXE↔Lua по версии.** `zapret-lib.lua` требует `NFQWS2_COMPAT_VER==6`; любое смешивание файлов из
   разных релизов даёт `error("Incompatible NFQWS2_COMPAT_VER...")` и падение запуска. Пинить весь набор файлов
   (EXE + все Lua + `.bin` + списки) одним манифестом SHA-256.
3. **Непинованные обновления/сеть.** `service.bat` (1.10.4 и 2.0.0) обращается к
   `raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/.service/version.txt` и (при обновлении)
   `ipset-service.txt`, `hosts` с ветки `main`; `check_updates.enabled` включает фоновую проверку. `main` может
   измениться в любой момент → в Perehod не использовать `service.bat`, файлы движка и списков фиксировать
   версией/хешем.
4. **Права/антивирус/WinDivert.** Для `winws2`/WinDivert нужен администратор (загрузка драйвера); антивирусы
   ругаются/карантинят `WinDivert64.sys`; после Flowseal-удаления служба `WinDivert` может остаться; WinDivert
   конфликтует с античитами и другими перехватчиками (`GoodbyeDPI`, `discordfix_zapret`, `winws1`, `winws2`).
   Установка движка в `%ProgramData%\Perehod\engines\...` — только SYSTEM+Administrators ACL (Lua исполняется в
   процессе winws2 с правами администратора/службы, подмена Lua = повышение привилегий).
5. **Изменения системы.** `service.bat` включает `netsh interface tcp set global timestamps=enabled` и не
   откатывает; меняет `hosts` (YouTube/Discord), рекомендует Secure DNS/DoH; `Run Diagnostics` может чистить кэш
   Discord. Perehod: снапшот и откат timestamps/hosts, ничего не менять без явного действия пользователя.
6. **`ipset any`/GameFilter — footgun.** Локальный `C:\zapret` сейчас в `ipset any` (0 байт) и GameFilter `all`
   `1024-65535`; README сам предупреждает о проблемах с доступностью сайтов при `any`; широкий ipset на 443 +
   агрессивный desync — причина кейса OpenCode (`PLAN.md` §6). Обязательно: ipset off по умолчанию, hostlist-first,
   контрольные пробы, откат при красном контроле.
7. **Широкий `payload=all` и `out-range=a` по умолчанию в winws2.** Manual прямо предупреждает: в nfqws2/winws2
   по умолчанию `payload=all` и `out-range=a`, `in-range=x`; в отличие от winws1, никакой защиты «только TLS/HTTP»
   нет — если компилятор не выставит `--payload`/`--out-range`, Lua-функции будут молотить весь поток (CPU и риск
   поломки). Компилятор обязан явно выводить payload/range.
8. **Пути/кодировки.** `service.bat` проверяет кириллицу/OneDrive в пути; Flowseal-пресеты используют `%~dp0` и
   абсолютные пути; Lua-файлы не в UTF-8 (комментарии GBK) — не пересохранять; ставить в чистый ASCII-путь без
   пробелов, `blobs.lua` искать фейки по `EXEDIR`/cwd.
9. **YouTube WS по умолчанию в 2.0.0.** Включает `--wf-tcp-empty=1` (перехват пустых ACK, выше нагрузка на CPU),
   `--ipcache-hostname=1`, два доп. Lua-скрипта и профиль `GooglevideoWS` на `payload=all`; в 2.0.0 отсутствие
   `utils\youtube_ws.enabled` трактуется как `ws-disorder`. В Perehod по умолчанию выключать и тестировать отдельно.
10. **Windows ARM64.** Manual: `winws2` собран под cygwin x86_64; на Win11 ARM64 работает через эмуляцию x64 с
    неподписанным arm64-драйвером, на Win10 ARM64 — только 32-битный x86; вне целевой платформы Perehod (x64).
11. **Локальное наблюдение:** результаты `C:\zapret\utils\test results\test_results_2026-11-26_18-16-17.txt` —
    все Discord/YouTube проверки `ERROR` при OK на Google/Cloudflare; локальная установка, вероятно, нерабочая
    для целей (не перепроверялось, сеть не трогалась).

### 7.4 Что не проверено (границы Spike A)

- Запуск `winws.exe`/`winws2.exe` и любых `.bat` — запрещён условиями задачи; поэтому не проверены:
  фактическая установка/загрузка службы `WinDivert` драйвером WinDivert 2.2, имена/состояние служб после
  `winws2.exe`, скорость teardown, поведение `--dry-run` с Lua 2.0.0, реакция реального DPI.
- Не скачивались и не проверялись локально `.rar` и `.tar.gz` 2.0.0 (только digest API), release 1.10.4,
  содержимое `utils\test zapret.ps1` и `targets.txt` детально, `.service/ipset-service.txt` и `.service/hosts`.
- Не проверялись работа `quic_upgrade.lua`/`wssize-*.lua` на живом трафике и совместимость с конкретными
  антивирусами/античитами.
- Не проверялась работа `winws2` с путями, содержащими пробелы/кириллицу (рекомендация — только ASCII-путь).

---

## 8. Ссылки и открытые вопросы

Ссылки (проверены 27.12.2026, **[онлайн]**):
- Репозиторий: https://github.com/Flowseal/zapret-discord-youtube
- Релиз 2.0.0: https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.0
- API релиза: https://api.github.com/repos/Flowseal/zapret-discord-youtube/releases/latest
- Лицензия Flowseal: https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/LICENSE.txt
- README Flowseal: https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/README.md
- Версия: https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/.service/version.txt
- `bol-van/zapret2` manual (winws2/nfqws2, Lua, шаблоны, опции): https://raw.githubusercontent.com/bol-van/zapret2/master/docs/manual.md
- Лицензия `zapret2`: https://raw.githubusercontent.com/bol-van/zapret2/master/docs/LICENSE.txt
- `bol-van/zapret` readme (winws1, `--dpi-desync-*`): https://raw.githubusercontent.com/bol-van/zapret/master/docs/readme.md
- Лицензия `zapret`: https://raw.githubusercontent.com/bol-van/zapret/master/docs/LICENSE.txt
- WinDivert (документация/фильтры, упомянут в manual): https://reqrypt.org/windivert-doc.html
- Локальная копия: `C:\zapret` (1.10.4); временная распаковка 2.0.0:
  `C:\Users\gents\AppData\Local\Temp\opencode\zapret-2.0.0\extracted\zapret-discord-youtube-2.0.0\`

Открытые вопросы Директору:
1. **Discord Voice без hostlist:** разрешить whitelisted-исключение в валидаторе (UDP `19294-19344,50000-50100`,
   `filter_l7=discord,stun`) или требовать только hostlist-профили и пожертвовать голосом? Flowseal сам использует
   L7-профиль без hostlist/ipset — это узкий и безопасный вариант.
2. **Protected-exclude для OpenCode/GitHub:** в `list-exclude.txt` Flowseal нет `opencode.ai`/GitHub; компилятор
   должен сам добавлять Perehod-exclude-файл (или мы генерируем собственные списки в `engines\...\lists`)?
3. **YouTube WS и GameFilter:** подтвердить, что в MVP оба выключены (в 2.0.0 YouTube WS по умолчанию включён при
   отсутствии `youtube_ws.enabled`; нужно класть `mode=disabled` или не использовать `service.bat`-переменные).
4. **Target-версия:** рекомендую pin `2.0.0` (winws2 + Lua) с полным манифестом SHA-256; 1.10.4 оставить только
   как историческую справку (локальная копия нерабочая по тестам и в режиме `ipset any`).
