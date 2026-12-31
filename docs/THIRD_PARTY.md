# Perehod — сторонние компоненты, лицензии и пины

Дата фиксации: 27.12.2026. Бинари движков **не коммитятся** в git; они скачиваются установщиком/updater'ом по
pinned URL и проверяются по SHA-256 (hex в нижнем регистре; сравнение — constant-time/без учёта регистра).
Машиночитаемый список пинов — `assets/seed/engines.json` (схема — `docs/formats.md` §6).

Правила:
- Любой внешний файл ставится только из pinned URL (GitHub release tag / официальный сайт) и только если SHA-256
  совпал; иначе установка/обновление отменяется (fail-open: остаётся предыдущая версия или Direct).
- Вместе с движком в `%ProgramData%\Perehod\engines\<id>\<version>\` кладётся его `LICENSE`/`LICENSE.txt`
  (если в архиве его нет — берётся из репозитория того же тега и сохраняется рядом).
- Списки/конфиги движков, изменённые Perehod (например, `lists/ipset-all.txt` = `203.0.113.113/32`), живут там же,
  при обновлении движка перезаписываются заново; Flowseal `service.bat` не запускается.
- Секреты провайдеров (ключ/подписка INCY) в репозиторий и docs не попадают.

## 1. Движки и внешние бинарники

### 1.1 Flowseal zapret-discord-youtube (DPI-движок, `id: zapret`)

| Поле | Значение |
|---|---|
| Роль | DPI-обход: `winws2.exe` (zapret2) + Lua + WinDivert + списки |
| Версия / тег | **2.0.0** (release `published_at` 2026-12-03T11:34:31Z) |
| Commit тега | `7c8937de28e0cf6534e565f2ee3820450018e7f0` |
| Репозиторий | https://github.com/Flowseal/zapret-discord-youtube |
| URL ассета | https://github.com/Flowseal/zapret-discord-youtube/releases/download/2.0.0/zapret-discord-youtube-2.0.0.zip |
| Размер | 1 795 254 байт |
| SHA-256 | `d684dd566ff286a4c4fc5615e06455058859f01e98142e2853468a9509ac3d70` (скачан и сверен локально 27.12.2026) |
| Архив | zip, корень `zapret-discord-youtube-2.0.0/` → `bin/`, `lua/`, `lists/`, `utils/`, `general*.bat`, `service.bat` |
| Точка входа | `bin/winws2.exe` |
| Установка | `%ProgramData%\Perehod\engines\zapret\2.0.0\` (ACL SYSTEM+Administrators, ASCII-путь) |

Ключевые файлы внутри (для сверки целостности; полный набор хэшей — в `docs/research/zapret.md` §1.2):

| Файл | Размер | SHA-256 |
|---|---:|---|
| `bin/winws2.exe` | 657 408 | `9f25492575ff7c3f9e0d6211daac85704c309a0ca695423f0276d9ebde3156aa` |
| `bin/WinDivert.dll` | 47 616 | `16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0` |
| `bin/WinDivert64.sys` | 94 144 | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |
| `bin/cygwin1.dll` | 2 954 293 | `103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b` |
| `lua/blobs.lua` | 3 464 | `7442f8f32d4d72ef6b24b754f02c9dbba2e40b0c609865350178a21ac984b18e` |
| `lua/zapret-lib.lua` | 96 453 | `030c92f6b42d98348c4f7d2ffa1a27af6743baa0bb38fa45cc0a08d6b02ea150` |
| `lua/zapret-antidpi.lua` | 53 116 | `e4e07321921e8f28d2e93844d51674eddf1f9901d04f8f659ae06d589edd7ce7` |

Оговорки:
- `winws2.exe` и Lua жёстко связаны (`zapret-lib.lua`: `NFQWS2_COMPAT_VER_REQUIRED=6`) — обновлять только целиком
  из одного релиза.
- 1.10.4 (`C:\zapret`) не используется: ядро `winws.exe`, другой синтаксис, локально `ipset any` + GameFilter `all`.
- В release zip нет `LICENSE.txt`/README — текст лицензии берётся из репозитория того же тега и кладётся рядом с
  движком.

**Лицензия.** MIT: `Copyright (c) 2016-2026 bol-van`, `Copyright (c) 2024-2026 Flowseal` (`LICENSE.txt` репозитория
Flowseal; GitHub API показывает `Other/NOASSERTION` из-за дополнительного текста). Ядро `bol-van/zapret2` — MIT
(`Copyright (c) 2016-2026 bol-van`). В составе также **WinDivert** (`WinDivert.dll`, `WinDivert64.sys`) — отдельная
лицензия LGPLv3/GPLv2 (см. оговорку в `LICENSE.txt` Flowseal; текст WinDivert сохраняется в его поставке/рядом).
Обязательство MIT — сохранять copyright/permission notice при распространении бинарников (кладём `LICENSE.txt`).

### 1.2 sing-box (VPN-фолбэк, `id: sing-box`)

| Поле | Значение |
|---|---|
| Роль | Proxy/TUN-движок: VLESS/VMess/Trojan/Shadowsocks/Hysteria2/SOCKS/HTTP/WireGuard-endpoint |
| Версия / тег | **v1.14.11** (релиз 23.12.2026) |
| Commit тега | `dd41fd809165ededc39f55d8017713cc7a223b30` |
| Репозиторий | https://github.com/SagerNet/sing-box |
| URL ассета | https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-windows-amd64.zip |
| Размер | 31 399 608 байт |
| SHA-256 | `8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405` |
| Архив | zip, корень `sing-box-1.14.11-windows-amd64/` → `sing-box.exe`, `libcronet.dll`, `LICENSE` |
| Точка входа | `sing-box.exe` |
| Установка | `%ProgramData%\Perehod\engines\sing-box\1.14.11\` |

Оговорки:
- `wintun.dll` в архиве **отсутствует** — поставляется отдельно (см. §1.3) и копируется рядом с `sing-box.exe`
  при установке.
- Только официальная сборка (lite gRPC, стандартный uTLS, без kcp/xhttp; WG — только `endpoints[]`).

**Лицензия.** GNU GPL v3 + дополнительное условие: запрещено использовать имя sing-box или подразумевать связь с
приложением без предварительного согласия (`LICENSE` в архиве/репозитории). Обязательства GPL при распространении
бинаря: сохранить `LICENSE`, предоставить ссылку на исходный код именно этой версии (тег `v1.14.11`,
`https://github.com/SagerNet/sing-box/tree/v1.14.11`), не выдавать производное за sing-box. Мы не модифицируем и не
переименовываем бинарь, только скачиваем pinned-релиз.

### 1.3 Wintun (`id: wintun`, для TUN sing-box, M2)

| Поле | Значение |
|---|---|
| Роль | TUN-драйвер Windows для `tun` inbound sing-box (`wintun.dll`, amd64) |
| Версия | **0.14.1** (актуальная на wintun.net на 27.12.2026) |
| Источник | https://www.wintun.net/ (исходники: https://git.zx2c4.com/wintun) |
| URL ассета | https://www.wintun.net/builds/wintun-0.14.1.zip |
| Размер | 750 540 байт |
| SHA-256 zip | `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51` (совпал с указанным на сайте; проверен локально) |
| Нужный файл | `wintun/bin/amd64/wintun.dll` — 427 552 байт, SHA-256 `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |
| Прочее в архиве | `LICENSE.txt` (5 431 B), `README.md`, `bin/{amd64,x86,arm,arm64}/wintun.dll`, `include/wintun.h` |
| Установка | `%ProgramData%\Perehod\engines\wintun\0.14.1\`; при старте TUN `wintun.dll` копируется рядом с `sing-box.exe` |

**Лицензия.** Исходники Wintun — GPL-2.0. **Предсобранные подписанные DLL** распространяются по отдельной
«Prebuilt Binaries License» (WireGuard LLC, текст в `LICENSE.txt` архива): разрешено использовать и распространять
только вместе с другим ПО, использующим Wintun через `wintun.h` (Permitted API); нельзя декомпилировать/модифицировать,
перепродавать отдельно, использовать имена WireGuard/Wintun для продвижения. `LICENSE.txt` кладём рядом с DLL.

### 1.4 tg-ws-proxy (Telegram-мост, `id: tg-ws-proxy`)

| Поле | Значение |
|---|---|
| Роль | Локальный MTProto-прокси для Telegram Desktop (текст/медиа) |
| Версия / тег | **v1.12.0** (23.11.2026, immutable) |
| Commit тега | `3fc8b9ee984fc36f52d59b2323735dc8d681864d` |
| Репозиторий | https://github.com/Flowseal/tg-ws-proxy |
| URL ассета | https://github.com/Flowseal/tg-ws-proxy/releases/download/v1.12.0/TgWsProxy_windows.exe |
| Размер | 21 843 941 байт |
| SHA-256 | `859575ced24c65fadfa189bef8c75611f3f0a149633e553320434625fa84d67a` (digest GitHub API; локально сверить при первой загрузке) |
| Запасной ассет | `TgWsProxy_windows_7_64bit.exe` — 17 833 293 B, `da923b8834e51304cdf70d4bd34da6f6ffad0ed8dfab500c9b3489b42bc55b4a` (при ложных срабатываниях AV) |
| Формат | PyInstaller onefile, tray-GUI без CLI/API; Python внутри, внешние зависимости не нужны |
| Установка | `%ProgramData%\Perehod\engines\tg-ws-proxy\1.12.0\`; данные/логи — `%LocalAppData%\Perehod\tg-ws-proxy\` |

**Лицензия.** MIT, `Copyright (c) 2026 Flowseal` (`LICENSE` репозитория). Кладём `LICENSE` рядом с exe.
Зеркало SourceForge (`sourceforge.net/projects/tg-ws-proxy.mirror`) не пиннится по SHA-256 и как источник
не используется.

### 1.5 incy-link-encoder (алгоритм `crypt1`, без вендоринга)

| Поле | Значение |
|---|---|
| Роль | Публичный алгоритм/KDF для расшифровки `incy://crypt1/…` (реализуем в Rust сами) |
| Версия / commit | v1.3.0, `455f00c34fa28d99b974bb30e9254b9f56fd7337` (23.08.2026) |
| Репозиторий | https://github.com/INCY-DEV/incy-link-encoder (npm `@incy/link-encoder`) |
| Лицензия | MIT (README) |
| Что берём | только константы KDF (seed-строки `"incy"+"deep"+"crypt1"+"v2026.06"`, срезы `incy_assets_a.bin[1024..1056]`, `incy_assets_b.bin[2048..2080]`), fingerprint `b6bf708471cc90043232967660aade86a50b4e57929db2e53c5fa34db624c08c` и тест-вектор; ассеты/код в репозиторий не копируем |

Ключ `crypt1` публичный — это обфускация, не защита секрета (подробнее `docs/research/incy.md` §2.5).

### 1.6 Документация INCY (без лицензии)

`https://github.com/INCY-DEV/incy-docs` (commit `f49d3860849f9d046946e05a9d17cd4e0599330e`, 25.12.2026), сайт
`https://docs.incy.cc`. В репозитории на этом коммите **нет файла лицензии** — только цитируем/ссылаемся в
`docs/research/incy.md`, ничего не копируем в репозиторий. Клиенты INCY не встраиваем и не модифицируем.

### 1.7 Списки покрытия (M3)

| Источник | Назначение | Лицензия/пин |
|---|---|---|
| `Flowseal/zapret-discord-youtube` `lists/` (в составе 2.0.0) | `list-general.txt`, `list-google.txt`, `list-exclude.txt`, `ipset-exclude.txt` | В составе MIT-релиза zapret 2.0.0; перечень файлов фиксируется манифестом движка |
| Re:filter (~81 тыс. правил) | общие списки домен/IP для M3 | Пин версии/SHA-256 и лицензия — фиксируются в M3 при добавлении (в M0 не скачивалось) |
| geosite/geoip (sing-box rule-set `.srs`) | общие списки для sing-box route (`M3`) | Пин и лицензия (обычно из соответствующих репозиториев) — в M3 |
| `protected-exclude.txt` (собственный) | исключения protected-доменов (opencode.ai, GitHub, Yandex, Госуслуги, Steam) | Генерируется Perehod, живёт в `engines/zapret/<ver>/lists/` |

## 2. Rust-крейты (Cargo)

Прямые зависимости объявлены в `Cargo.toml` (`[workspace.dependencies]`): `serde`, `serde_json`, `thiserror`,
`anyhow`, `tokio`, `tracing`, `tracing-subscriber`, `tracing-appender`, `windows`, `windows-service`, `reqwest`
(rustls), `sha2`, `hex`, `ed25519-dalek`, `eframe`, `egui`, `tray-icon`, `image`. Их транзитивные лицензии
(в основном MIT/Apache-2.0/BSD/MPL-2.0; `windows` — MIT/Apache-2.0) фиксируются перед публичным релизом (M3) через
`cargo-about`/`cargo-deny` и отдельный файл-отчёт; на M0 полный аудит не проводился. Никаких GPL-крейтов в
зависимостях не заявлено.

**M6.1 (T6.1.5, DoH-клиент DNS-бенчмарка; разрешено владельцем/Директором по спайку S3):** добавлены
`rustls = 0.23.49` (Apache-2.0 OR ISC OR MIT; `default-features=false`, features `ring`/`std`/`tls12`) и
`webpki-roots = 1.0.12` (CDLA-Permissive-2.0). Новые транзитивные пакеты в `Cargo.lock`:
`rustls-pki-types 1.16.0` (MIT OR Apache-2.0), `rustls-webpki 0.103.17` (ISC), `subtle 2.6.1` (BSD-3-Clause);
`ring`/`zeroize`/`untrusted`/`once_cell` уже были в lock. `reqwest` в DoH-клиенте не используется (только
`rustls` + TCP + HTTP/1.1 вручную).

**M8 Phase 0 (crates/mobile-core, T8.0.1):** собственный код проекта, распространяется под **GPL-3.0** (уведомление в `crates/mobile-core/LICENSE`); будущий libbox/sing-box v1.14.11 (GPLv3 + доп. условие) в крейт не входит и появится на этапе Android/iOS-приложений.

## 3. Что не коммитим

- Бинари движков (`winws2.exe`, `sing-box.exe`, `wintun.dll`, `TgWsProxy_windows.exe` и любые их архивы).
- Секреты (ключ/подписка INCY, токены, `secret` tg-ws-proxy, HWID).
- Кэш распакованных движков из temp (`%TEMP%\opencode\...`) — только для исследований, в git не входит.

## 4. Ссылки

- `docs/research/zapret.md` — Flowseal 2.0.0, файлы, аргументы, лицензии.
- `docs/research/incy.md` — sing-box 1.14.11, `crypt1`, INCY.
- `docs/research/tg-ws-proxy.md` — tg-ws-proxy 1.12.0.
- `assets/seed/engines.json` — машинный манифест пинов.
- `https://github.com/Flowseal/zapret-discord-youtube/blob/2.0.0/LICENSE.txt`
- `https://raw.githubusercontent.com/SagerNet/sing-box/v1.14.11/LICENSE`
- `https://www.wintun.net/` (архив 0.14.1 и `LICENSE.txt` внутри)
- `https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/v1.12.0/LICENSE`
