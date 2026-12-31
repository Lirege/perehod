# perehod-mobile-core

Общее мобильное ядро Perehod (Android/iOS/desktop): чистый Rust без
Windows-зависимостей, переиспользует `perehod-common` и
`perehod-core::subscription`. Сеть ядро не использует: приложение само скачивает
ответ подписки, ядро декодирует `incy://crypt1/…`, разбирает ссылки/JSON/ответ и
собирает мобильный JSON-конфиг sing-box 1.14.11 (`tun`, DoH через `proxy`,
`route.final = "direct"`, правила direct/proxy/Telegram CIDR).

## API (Rust)

- `decode_incy(input)` / `perehod_mobile_decode_incy` — локальное декодирование
  `incy://crypt1/…` (без сети); вход — ссылка или JSON `{"incy_key":"…"}`.
- `parse_subscription_json(input)` / `perehod_mobile_parse_subscription` — разбор
  локальной подписки: `{"incy_key":"…"}`, `{"links":[…]}`,
  `{"singbox_json":{…}}`, `{"response":{"url","status","headers","body"}}`
  (в т.ч. `incy_key` + `response`).
- `build_mobile_config(servers, &MobileOptions)` /
  `perehod_mobile_build_config` — сборка мобильного конфига sing-box;
  JSON-запрос: `{"servers":[…ProxyServer…],"options":{…}}`, при успехе
  возвращается сам JSON-конфиг, при ошибке `{"ok":false,"error":"…"}`.
- `redact_text_safe(text)` / `perehod_mobile_redact` — редакция секретов.
- `perehod_mobile_version`, `perehod_mobile_free_string` — версия и освобождение
  строк C ABI (все строки, возвращённые `perehod_mobile_*`, освобождаются
  `perehod_mobile_free_string`).

Форматы JSON-ответов и C-прототипы — в `include/perehod_mobile.h` и этом
README. Ошибки: `{"ok":false,"error":"…"}` без секретов/тел; паника не
пересекает FFI (`catch_unwind`).

### `MobileOptions`

```json
{
  "direct_domains": ["gosuslugi.ru", "github.com", "opencode.ai", "yandex.ru", "yandex.net", "steamcommunity.com"],
  "proxy_domains": ["youtube.com", "googlevideo.com", "ytimg.com", "discord.com", "discordapp.com", "discord.gg", "twitch.tv", "instagram.com", "cdninstagram.com", "fbcdn.net", "telegram.org", "t.me"],
  "telegram_cidrs": ["91.105.192.0/23", "…"],
  "custom_proxy_domains": [],
  "doh_server": "dns.google",
  "mtu": 1500
}
```

- Отсутствующие поля берут значения по умолчанию (списки из шаблона,
  `TELEGRAM_CIDRS`, `dns.google`, MTU 1500); явно переданный список (включая
  пустой) заменяет дефолт; `custom_proxy_domains` всегда добавляется к
  `proxy_domains`.
- Домены нормализуются (trim, нижний регистр, без схемы/пути/порта/`*.`/`www.`/
  завершающих точек, ASCII, ≤ 253 символов, TLD ≥ 2 букв). Невалидные элементы
  и входы с признаками секретов (учётные данные `@`, не-HTTP схемы) отбрасываются;
  в каждом списке не больше 200 уникальных доменов. CIDR проверяются (невалидные
  отбрасываются, ≤ 200). `doh_server`/`mtu` (576..=9000) — ошибка при некорректном
  значении.
- Без серверов сборка конфига возвращает ошибку (`NoServers`).

## Сборка

Хост (тесты/библиотека):

```powershell
cargo test --offline -p perehod-mobile-core
cargo build --offline -p perehod-mobile-core
```

Артефакты: `cdylib` (`perehod_mobile_core.dll` / `.so`), `staticlib`
(`perehod_mobile_core.lib` / `libperehod_mobile_core.a`), `rlib`.

Android (нужны rustup-таргеты и NDK r28 clang; API ≥ 24):

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
export CC_aarch64_linux_android="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang"
export AR_aarch64_linux_android="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
cargo build --release --offline --target aarch64-linux-android -p perehod-mobile-core
# libperehod_mobile_core.so -> app/src/main/jniLibs/arm64-v8a/
```

iOS (только macOS + Xcode; `ring` требует clang Xcode):

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo build --release --offline --target aarch64-apple-ios -p perehod-mobile-core
# libperehod_mobile_core.a -> линкуется в App/Extension (PacketTunnelProvider)
```

Заголовок `include/perehod_mobile.h` импортируется в Swift через bridging
header/modulemap; для Android рекомендуется тонкий JNI-shim (C или отдельный
крейт позже), строки из C ABI декодировать как стандартный UTF-8.

## Лицензия и sing-box/libbox

- `perehod-mobile-core` — **GNU GPL v3** (см. `LICENSE`).
- Мобильные приложения Perehod, использующие `libbox` (sing-box v1.14.11,
  GPL-3.0 + доп. условие), являются производными под GPL-3.0; имя «sing-box» и
  ассоциация с SagerNet не используются.
- **`libbox`/sing-box в этот крейт не входит** и не линкуется в него: приложение
  (или CI) собирает `libbox.aar`/`Libbox.xcframework` из тега `v1.14.11`
  отдельно и передаёт JSON-конфиг в `CommandServer.startOrReloadService`.
- Секреты подписки в конфиге/серверах не логируются; файл экспорта
  (`perehod-mobile.json`) содержит UUID/пароли/ключи — не пересылайте его
  третьим лицам.
