# S9/S10 — мобильное ядро (libbox, mobile-core, сборка) и iOS/сторы/лицензии

- **Дата/время:** 31.12.2026, ~18:30–20:50 (местное время, UTC+2). **Автор:** субагент-исследователь (спайки S9/S10 из `.director/MOBILE_PLAN.md`).
- **Среда:** Windows 11 x64; `rustc/cargo 1.100.1`, установлен только target `x86_64-pc-windows-msvc`; `java` в PATH —
  Oracle JRE `1.8.0_401` (не JDK 17); `JAVA_HOME`/`ANDROID_HOME`/`ANDROID_SDK_ROOT` пусты; `go`, `adb`, `gradle` отсутствуют.
  Служба `perehod-daemon`, сеть и установленный `sing-box` в `C:\ProgramData\Perehod\engines\` не затрагивались.
- **Что делалось:** чтение репозитория и исходников `SagerNet/sing-box` тега `v1.14.11` (sparse-клон в temp), клиентов
  `sing-box-for-android`/`sing-box-for-apple` (коммиты из submodule тега `v1.14.11` и HEAD), документации Apple/GitHub/сторов
  (iTunes lookup API), прототип `mobile-core` в temp и проверка JSON через временный `sing-box.exe 1.14.11` из прошлого
  спайка (`%LOCALAPPDATA%\Temp\opencode\incy-research\sbexe\...`).
- **Ограничения:** тулчейны не устанавливались; Go/NDK/Xcode-сборка не выполнялась; живых Android/iOS-устройств нет;
  сетевые проверки на телефоне не выполнялись. В репозитории изменён только этот файл (в рабочем дереве на момент
  работы были незакоммиченные изменения других задач — не трогались).
- **Временные материалы:** `%LOCALAPPDATA%\Temp\perehod-diag\m8-spikes\` (`sing-box-src\`, `sfa\`, `sfapple\`,
  `mobile-core-proto\`, `mobile-template.json`, `mobile-template-windows-fields.json`, `release-v1.14.11.json`).

---

## 1. Вердикты S9/S10

| Направление | Вердикт | Реально проверено | По коду/докам (не проверено запуском) |
|---|---|---|---|
| **S9 libbox** (Android AAR / Apple xcframework) | **Go с ограничениями**: готовых артефактов нет — собирать из тега `v1.14.11` | В репозитории/релизе тега: `experimental/libbox`, `cmd/internal/build_libbox`, `ffi.json`, CI-workflow; среди 164 ассетов релиза `v1.14.11` **нет** `libbox.aar`/`Libbox.xcframework`; NuGet `SagerNet.Libbox` — 404 | Сборка в CI sing-box: Go 1.26.12 + `github.com/sagernet/gomobile@v0.1.13` + NDK r28 (`28.0.13004108`) + JDK 17 (Android); macOS + Xcode (Apple); вручную не собирали |
| **S9 Phase 0: экспорт sing-box JSON** | **Go** | В `crates/core/src/subscription` уже есть `build_config`, `outbound_to_json`, `endpoint_to_json`; мобильный шаблон в temp прошёл `sing-box check` и `format` (1.14.11, exit 0) | Импорт локального JSON в SFA/SFI подтверждён кодом клиентов; живой импорт на устройстве — за владельцем |
| **S9 mobile-core / FFI** | **Go** (C ABI/JSON без новых крейтов) | Прототип в temp: `perehod-common` + `perehod-core` собрались без изменений; C ABI-функции, 2/2 теста (вектор `crypt1`, ссылки→конфиг, redaction), release-DLL 1,16 МБ, вызов через P/Invoke; конфиг прототипа прошёл `sing-box check` | Кросс-сборка под Android/iOS не проверялась (нет targets/NDK/Xcode); `ring` требует C-компилятор NDK/Xcode |
| **S9 Android-сборка** | **Go с ограничениями**: CI (`ubuntu-latest`) реалистичен; локально — установка ~2,5–4 ГБ тулчейнов | Состояние машины (нет JDK 17/SDK/NDK/Go/adb); официальный workflow SFA/libsbox | Реальный билд APK/`libbox.aar` не запускался; живой QA — только владелец с телефоном |
| **S10 iOS / сторы / GPL** | **Go с ограничениями**: Phase 0 работает на iPhone уже сейчас; нативное приложение — только с Mac + Xcode + Apple Developer Program (организация, 99 $/год); App Store — под вопросом (GPLv3 + 5.4 + законы РФ) | iTunes lookup: `sing-box MT` (id 6785326793) бесплатен и найден в RU-сторе (v1.14.15, 29.12.2026, iOS 15+); импорт локального JSON в SFI/SFA есть в коде; лимиты GitHub Actions и гайдлайн 5.4 | Реальный App Review, выдача Network Extension entitlement, работа на устройстве — не проверялись |
| **WARP/Telegram на мобильных** | **WARP — позже (M8.2), Telegram — Go** | `endpoint_to_json` уже формирует WireGuard-endpoint для sing-box; S2: WG WARP (UDP 2408) в сети владельца не проходит, MASQUE (`usque`) — проходит | WARP-MASQUE на мобильных отдельным спайком; Telegram — через `ip_cidr`/домены в proxy |

---

## 2. libbox (sing-box v1.14.11)

### 2.1 Версия, репозиторий, лицензия

| Поле | Значение |
|---|---|
| Репозиторий / тег | `https://github.com/SagerNet/sing-box`, тег **`v1.14.11`**, commit **`dd41fd809165ededc39f55d8017713cc7a223b30`** (23.12.2026; релиз опубликован `2026-12-23T10:07:38Z`) |
| Где лежит libbox | `experimental/libbox/` прямо в репозитории `sing-box` (отдельного репо `sing-box-for-android/libbox` нет; клиенты подключены как submodule `clients/android` → `SagerNet/sing-box-for-android@7c8204b4ae8dcb27b58c549ab5c37984d7703682`, `clients/apple` → `SagerNet/sing-box-for-apple@072d7c659d0500173d3edc8a915a8e5a3954a127`) |
| Лицензия | **GNU GPL v3 + доп. условие** (`LICENSE`, 791 Б): *«In addition, no derivative work may use the name or imply association with this application without prior consent.»* SFA README дополнительно: форки не должны публиковаться в F-Droid/сторах под исходным именем |
| Go | `go.mod`: `go 1.26.0`; CI пин `1.26.12`; сборка 1.14: `with_gvisor`, `with_quic`, `with_wireguard`, `with_utls`, `with_naive_outbound`, `with_clash_api`, `http2legacy`, `badlinkname`, `tfogo_checklinkname0` (Android — плюс `with_usbip`, `with_openvpn`, `with_openconnect`, `with_tailscale` без части подсистем; Apple — плюс `with_dhcp`, `grpcnotrace`) |

**Следствие лицензии:** статическая/динамическая линковка libbox в наше приложение делает всё приложение производным
GPL v3 → исходники приложения и `mobile-core` открываем под GPL-3.0, кладём `LICENSE` sing-box и ссылку на тег;
имя «sing-box» и ассоциацию с SagerNet не используем. Для App Store см. §6 (юридический риск, как у VLC 2011).

### 2.2 Как собирают официальные клиенты

В теге `v1.14.11` (`cmd/internal/build_libbox/main.go`, `ffi.json`, `.github/workflows/build.yml`, `Makefile`):

- **Инструменты:** `make lib_install` = `go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.13` и `.../gobind@v0.1.13`
  (форк gomobile от SagerNet, не `golang.org/x/mobile`). Далее `go run ./cmd/internal/build_libbox -target android|apple -platform <os/arch>`.
- **Android:** `gomobile bind -target android/<arch> -androidapi 24 -javapkg=io.nekohasekai -libname=box` (+ `-tags ...`),
  собирается `libbox.aar` (main, API 24, `ffi.json`: `min_sdk 23`) и `libbox-legacy.aar` (API 21, без `with_naive_outbound`).
  В CI — матрица по ABI (`386`, `amd64`, `arm`, `arm64`) на `ubuntu-latest`, затем `go run ./cmd/internal/merge_aar` склеивает AAR.
  Требования: Go 1.26.x, JDK 17 (`build_libbox` проверяет, что `java --version` содержит `openjdk 17`), Android SDK
  (файл `licenses/android-sdk-license`), **NDK `28.0.13004108` (r28)**; `build_shared/sdk.go` жёстко ищет эту версию NDK.
- **Apple:** `gomobile bind -target ios/arm64 -libname=box -tags-not-macos=with_low_memory -iosversion=15.0 -macosversion=13.0 -tvosversion=17.0`,
  затем `cmd/internal/merge_apple_xcframework`; в CI — раннер **`xcode-27`** и патч Go (`.github/patch_go_for_ios.sh` —
  детект ARM64-фич `internal/cpu` для iOS); в `ffi.json` целимся в `ios/arm64`, `ios/simulator/arm64`, `ios/simulator/amd64`,
  tvOS/macOS. Для нашего MVP достаточно `ios/arm64` (+ симулятор по желанию).
- **`with_naive_outbound`** (CGO) требует Chromium/cronet: на Android — NDK, на Apple — Xcode (`build-from-source.md`). Это
  главная причина «тяжести» gomobile-сборки; для Perehod Naive не нужен — можно собрать **урезанный набор тегов**
  (`with_gvisor,with_quic,with_wireguard,with_utls,http2legacy,badlinkname,tfogo_checklinkname0`, возможно `with_dhcp` на Apple)
  и сильно уменьшить размер/время сборки, но это отход от официального AAR (проверять `checkConfig` и TUN на устройстве).
- **Готовых AAR/xcframework нет:** в релизе `v1.14.11` 164 ассета — только APK `SFA-1.14.11-*.apk` (arm64-v8a 37 727 920 Б,
  armeabi-v7a 37 615 958 Б, x86 40 726 658 Б, x86_64 39 744 155 Б, universal 130 553 253 Б; legacy-android-5 32–109 МБ),
  `SFI-1.14.11-iphoneos-arm64*.deb` (jailbreak, ~30,5 МБ), macOS pkg, Windows exe, Linux-пакеты и CLI-бинарники.
  Пакета `SagerNet.Libbox` на nuget.org нет (404), официальных Maven/JitPack-артефактов не найдено → **собирать из тега**.
- **Версии SFA на v1.14.11** (для ориентации): `compileSdk/targetSdk = 37`, `minSdk = 24` (legacy 21), `ndkVersion 28.0.13004108`,
  Gradle `9.7.0`, AGP `9.3.1`, Kotlin `2.4.21`, Compose BOM `2026.12.00`, JVM target 17.
  (В `.director/MOBILE_PLAN.md` указаны NDK r27 и platform 35 — по факту тега актуальны **NDK r28 и SDK 37**.)

### 2.3 API libbox v1.14.11 (gobind; Java-пакет `io.nekohasekai.libbox`, ObjC-префикс `Libbox`)

- **`Setup(SetupOptions)`** / `ReloadSetupOptions`: `BasePath`, `WorkingPath`, `TempPath`, `FixAndroidStack`,
  `CommandServerListenPort` (0 — авто), `CommandServerSecret`, `LogMaxLines`, `Debug`, `CrashReportSource`, `AppVersion`,
  `AppMarketingVersion`, `OomKillerEnabled/OomKillerDisabled/OomMemoryLimit/PowerReportEnabled`, `PlatformMetadata`.
- **`PlatformInterface`** (27 методов): `LocalDNSTransport`, `UsePlatformAutoDetectInterfaceControl`, `AutoDetectInterfaceControl(fd)`,
  **`OpenTun(TunOptions) (fd, error)`**, `FindConnectionOwner`, `StartDefaultInterfaceMonitor`/`Close...`, `GetInterfaces`,
  `UnderNetworkExtension`, `UnderAppStore`, `IncludeAllNetworks`, `ReadWIFIState`, `ClearDNSCache`, `SendNotification`/`Cancel...`,
  `StartNeighborMonitor`/`Close...`, `RegisterMyInterface`, `UsePlatformShell`/`CheckPlatformShell`/`OpenShellSession`,
  `LookupUser`, `LookupSFTPServer`, `ReadSystemSSHHostKey`, `TailscaleHostname`, `UsePlatformBridge`/`CreateBridge`.
  Большинство на Android/iOS — заглушки; ключевые — `OpenTun`, монитор интерфейсов, `FindConnectionOwner` (Android per-app), DNS.
- **`CommandServer`**: `NewCommandServer(handler CommandServerHandler, platformInterface)`, `Start()`, `Close()`,
  **`StartOrReloadService(configContent string, options *OverrideOptions)`**, `CloseService()`, `Pause/Wake/ResetNetwork...`;
  `OverrideOptions{AutoRedirect bool; IncludePackage, ExcludePackage StringIterator}`. Внутри — локальный gRPC-сервер
  (`google.golang.org/grpc`, опциональный заголовок `x-command-secret`). **`CommandClient`** (`NewCommandClient` /
  `NewStandaloneCommandClient`) — для UI: статус, логи, соединения, группы/выбор outbound, переключение профиля.
- **Вспомогательное:** `CheckConfig`/`ParseConfig`/`FormatConfig`, `HasTunInbound`, `GenerateConfigSchema`, `Version()`,
  `GoVersion()`, `AvailablePort`, `RandomHex`; `TunOptions` (inet4/6-адреса/маршруты, `dnsMode`, `dnsServerAddress`, `mtu`,
  `autoRoute`, `strictRoute`, `includePackage`/`excludePackage`, `httpProxy...`); `Tun` → `tun.New` (sing-tun).
- **Как устроены официальные клиенты:**
  - **SFA (Android):** `VPNService : VpnService(), PlatformInterfaceWrapper`; `openTun(options)` строит `VpnService.Builder()`
    (`setSession`, `setMtu`, `addAddress`, `addDnsServer` при `autoRoute && dnsMode != disabled`, `addRoute`/`excludeRoute`
    (API 33+) или route-ranges, `addAllowedApplication`/`addDisallowedApplication`, `setHttpProxy`, `allowBypass`), `establish()`
    → fd. `BoxService` (foreground service) вызывает `newCommandServer(this, platformInterface)` и `startOrReloadService(content, OverrideOptions)`,
    UI общается через `CommandClient`; в `OverrideOptions` пробрасываются `autoRedirect` и per-app списки.
  - **SFI (Apple):** `PacketTunnelProvider : ExtensionProvider : NEPacketTunnelProvider`; `newCommandServer(platformInterface, platformInterface)`,
    `commandServer.start()`, `startOrReloadService(configContent, options: OverrideOptions)`; `ExtensionPlatformInterface.openTun`
    собирает `NEPacketTunnelNetworkSettings` (`NEDNSSettings(servers:)`, `NEIPv4Settings`/`NEIPv6Settings` с `includedRoutes`/
    `excludedRoutes`, subnet masks/prefixes) и вызывает `setTunnelNetworkSettings`.
  - **Entitlements SFI:** `Extension.entitlements`: `com.apple.developer.networking.networkextension = [packet-tunnel-provider]`,
    `...networking.multicast`, `...networking.wifi-info`, `app-sandbox`, `application-groups`, `network.client/server`,
    `personal-information.location`; `SFI.entitlements`: iCloud-контейнеры + `packet-tunnel-provider` + App Groups.
    (Для нашего MVP достаточно `packet-tunnel-provider` + App Groups; multicast/wifi-info/iCloud не нужны.)

### 2.4 Размер (оценка; сборка не выполнялась)

| Артефакт | Размер | Источник |
|---|---:|---|
| `SFA-1.14.11-arm64-v8a.apk` | 37,7 МБ | релиз v1.14.11 |
| `SFA-1.14.11-universal.apk` (4 ABI) | 130,6 МБ | релиз v1.14.11 |
| `SFA-1.14.11-legacy-android-5-arm64-v8a.apk` | 32,2 МБ | релиз v1.14.11 |
| sing-box CLI `android-arm64.tar.gz` | 24,0 МБ (сжат) | релиз v1.14.11 |
| `sing-box MT` в App Store (v1.14.15, iOS universal) | 99,5 МБ (`fileSizeBytes 99534848`) | iTunes lookup, 31.12.2026 |
| **Оценка `libbox.aar` на 1 ABI** | **~20–30 МБ** (сжат; .so внутри ~50–70 МБ) | оценка по APK; **не проверено** |
| **Оценка `Libbox.xcframework` (ios/arm64)** | **~20–30 МБ на слайс** | оценка; **не проверено** |

Цель APK ≤45 МБ (arm64) из `MOBILE_PLAN` достижима при урезанном UI и только arm64 (официальный SFA arm64 — 37,7 МБ).

### 2.5 Риски libbox

1. **Экспериментальный API** (`experimental/libbox`) — меняется между минорами (в 1.14 уже CommandServer/gRPC + `OverrideOptions`
   вместо простого `NewService`); пин `v1.14.11` + изоляция за собственным интерфейсом.
2. **Тяжёлая и хрупкая сборка** (Go 1.26.12, форк gomobile, NDK r28, JDK 17, `with_naive_outbound` CGO, патч Go для iOS).
   → собирать в CI, кэшировать; при проблемах — урезанный набор тегов без Naive/Clash/Tailscale.
3. **GPLv3 + доп. условие** — производное приложение, юр. риск App Store, запрет имени/ассоциации.
4. **Размер** (20–30 МБ на ABI) и **память**: на iOS у NetworkExtension жёсткий лимит памяти — в libbox есть OOM-killer
   (`OomKillerEnabled`, `OomMemoryLimit`, `DefaultAppleNetworkExtensionMemoryLimit`, тег `with_low_memory`); включать в `SetupOptions`.
5. **Рассинхрон версий:** приложение в сторе `sing-box MT` сейчас 1.14.15, наш пин 1.14.11 — проверять `checkConfig` на импорте.

---

## 3. Phase 0 — экспорт sing-box JSON для мобильных

### 3.1 Что уже есть в коде

`crates/core/src/subscription/` (зависимости крейта: `perehod-common`, `serde`, `serde_json`, `thiserror`, `ring`, `hex` — всё
платформенно-нейтрально; `perehod-common`: `serde`, `serde_json`, `sha2`, `hex`, `thiserror`; WinAPI нет):

| Файл | Что уже умеет |
|---|---|
| `crypt1.rs` | `decode_crypt1`, `decode_incy_link` (`incy://crypt1/…`, `add/import`), `validate_subscription_url`, `sanitize_provider_name`, `crypt1_key_fingerprint_hex` |
| `links.rs` | `parse_share_link` (vless/vmess/trojan/ss/hysteria2/socks/http/…), `parse_wireguard_conf`, `parse_xray_outbound`, `map_utls_fingerprint`, `normalize_pin`, `percent_decode` |
| `parse.rs` | `parse_subscription_text/body` (base64/plain ссылки, JSON-массив/объект, Xray-конфиг → skip, WG `.conf`), `metadata_from_headers`, `parse_userinfo`, `MAX_SERVERS=500` |
| `singbox.rs` | `outbound_to_json(server, tag)`, `endpoint_to_json(WireGuard, tag)` (→ `endpoints[]`), **`build_config(servers, &SingboxOptions) -> Value`**, `parse_singbox_json`; теги `proxy` (selector), `direct`, `block`; `TELEGRAM_CIDRS` (14 CIDR) |
| `mod.rs` | `import_subscription(input, &mut dyn SubscriptionFetcher, updated_at) -> ImportResult` (`ImportResult{view, servers, metadata, source_kind, imported_via_crypt1, source_url}`), `build_view`, `import_links`, `import_singbox_json`; `CurlSubscriptionFetcher` (запускает `curl.exe` через `std::process::Command`, `CREATE_NO_WINDOW` под `#[cfg(windows)]`) |

Текущий `build_config` (Windows-профиль, проверен `sing-box check 1.14.11` — exit 0, файл `built-config.json` прототипа):
`log.warn`; `dns`: `https` DoH `dns.google` (`domain_resolver: "local"`) + `local`, `final: "doh"`; `tun`: `interface_name:
"perehod-tun"`, `address ["172.19.0.1/30"]`, `mtu 1500`, `auto_route`, `strict_route`, `stack: "system"`, `dns_mode: "hijack"`;
`mixed` inbound `127.0.0.1:2080`; outbounds серверы (`srv-001…`) + `selector proxy` + `direct` + `block`; `endpoints` для WG;
`route`: `auto_detect_interface: true`, `default_domain_resolver: "local"`, `rules` (`direct_domains` → direct, `proxy_domains` →
proxy, `telegram_cidrs` → proxy), `final: "direct"`. `SingboxOptions` **не** `Serialize/Deserialize` (только
`Debug/Clone/PartialEq/Eq`) — для JSON-API mobile-core нужен DTO.

### 3.2 Чего не хватает для мобильного профиля

1. **Отдельный `build_mobile_config(servers, &MobileOptions) -> Value`** (или режим в `build_config`) в `mobile-core`
   (или `core::subscription::singbox` с feature): отличия от Windows-профиля —
   - `tun`: только `address ["172.19.0.1/30"]`, `mtu 1500`, `auto_route: true`, `dns_mode: "hijack"`; **omit** `interface_name`,
     `strict_route` (документация: Linux/Windows), `stack` (по умолчанию `mixed` — в libbox включён `with_gvisor`), нет `mixed`-inbound
     (не открывать локальный порт 2080);
   - `route`: **omit** `auto_detect_interface` (документация 1.14: только Linux/Windows/macOS; на мобильных sing-box сам
     использует платформенный монитор интерфейса/`OpenTun`); `default_domain_resolver: "local"` оставить;
   - `route.rules` (порядок важен): `{"action":"sniff"}` → `{"protocol":"dns","action":"hijack-dns"}` →
     `{"ip_is_private":true → direct}` → `direct_domains` (protected/RU) → `proxy_domains` (сервисы + «свои сайты») →
     `ip_cidr: TELEGRAM_CIDRS` → `final: "direct"`;
   - `dns`: `servers`: `{"type":"local","tag":"local"}` + `{"type":"https","tag":"doh-proxy","server":"dns.google","server_port":443,
     "path":"/dns-query","detour":"proxy"}`; `rules`: proxy-домены → `server: "doh-proxy"`; **`final: "local"`** (fail-open:
     прямой трафик и нелистинговые домены резолвятся системным/платформенным DNS; на Android `local` всегда идёт через
     платформенный резолвер — docs `dns/server/local.md`); `reverse_mapping: true` (в 1.14 опция по умолчанию выключена,
     нужна для маршрутизации по домену для IP-соединений);
   - outbounds: серверы + `selector proxy` + `direct` (без `block`); `endpoints[]` для WG уже совместим.
2. **Разделение загрузки и разбора:** `import_subscription` с URL/`incy://crypt1` сам ходит в сеть через `curl.exe` — на
   мобильных это делает приложение (HTTPS-клиент ОС/libbox) и передаёт в mobile-core `status`, заголовки (`profile-title`,
   `subscription-userinfo`, …) и тело; нужен API `parse_subscription_response(...) -> ImportResult` (или мобильная реализация
   `SubscriptionFetcher`, отдающая заранее загруженный ответ). Декодирование `crypt1` — локальное (уже есть).
3. **JSON-DTO опций** в `mobile-core` (маппинг в `SingboxOptions`/`MobileOptions`), т.к. `SingboxOptions` не serde.
4. **`crates/mobile-core` + C ABI** (см. §4), экспорт: `ctl mobile export [--out profile.json] [--service …]` и кнопка UI
   (T8.0.2) из сохранённых серверов (DPAPI) + маршрутов; предупреждение «файл содержит секреты подписки», не логировать,
   не класть в export_report; `LICENSE` GPL-3.0 + запись в `docs/THIRD_PARTY.md` (в корне репозитория `LICENSE` пока нет).
5. **Тесты:** golden мобильного JSON + прогон `sing-box check` (1.14.11) в CI/вручную; secret-scan экспортированного файла.

### 3.3 Шаблон мобильного sing-box JSON 1.14.11 (проверен)

Проверено локально бинарём `sing-box 1.14.11` (Go 1.26.12, windows/amd64): `sing-box check -c mobile-template.json` →
**exit 0**, `sing-box format` → exit 0. Файл в temp: `mobile-template.json` (2 377 Б, SHA-256
`6da5681647031cf1c43c3b062bb05ba6bb5fe6c0d513cb29033dab7c4a4cb4f2`). Также проверен вариант с полями Windows-билдера
(`interface_name`, `strict_route`, `stack:"system"`, `auto_detect_interface:true`, `mixed`, DoH direct) — `check` тоже exit 0
(`mobile-template-windows-fields.json`), т.е. синтаксически оба валидны; для мобильных рекомендуется первый.

```json
{
  "log": {"level": "warn"},
  "dns": {
    "servers": [
      {"type": "local", "tag": "local"},
      {"type": "https", "tag": "doh-proxy", "server": "dns.google", "server_port": 443, "path": "/dns-query", "detour": "proxy"}
    ],
    "rules": [
      {"domain_suffix": ["youtube.com", "googlevideo.com", "ytimg.com", "discord.com", "discordapp.com", "discord.gg", "twitch.tv", "instagram.com", "cdninstagram.com", "fbcdn.net", "telegram.org", "t.me"], "action": "route", "server": "doh-proxy"}
    ],
    "final": "local",
    "reverse_mapping": true
  },
  "inbounds": [
    {"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "mtu": 1500, "auto_route": true, "dns_mode": "hijack"}
  ],
  "outbounds": [
    {"type": "vless", "tag": "srv-001", "server": "example.com", "server_port": 443,
     "uuid": "bf000d23-0752-40b4-affe-68f7707a9661", "flow": "xtls-rprx-vision",
     "tls": {"enabled": true, "server_name": "www.microsoft.com", "utls": {"enabled": true, "fingerprint": "chrome"},
             "reality": {"enabled": true, "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", "short_id": "0123456789abcdef"}}},
    {"type": "selector", "tag": "proxy", "outbounds": ["srv-001"], "default": "srv-001"},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "default_domain_resolver": "local",
    "rules": [
      {"action": "sniff"},
      {"protocol": "dns", "action": "hijack-dns"},
      {"ip_is_private": true, "action": "route", "outbound": "direct"},
      {"domain_suffix": ["gosuslugi.ru", "github.com", "opencode.ai", "yandex.ru", "yandex.net", "steamcommunity.com"], "action": "route", "outbound": "direct"},
      {"domain_suffix": ["youtube.com", "googlevideo.com", "ytimg.com", "discord.com", "discordapp.com", "discord.gg", "twitch.tv", "instagram.com", "cdninstagram.com", "fbcdn.net", "telegram.org", "t.me"], "action": "route", "outbound": "proxy"},
      {"ip_cidr": ["91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20", "185.76.151.0/24", "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2001:67c:4e8::/48", "2001:b28:f23c::/48", "2a0a:f280::/32"], "action": "route", "outbound": "proxy"}
    ],
    "final": "direct"
  }
}
```

Что учтено по документации 1.14.11 (`docs/configuration/**` тега):
- `dns_mode` — новая опция 1.14 (`disabled|native|hijack`; по умолчанию `hijack` при `auto_route: true`); `dns_address` не
  задаём — используется следующий адрес после первого IPv4 из `address` (`172.19.0.2`), трафик к нему обрабатывается как
  `hijack-dns`. Android `VpnService.Builder.addDnsServer(172.19.0.2)`, iOS `NEDNSSettings(servers:)`.
- `independent_cache` в 1.14 deprecated (не используем); `reverse_mapping` — новая опция 1.14; `sniff` и `hijack-dns` —
  действия правил (1.11+); `domain_suffix`/`ip_cidr`/`ip_is_private` — поля правил; `detour` — поле dial-полей DNS-сервера
  (DoH идёт через `selector proxy`, значит DNS для proxy-доменов не виден провайдеру и не блокируется; при падении прокси
  деградируют только proxy-домены, остальное — через `local` = fail-open).
- `default_domain_resolver: "local"` — единственный DNS-резолвер для адресов серверов outbound (в 1.14 `domain_resolver`
  обязателен для outbound с доменом в адресе, если DNS-серверов >1).
- Для Android per-app split: либо `include_package`/`exclude_package` в `tun` (правила пакетов только на Android, требуют
  `auto_route`), либо `OverrideOptions` клиента (как в SFA). `route.override_android_vpn` — только если нужно пускать
  трафик поверх другого Android VPN (не наш случай).
- Без IPv6-адреса в `tun` IPv6-трафик не заворачивается в VPN (fail-open; можно добавить ULA `fdfe:dcba:9876::1/126` позже).

### 3.4 Импорт в официальные клиенты и альтернативы

**Официальные клиенты (проверено по коду клиентов + докам, живой импорт — за владельцем):**
- **SFA (Android 5.0+; GitHub Releases / Google Play `io.nekohasekai.sfa` / F-Droid):** «Import from file» → если текст
  начинается с `{` или `[`, считается sing-box JSON-конфигом, валидируется `Libbox.checkConfig`, сохраняется локальным
  профилем (`configs/<id>.json`) и выбирается; иначе — `decodeProfileContent` (сжатый формат профилей). Есть также remote
  profile по URL и deep link `sing-box://import-remote-profile?url=…`. Профиль может содержать полные `inbounds`/`route`/`dns`;
  приложение добавляет только `OverrideOptions` (auto_redirect, per-app) из своих настроек. Группа `selector` отображается в
  дашборде (выбор сервера).
- **SFI / `sing-box MT` (iOS 15+; App Store `id6785326793`, бесплатно, продавец Metamerism LLC, v1.14.15 от 29.12.2026;
  по iTunes lookup доступно в RU-сторе — `resultCount=1` для `country=ru`, 4,76/21 оценка; по докам нужен Apple ID вне
  материкового Китая; TestFlight-бета — для спонсоров `nekohasekai`):** New Profile → Import File (`.json`,
  `fileImporter(allowedContentTypes: [.json])`), проверка `LibboxCheckConfig`, локальный профиль; remote URL и deep link
  `sing-box://import-remote-profile`; редактор JSON встроен. Расширение `PacketTunnelProvider` использует те же libbox-энтрипоинты.
- Практический вывод: **экспортированный `perehod-mobile.json` импортируется в оба официальных клиента как локальный
  профиль** (имя профиля возьмётся из имени файла у SFA / задаётся у SFI). На iPhone владельца Phase 0 работает без нашего
  приложения: `sing-box MT` уже в RU App Store. Риск: стор-версия 1.14.15 новее проверенной 1.14.11 — синтаксис стабилен,
  но живой импорт надо подтвердить владельцу.

**Альтернативы (форматы по README/сторам на 31.12.2026):**

| Клиент | Платформы / RU-стор | Ядро | Что принимает | Годится для нашего JSON |
|---|---|---|---|---|
| sing-box SFA / SFI (MT) | Android (APK/Play/F-Droid), iOS (App Store RU — есть) | sing-box | sing-box JSON (файл/URL), профили | **Да (рекомендуется)** |
| Karing | iOS (RU App Store — есть, free, v1.2.29.3212), Android, desktop | модиф. sing-box | Clash, V2ray/V2fly, **Sing-box**, Shadowsocks, Sub | Вероятно да (JSON sing-box заявлен; живьём не проверяли) |
| Hiddify | Android, iOS (US App Store есть; **в RU-сторе lookup — 0**), desktop | форк sing-box | подписки: **sing-box**, V2Ray (base64/плейн ссылки), Clash/Clash Meta | Подписка/конфиг sing-box заявлен; импорт именно локального JSON файлом — не проверяли |
| NekoBox for Android | Android (APK) | sing-box | подписки SS/ClashMeta/v2rayN, **sing-box outbound (только ноды, правила игнорируются)** | Нет (потеря route/dns/tun) |
| v2rayNG | Android | Xray | `vless://`/`vmess://`/`trojan://`/`ss://` ссылки, v2rayN-подписка | Нет (нужны ссылки; правила теряются) |
| Shadowrocket | iOS (RU App Store — 249 ₽, v2.2.94) | свой | ссылки VLESS/VMess/Trojan/SS и подписки, свои правила | Нет (не sing-box JSON) |
| Streisand | iOS (в US App Store есть; в RU lookup — 0) | свой | VLESS-ссылки/подписки | Нет |
| V2Box / Happ / v2RAGE / Streisand Plus и др. | iOS | разные | ссылки/подписки | Не проверялись, не рекомендуем |

**Рекомендация по экспорту (Phase 0):**
1. **Основной формат — полный sing-box JSON** (`perehod-mobile.json`, UTF-8, pretty) из мобильного шаблона §3.3 с реальными
   серверами подписки (selector `proxy`), protected/прямыми доменами, proxy-сервисами, «своими сайтами», Telegram CIDR.
   Это единственный формат, переносящий маршрутизацию/DNS/TUN и работающий в обоих официальных клиентах.
2. **Опционально (вторично):** текстовый экспорт ссылок `vless://…` / base64-подписка (v2rayN-формат) для пользователей
   v2rayNG/Shadowrocket/Streisand — с явной пометкой, что правила и DNS при этом не переносятся (будет полный туннель
   средствами клиента или ручные правила). Не заменяет JSON.
3. Файл содержит секреты (UUID/пароли/ключи): только по явному действию, предупреждение в UI/CLI, не логировать, не
   включать в отчёты; имя файла без секретов.

**Phase 0 для владельца (инструкция):** iPhone — установить «sing-box MT» из App Store (RU) → сохранить
`perehod-mobile.json` в «Файлы» → New Profile → Import File → `perehod-mobile.json` → выбрать профиль → Connect → разрешить
VPN. Android — установить APK `SFA-1.14.11-*.apk` из GitHub Releases → «Import from file» → `perehod-mobile.json` → Start.

---

## 4. mobile-core и FFI

### 4.1 Платформенная нейтральность и окружение

- `crates/common`: `serde`, `serde_json`, `sha2`, `hex`, `thiserror`; WinAPI/`std::process` нет (только типы `std::net` в
  модели `network_profile`). Чистый Rust.
- `crates/core`: `perehod-common`, `serde`, `serde_json`, `thiserror`, `ring`, `hex`; `windows`-крейта в зависимостях нет;
  `#[cfg(windows)]` только `CREATE_NO_WINDOW`/`CommandExt` в `probes/curl.rs`, `probes/transport.rs`, `diagnose.rs`. В
  `subscription/mod.rs` `CurlSubscriptionFetcher` компилируется везде, но в рантайме вызывает `curl.exe` — на мобильных
  не использовать. `crypt1.rs`/`links.rs`/`parse.rs`/`singbox.rs` — чистые (ring/hex/serde_json).
- `ring 0.17.14` поддерживает `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`, `aarch64-apple-ios`,
  `aarch64-apple-ios-sim` и требует C-компилятор: NDK clang (Android), Xcode clang (iOS) — через `cc`/`ring` build script
  (`CC_<target>`, `AR_<target>`, `CARGO_TARGET_<TARGET>_LINKER`).
- **Окружение:** `rustup target list --installed` → только `x86_64-pc-windows-msvc` (rustc 1.100.1, toolchain `stable`,
  `rust-toolchain.toml`: `stable` + rustfmt/clippy). Цели для Android/iOS **не установлены** (не ставили).
- **Кэш Cargo** (`~/.cargo/registry/cache`, 101 МБ): `jni-0.22.5`, `jni-sys-0.3.1/0.4.1`, `jni-macros-0.22.5`, `ndk-0.9.0`,
  `ndk-sys`, `ndk-context`, `libc-0.2.191/192`, `ring-0.17.14`, `cc-1.16.0`, `cfg-if`, `getrandom`, `untrusted`;
  `uniffi` — **нет**; транзитивные зависимости `jni` (`cesu8`, `combine`) — **нет** (потребуют сети/обновления lock).
  Т.е. офлайн-сборка без новых крейтов реалистична только для C ABI-подхода.

### 4.2 Прототип (temp, в репозиторий не входит)

`%LOCALAPPDATA%\Temp\perehod-diag\m8-spikes\mobile-core-proto\`: отдельный крейт с path-зависимостями на
`crates/common` и `crates/core`, `crate-type = ["cdylib","staticlib","rlib"]`, **без новых внешних крейтов** (serde/serde_json
из кэша). Реализованы:

- `perehod_mobile_version() -> *mut c_char`, `perehod_mobile_free_string(ptr)`;
- `perehod_mobile_redact(text) -> *mut c_char` (обёртка `perehod_common::redact::redact_text`);
- `perehod_mobile_decode_incy(key) -> JSON` (`{"ok":true,"kind":"crypt1","url":"…","name":null,"masked":"incy://crypt1/••••"}`);
- `perehod_mobile_parse_links(json) -> JSON` (`{"links":[…]} → {"ok":true,"servers":[…ProxyServer…],"view":{…}}`);
- `perehod_mobile_build_config(json) -> JSON` (`{"servers":[…],"options":{…}} → config` через `build_config`; JSON-DTO → `SingboxOptions`).
- Все функции обёрнуты в `catch_unwind` (ошибка → `{"ok":false,"error":"…"}`, без секретов), строки — UTF-8 C strings.

Результаты (локально, host Windows): `cargo test --offline` — сборка `perehod-common` + `perehod-core` + прототипа за
**14,3 с** (debug), тесты **2/2 ok**: `crypt1`-вектор из `docs/formats.md` §7.3 → `https://sub.example.com/test-vector`;
`vless://` ссылка → `servers[0].protocol=="vless"`; `build_config` → `route.final=="direct"`, `inbounds[0].type=="tun"`;
redaction скрывает UUID/payload. `cargo build --release`: DLL `perehod_mobile_core_proto.dll` **1 156 608 Б** (1,1 МБ).
Вызов из PowerShell через P/Invoke (`DllImport`, Cdecl): `version=0.1.0`, JSON `decode_incy` корректен. Сгенерированный
`built-config.json` прошёл `sing-box check 1.14.11` (exit 0). Итог: **C ABI/JSON без новых крейтов реалистичен**.

### 4.3 Дизайн для `crates/mobile-core` (T8.0.1)

- API по `MOBILE_PLAN`: `perehod_mobile_parse_subscription(input_json) -> json`, `perehod_mobile_build_config(subscription_json,
  options_json) -> json`, `perehod_mobile_redact(text) -> utf8`, `perehod_mobile_free_string(ptr)`, `perehod_mobile_version()`;
  память — только через `free_string`, указатели на входе валидируются (NULL/UTF-8), паника не пересекает FFI.
- `parse_subscription`: локальные входы (`incy_key` — decode crypt1; `links`; `singbox_json`) + `response` (заранее
  скачанные status/headers/body) → `{view, servers, ...}`; сеть — на стороне приложения. Секреты возвращаются в `servers`
  (нужны приложению для сборки конфига/хранения в Keystore/Keychain), `view` — безопасный.
- `build_config`: мобильный шаблон §3.3 из `servers` + `options {direct_domains, proxy_domains, telegram_cidrs, custom_sites?}`.
- **Android JNI:** варианты — (а) тонкая C-прослойка (NDK clang, ~5 JNI-функций `Java_…` → вызов C ABI; новых крейтов нет);
  (б) `jni`-крейт 0.22.5 (есть в кэше, но `cesu8`/`combine` тянутся из сети; добавит зависимость в lock). Рекомендация:
  C ABI + тонкий JNI-shim (C или отдельный крейт с `jni` позже); **внимание:** JNI `GetStringUTFChars` — modified UTF-8,
  строки из C ABI декодировать как стандартный UTF-8 (`NewString`/`String(bytes, UTF_8)`), маска `•` (U+2022) в BMP —
  безопасна, эмодзи — нет. Kotlin: `System.loadLibrary(...)`, вызов через `external fun`.
- **iOS:** C ABI-заголовок (ручной `mobile-core.h`) импортируется в Swift через bridging header/modulemap; `staticlib`
  `libperehod_mobile_core.a` линкуется в Extension и App; новые крейты не нужны. `uniffi` не требуется.
- **Targets (установить на машине сборки/в CI):**
  - Android: `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android` (+ `i686-linux-android`
    опционально); линкеры NDK r28: `aarch64-linux-android24-clang`, `armv7a-linux-androideabi24-clang`, `x86_64-linux-android24-clang`
    (API ≥24, как main AAR); `cargo build --release --target <t>` → `libperehod_mobile_core.so` в `app/src/main/jniLibs/<abi>/`
    (`arm64-v8a`, `armeabi-v7a`, `x86_64`), `strip` из NDK, `panic = "unwind"` (для `catch_unwind`).
  - iOS (на macOS): `rustup target add aarch64-apple-ios aarch64-apple-ios-sim` (+ `x86_64-apple-ios` для Intel-симулятора);
    `cargo build --release --target aarch64-apple-ios` → `libperehod_mobile_core.a`; при желании `lipo`/xcframework
    (device arm64 + sim arm64). Вызов из Extension только в одном процессе (PacketTunnelProvider).

---

## 5. Android-сборка

### 5.1 Что есть на машине (проверено 31.12.2026)

`java` = Oracle JRE 1.8.0_401 (`java -version`; JDK 17 нет, `JAVA_HOME` пуст); `ANDROID_HOME`/`ANDROID_SDK_ROOT` пусты;
`go`, `adb`, `gradle` не найдены; Android Studio/SDK/NDK нет. Есть `node` и PortableGit; Rust ставит только host-target.

### 5.2 Минимальный локальный путь (если понадобится)

| Шаг | Что | Объём / ссылка |
|---|---|---|
| 1 | **Temurin JDK 17** (MSI/zip, Adoptium) → `JAVA_HOME`; `java --version` должно содержать `openjdk 17` | ~200 МБ; `https://adoptium.net/temurin/releases/?version=17` (или `winget install EclipseAdoptium.Temurin.17.JDK`) |
| 2 | **Android cmdline-tools** → `%LOCALAPPDATA%\Android\Sdk\cmdline-tools\latest`; `sdkmanager --licenses`; установить `platform-tools`, `platforms;android-37`, `build-tools;37.*` (последняя для 37), `ndk;28.0.13004108` (r28), опц. `emulator`+`system-images;android-35;google_apis;x86_64` | ~1,5–2,5 ГБ суммарно (NDK ~1 ГБ); `https://developer.android.com/studio#command-line-tools-only` |
| 3 | **Go 1.26.12** + `go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.13` и `.../gobind@v0.1.13` (аналог `make lib_install`; на Windows нужен `make`/Git Bash либо выполнить `go install` вручную) | ~250 МБ + Go-модули (~1–2 ГБ кэш) |
| 4 | Rust targets Android + NDK-линкеры (см. §4.3) → `libperehod_mobile_core.so` | ~150 МБ rust-std |
| 5 | `libbox.aar` из тега `v1.14.11`: `go run ./cmd/internal/build_libbox -target android -platform android/arm64` (и `arm`, `amd64` при необходимости), затем `go run ./cmd/internal/merge_aar -output libbox.aar …`; `libbox-legacy.aar` — только если нужна Android 5 (minSdk 21) | 5–15 мин на ABI (оценка), ~8 ГБ RAM рекомендуется |
| 6 | Gradle-приложение: Gradle 9.7.0, AGP 9.3.1, Kotlin 2.4.21, `compileSdk/targetSdk 37`, `minSdk 24`, Compose BOM 2026.12.00; `./gradlew assembleDebug` (первый прогон тянет ~0,5–1 ГБ зависимостей) | ~10–20 мин первый билд |

**Подводные камни:** `build_shared/sdk.go` в `FindSDK()` добавляет NDK `bin` в `PATH` через `:` (Unix-разделитель) —
на Windows PATH склеится неверно; надёжнее собирать libbox в **WSL2 или Linux/CI**, а APK — где угодно. `build_libbox`
требует именно `openjdk 17` в `java --version`. `ffi.json`/CI пин `ndk 28.0.13004108` (r28), а не r27 из плана; SFA
использует `compileSdk 37`, а не 35. `with_naive_outbound` на Windows/Android требует CGO+cronet — для MVP лучше
урезанный набор тегов. Оценка полного локального пути: ~2,5–4 ГБ загрузок, 1–2 ч установки, первый билд ~20–40 мин.

### 5.3 CI GitHub Actions (рекомендуемый путь)

Публичный репозиторий: стандартные раннеры (`ubuntu-latest`, `macos-latest`/`macos-26`/`xcode-27`) **бесплатны и без
лимита** (docs GitHub, 31.12.2026); для приватных на Free включено $12/мес compute (Linux $0,006/мин, macOS $0,062/мин →
~193 мин macOS/мес), Team — $18/мес. macOS-раннер: 3 ядра M1, 7 ГБ RAM, 14 ГБ SSD.

Каркас workflow (по образцу `.github/workflows/build.yml` sing-box):
1. `libbox-android`: `ubuntu-latest`; `actions/setup-go` 1.26.12 (кэш `~/go/pkg/mod` и `~/.cache/go-build`), `nttld/setup-ndk@v1` `r28`,
   Temurin 17; sparse-checkout тега `v1.14.11`; `go install` gomobile/gobind; `go run ./cmd/internal/build_libbox -target android
   -platform android/arm64` (и `arm`/`amd64` матрицей); `merge_aar`; `upload-artifact` (`libbox.aar`, retention 7–14 дней).
2. `mobile-core`: `ubuntu-latest`; NDK r28; `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`;
   `cargo build --release --target …` (env `CC_*`/`AR_*`/`CARGO_TARGET_*_LINKER` на NDK clang); артефакты `.so`; `cargo test -p
   perehod-mobile-core` на host.
3. `android-apk`: `ubuntu-latest`; скачать `libbox.aar` и `.so`; `gradle/actions/setup-gradle`; `./gradlew :app:assembleDebug`
   (или Release с keystore из secrets); `upload-artifact` APK; опционально `testDebugUnitTest`.
4. `ios-unsigned` (когда появятся Swift-исходники): `macos-latest`/`xcode-27`; `rustup target add aarch64-apple-ios`; сборка
   `libperehod_mobile_core.a`; `go install …` и `build_libbox -target apple -platform ios/arm64` (при необходимости — патч Go
   `.github/patch_go_for_ios.sh`), `xcodebuild … CODE_SIGNING_ALLOWED=NO` — без подписи/установки.
5. Тест golden: скачать `sing-box-1.14.11-windows-amd64.zip` (или linux-amd64) и прогнать `sing-box check` на экспортированном
   профиле в CI (кэш бинаря по SHA-256).

**Подводные камни CI:** Go-кэш и gomobile-сборка тяжёлые (матрица 4 ABI × 5–15 мин); квота артефактов публичного репо на
Free — 500 МБ (хранить только нужные ABI/короткий retention); Gradle-плагины (AGP 9.3.1, Kotlin 2.4.21) и Compose BOM
тянутся из сети — первый билд долгий, потом кэш; для release-APK нужен keystore в secrets; Android SDK-лицензии на
`ubuntu-latest` уже приняты.

**Что проверить в первую очередь:** (1) `libbox-android` на `ubuntu-latest` — собирается ли AAR из тега и его размер;
(2) `mobile-core` под Android targets (ring + NDK); (3) `assembleDebug` с AAR; (4) живой тест APK владельцем на телефоне.

---

## 6. iOS, сторы, GPL

### 6.1 Технические требования и каналы

| Требование/канал | Детали (на 31.12.2026) |
|---|---|
| Сборка | Mac с Xcode (в плане «Xcode 16+»; CI sing-box для Apple использует раннер `xcode-27`, деплой-таргет расширения iOS 15.0 — libbox собирается с `-iosversion=15.0`). Нужны: приложение SwiftUI + extension target (`NEPacketTunnelProvider`), `Libbox.xcframework`, `libperehod_mobile_core.a`, entitlements |
| Apple Developer Program | **99 $/год** (в местной валюте); для организаций — юрлицо, D-U-N-S, рабочий e-mail/сайт; для индивидуального аккаунта — Apple ID с 2FA и совершеннолетие. **Гайдлайн 5.4: VPN-приложения могут предлагаться только разработчиками, зарегистрированными как организация** |
| Entitlements | `com.apple.developer.networking.networkextension` = `packet-tunnel-provider` (подтверждено в SFI `Extension.entitlements` и Apple docs), App Groups, Keychain sharing; iCloud/multicast/wifi-info/location — не обязательны |
| Симулятор | Сборка/запуск UI без аккаунта возможна; VPN-расширение (`NEPacketTunnelProvider`) в симуляторе не тестируется — только реальное устройство |
| Бесплатный Apple ID (AltStore/SideStore) | Сертификат на **7 дней** (авто-продление через AltServer/боковой VPN); AltStore — AGPLv3, AltServer на PC/Mac в той же Wi-Fi; SideStore — untethered-форк; Network Extension entitlement на бесплатном personal team не гарантирован; для VPN-приложения это не надёжный канал |
| Платный аккаунт: Development / Ad Hoc | Development — установка на зарегистрированные устройства; Ad Hoc — до 100 устройств/год (UDID), без ревью |
| TestFlight | Требует платный App Store Connect; внутренние тестеры — до 100, внешние — до 10 000 (Beta App Review, ссылка публичная); сборка живёт 90 дней |
| App Store | App Review, гайдлайн 5.4 (см. ниже) + Privacy Nutrition Labels/политика конфиденциальности; в РФ — законы о VPN (см. ниже) |
| GitHub Actions macOS | Публичный репо: бесплатно и без лимита (3-core M1, 7 ГБ RAM, 14 ГБ SSD); приватный Free: $12/мес compute, macOS $0,062/мин (~193 мин/мес) |

### 6.2 App Store Review Guidelines 5.4 (VPN) — цитата и следствия

Текст с `https://developer.apple.com/app-store/review/guidelines/` (получен 31.12.2026):
> Apps offering VPN services must utilize the NEVPNManager API and may only be offered by developers enrolled as an
> organization. You must make a clear declaration of what user data will be collected and how it will be used on an app
> screen prior to any user action to purchase or otherwise use the service. Apps offering VPN services may not sell, use, or
> disclose to third parties any data for any purpose, and must commit to this in their privacy policy. VPN apps must not
> violate local laws, and if you choose to make your VPN app available in a territory that requires a VPN license, you must
> provide your license information in the App Review Notes field. … Apps that do not comply with this guideline will be
> removed from the App Store and blocked from installing via alternative distribution and you may be removed from the Apple
> Developer Program.

Следствия для Perehod: (1) аккаунт-организация обязателен для App Store; (2) никакой телеметрии/рекламы/аналитики —
у нас её нет, это плюс; (3) нужно экранное уведомление о данных до использования и privacy policy; (4) «VPN-лицензия»:
в РФ с 2024 г. действуют требования к VPN-сервисам (реестр РКН), Apple по требованиям РКН удаляла VPN-приложения из
RU-стора — публикация нашего приложения в RU App Store под вопросом/может требовать лицензию в App Review Notes; (5) при
нарушении — удаление и блокировка альтернативной дистрибуции + риск потери аккаунта.

### 6.3 GPLv3 + libbox vs App Store

- GPLv3 несовместима с условиями App Store (DRM/ограничения на копирование и распространение) — классический аргумент
  FSF; прецедент **VLC**: в 2011 снят с App Store после жалобы автора на конфликт GPLv2 с условиями Apple; вернулся
  после перелицензирования части кода (LGPL/MPL, 2011–2013; в App Store — с 2015). Условия Apple требуют DRM для всех приложений стора —
  это противоречит GPLv3 (нет права на дополнительные ограничения).
- **Факт 31.12.2026:** `sing-box MT` (GPLv3 + clause) присутствует в App Store (бесплатно, Metamerism LLC, v1.14.15,
  RU-стор — есть) — Apple принимает такие приложения на практике, но юридический риск для нас остаётся (и для нас
  дополнительно: мы не можем перелицензировать чужой `libbox` без согласия правообладателя; доп. условие запрещает
  имя/ассоциацию без согласия).
- Варианты: (a) **открытые исходники (GPL-3.0) + самостоятельная сборка / TestFlight / Ad Hoc** — основной путь, без
  обещания App Store (T8.1.1/T8.1.2); (b) **App Store** — только после отдельной юридической оценки и решения владельца
  (возможен запрос согласия/исключения у автора sing-box, но это вне нашего контроля); при этом соблюдать 5.4 и
  организацию; (c) **Phase 0** уже закрывает iPhone (sing-box MT из RU App Store + наш JSON) — без нашего приложения.
- Android: GPLv3 допустим в Google Play; основной канал — GitHub Releases APK (+ опционально F-Droid/Play позже).

### 6.4 Официальный sing-box на iPhone владельца (проверено API сторов, 31.12.2026)

- `sing-box MT`, id `6785326793`, продавец Metamerism LLC, **бесплатно**, v1.14.15 (29.12.2026), iOS 15.0+, 99,5 МБ;
  в RU-сторе найден (`itunes.apple.com/lookup?id=6785326793&country=ru` → 1 результат; рейтинг 4,76/21). Оговорка: lookup
  не гарантирует видимость для конкретного Apple ID/региона — проверить на устройстве владельца.
- Импорт: локальный `.json` (New Profile → Import File → проверка `LibboxCheckConfig`), remote URL, deep link
  `sing-box://import-remote-profile?url=…`, редактор JSON; TestFlight-бета — для спонсоров SagerNet. Итог: **Phase 0 на
  iPhone работает без нашего приложения**.
- Если официальный клиент недоступен в аккаунте владельца: Karing (RU App Store, free, заявлен sing-box JSON/подписки),
  Hiddify (в RU-сторе не найден; US App Store, sing-box/подписки), Shadowrocket (RU, 249 ₽, только ссылки), Streisand
  (в RU-сторе не найден; ссылки), v2rayNG (Android, только ссылки). Поэтому в экспорт полезно добавить и ссылки (§3.4).

### 6.5 Чек-лист владельцу (iOS)

| Что | Зачем | Срок/деньги |
|---|---|---|
| iPhone (iOS 15+, лучше 17/18+) для QA | Проверка VPN-расширения на устройстве (симулятор не подходит) | есть/нет; 0 ₽ |
| Mac с актуальным Xcode (или облачный Mac) | Сборка/подпись iOS-приложения (на Windows невозможно) | от 0 ₽ (если есть) / ~$50–200/мес облачный Mac |
| Apple Developer Program **как организация** | App Store/TestFlight, 5.4; Network Extension entitlement; Ad Hoc | **99 $/год**; D-U-N-S ~1–2 недели |
| Решение по GPLv3/App Store и каналу (TestFlight / Ad Hoc / только исходники + самостоятельная сборка) | Юридический риск, RU-законы о VPN | решение владельца/юриста |
| Решение по RU App Store (лицензия VPN / не публиковать в RU) | 5.4 + локальные законы | решение владельца |
| (Опц.) платный Apple ID/зарубежный аккаунт для доступа к зарубежным клиентам | Альтернатива, если RU-стор недоступен | — |
| Тестовый ключ INCY (или фикстура) для живого QA | Проверка туннеля на телефоне | у владельца |

Сроки (оценка): Swift-код + CI unsigned — 2–4 недели работы агента после появления macOS-раннера/исходников; с учётом
D-U-N-S/аккаунта и ревью — **1–2 месяца** до TestFlight/Ad Hoc; App Store — неопределённо (ревью + юр. оценка).

---

## 7. WARP и Telegram на мобильных (кратко)

- **WARP (WireGuard endpoint):** `endpoint_to_json` в `core::subscription::singbox` уже формирует `endpoints[]` для sing-box
  1.14.11 (`{type:"wireguard", tag, address, private_key, mtu, peers:[{address, port, public_key, allowed_ips:["0.0.0.0/0","::/0"], …}]}`) —
  маппинг профиля wgcf 1-в-1. Но по S2 (`m6-spike-s2-warp.md`) в сети владельца **WireGuard WARP (UDP 2408) не проходит**
  (handshake timeout), а MASQUE `usque` проходит по QUIC/443 и HTTP/2/443. На мобильных `usque` (MIT, Go CLI) официально
  не поставляется; варианты — портировать/собрать `usque` под Android (Go/gomobile/исполняемый файл — отдельный спайк)
  или использовать WARP-WG только там, где UDP 2408 открыт. Регистрация WARP без внешнего exe возможна: API Cloudflare
  (как в wgcf: X25519-ключ через `ring`, POST регистрации, получение endpoint/peer key) реализуема в Rust `mobile-core`
  или на стороне приложения; ключи — в Keystore/Keychain. **Вывод: WARP на мобильных — M8.2, не MVP; нужен отдельный
  спайк MASQUE-клиента под мобильные (и согласие владельца на ToS Cloudflare).**
- **Telegram:** в мобильных ОС Telegram ходит на DC по IP (без SNI), поэтому основной путь — маршрут `ip_cidr: TELEGRAM_CIDRS`
  (14 CIDR уже в `singbox.rs`) + домены (`telegram.org`, `t.me`, `telegram.me`, `cdn-telegram.org` и др.) → `proxy`;
  VLESS UDP поддерживает голосовые/видео (при блокировке UDP провайдером — деградация, fail-open). Альтернатива для
  пользователя — встроенный MTProto-прокси в настройках Telegram (не наша задача). `tg-ws-proxy` — Windows-мост для
  Telegram Desktop (WS), на мобильные не переносится.

---

## 8. Рекомендуемый порядок работ

1. **T8.0.1 сразу:** `crates/mobile-core` (C ABI/JSON, без новых крейтов; `parse_subscription` с локальными входами и
   `response`, `build_mobile_config` по шаблону §3.3, `redact`, `free_string`), юнит-тесты на фикстурах + golden
   `perehod-mobile.json` с проверкой `sing-box check 1.14.11` (в CI/локально, бинарь по SHA-256), добавить `LICENSE`
   (GPL-3.0) и записи в `docs/THIRD_PARTY.md`; DTO опций; `scripts\check.ps1` зелёный.
2. **T8.0.2 сразу:** `ctl mobile export [--out profile.json] [--service …]` + IPC/UI «Экспорт для телефона»; экспорт из
   DPAPI-серверов и текущих маршрутов; предупреждение о секретах, secret-scan; опционально `--links` (v2rayN-формат).
   После этого владелец может проверить Phase 0 на iPhone (`sing-box MT` из RU App Store) и Android (APK SFA) без
   нашего приложения — это главный практический результат при отсутствии устройства/аккаунта.
3. **CI-каркас (github actions):** `libbox-android` (сначала проверить сборку `libbox.aar` из тега `v1.14.11`), `mobile-core`
   Android targets, `android-apk` debug; параллельно — Android-приложение T8.0.3/T8.0.4 (Kotlin/Compose, `VpnService` +
   `CommandServer` + `CommandClient`, Keystore, per-app split, foreground notification, fail-open). Без устройства —
   unit-тесты и эмулятор в CI/локально (если ставить), живой QA — владелец по APK.
4. **iOS-волна (T8.1.1):** SwiftUI + NetworkExtension + libbox.xcframework + mobile-core; сборка unsigned в GitHub Actions
   macOS; без Apple-аккаунта — только компиляция/инструкция. С появлением Mac/аккаунта (организация) — подпись,
   TestFlight/Ad Hoc (T8.1.2), затем решение по App Store после юр. оценки.
5. **M8.2:** WARP (спайк MASQUE под мобильные или WG-endpoint там, где работает UDP 2408), полный туннель, диагностика,
   EN-локализация.

При отсутствии устройства/Apple-аккаунта: делать T8.0.1/T8.0.2, CI-каркас и Android/iOS-исходники; всё, что нельзя
проверить (живой VPN, App Review, реальные лимиты памяти/батареи), честно фиксировать как «не проверено» и закрывать
чек-листом владельца §6.5.

---

## 9. Риски

| Риск | Влияние | Мера |
|---|---|---|
| Сборка libbox из тега (gomobile/NDK r28/JDK 17/iOS-патч Go/`with_naive_outbound` CGO) | Блокирует Android/iOS MVP | CI-сборка и кэш; урезанный набор тегов без Naive/Clash/Tailscale; пин Go 1.26.12/gomobile v0.1.13/NDK 28.0.13004108; проверять `sing-box check` и на устройстве |
| GPLv3 + доп. условие + App Store DRM | Юридический риск, удаление/отказ | Открытые исходники GPL-3.0, свой бренд «Perehod» без «sing-box», TestFlight/Ad Hoc/самосборка; App Store — только после юр. оценки и как организация (5.4) |
| 5.4 (организация, данные, локальные законы РФ о VPN) | Отказ ревью/удаление | Организация, нет телеметрии/рекламы, экран уведомления + privacy policy; не обещать App Store; основной канал — Phase 0/TestFlight/Ad Hoc |
| Нестабильность `experimental/libbox` (1.14.11 vs 1.14.15 в сторе) | Ломается конфиг/API | Пин версии, изоляция обёрткой, `CheckConfig` при импорте/старте, fallback direct |
| Память NetworkExtension на iOS | OOM-убийство расширения | `OomKillerEnabled`/`OomMemoryLimit`, тег `with_low_memory`, компактный конфиг, лимит кэшей |
| Кросс-сборка Rust (`ring`, NDK/Xcode), `jni`-крейт без `cesu8`/`combine` в кэше | Сборка mobile-core | C ABI/JSON без новых крейтов; NDK clang/Xcode; тонкий JNI-shim или `jni` с сетью; targets в CI |
| Секреты в экспортированном JSON (UUID, пароли, ключи) | Утечка | Только по явному действию + предупреждение; не логировать/не в отчёты; Keystore/Keychain; secret-scan |
| `curl.exe`/Windows-профиль в mobile-core | Не работает на мобильных | Разделить fetch (приложение) и parse/build (mobile-core); мобильный шаблон §3.3 |
| Отсутствие устройства/аккаунта/ключа INCY | Непроверенный рантайм | Phase 0 силами владельца, CI-артефакты, честный статус «не проверено» |
| Размер APK/IPA и квоты артефактов | Не влезть в 45 МБ / 500 МБ | Только arm64 (+armeabi-v7a), минимальный UI, урезанные теги libbox, retention артефактов |
| DNS/маршрутизация на мобильных не проверена живьём (`dns_mode:hijack`, `detour:"proxy"`, `reverse_mapping`, `sniff`) | Туннель/резолв может вести себя иначе | Первый живой тест владельца по чек-листу (YouTube/Discord через резерв, protected/локальные напрямую, стоп → интернет напрямую); при сбоях — упрощение DNS до `local`/direct DoH и поверка на 1.14.15 |
| WARP-WG не проходит в сети владельца (S2) | WARP на мобильных бесполезен в РФ-сетях | Отложить до спайка MASQUE/`usque` под мобильные; не включать в MVP |

---

## 10. Источники (все проверены 31.12.2026)

- `https://github.com/SagerNet/sing-box/tree/v1.14.11` (commit `dd41fd809165ededc39f55d8017713cc7a223b30`):
  `experimental/libbox/*.go`, `ffi.json`, `LICENSE`, `go.mod`, `Makefile`, `cmd/internal/build_libbox/main.go`,
  `cmd/internal/build_shared/sdk.go`, `.github/workflows/build.yml`, `.github/patch_go_for_ios.sh`,
  `docs/configuration/{inbound/tun.md, route/index.md, route/rule.md, route/rule_action.md, dns/index.md,
  dns/server/https.md, dns/server/local.md, shared/dial.md}`, `docs/clients/{android/index.md, apple/index.md, general.md}`,
  `docs/installation/build-from-source.md`
- `https://api.github.com/repos/SagerNet/sing-box/releases/tags/v1.14.11` (164 ассета, `published_at 2026-12-23T10:07:38Z`);
  `https://raw.githubusercontent.com/SagerNet/sing-box/v1.14.11/LICENSE`
- `https://github.com/SagerNet/sing-box-for-android` @ `7c8204b4ae8dcb27b58c549ab5c37984d7703682` (и HEAD `176cc080…`):
  `README.md`, `LICENSE`, `build.gradle.kts`, `app/build.gradle.kts`, `gradle/wrapper/gradle-wrapper.properties`,
  `app/src/main/java/io/nekohasekai/sfa/{bg/VPNService.kt, bg/BoxService.kt, bg/PlatformInterfaceWrapper.kt,
  compose/screen/configuration/ProfileImportHandler.kt, compose/screen/configuration/NewProfileViewModel.kt, settings/Settings.kt}`
- `https://github.com/SagerNet/sing-box-for-apple` @ `072d7c659d0500173d3edc8a915a8e5a3954a127` (и HEAD `0adba2bc…`):
  `README.md`, `LICENSE`, `Makefile`, `Extension/Extension.entitlements`, `SFI/SFI.entitlements`,
  `Extension/PacketTunnelProvider.swift`, `Library/Network/{ExtensionProvider.swift, ExtensionPlatformInterface.swift}`,
  `ApplicationLibrary/Views/Profile/{NewProfileView.swift, NewProfileViewModel.swift, ImportProfileViewModel.swift}`,
  `ApplicationLibrary/Views/Profile/EditProfileContentViewModel.swift`
- iTunes lookup/search API (`itunes.apple.com`): `id=6785326793` (`sing-box MT`, US/RU/DE/KZ), `id=6472431552` (Karing),
  `id=932747118` (Shadowrocket), `id=6596777532` (Hiddify), `id=6450534064` (Streisand), поиск по RU-стору
- `https://developer.apple.com/app-store/review/guidelines/` (5.4 VPN Apps), `https://developer.apple.com/programs/enroll/`,
  `https://developer.apple.com/support/enrollment/` (99 $/год, организации), `developer.apple.com/tutorials/data/documentation/
  bundleresources/entitlements/com.apple.developer.networking.networkextension.json` (значения entitlement)
- `https://docs.github.com/en/billing/concepts/product-billing/github-actions` и `.../reference/runners/github-hosted-runners`
  (тарифы, бесплатные публичные репо, раннеры `xcode-27`/`macos-26`)
- `https://github.com/altstoreio/AltStore` (README), `https://github.com/SideStore/SideStore` (README, 7-day dev period)
- Wikipedia (API extracts): `VLC_media_player` (удаление из App Store 2011, перелицензирование 2013/2015),
  `GNU_General_Public_License` (несовместимость GPL с DRM App Store)
- README клиентов: `hiddify/hiddify-app`, `MatsuriDayo/NekoBoxForAndroid`, `KaringX/karing`, `2dust/v2rayNG`
- Локально: `sing-box.exe 1.14.11` (temp-копия из прошлого спайка), `sing-box check/format` для `mobile-template.json`
  (SHA-256 `6da5681647031cf1c43c3b062bb05ba6bb5fe6c0d513cb29033dab7c4a4cb4f2`) и `built-config.json` прототипа;
  `cargo test --offline` прототипа (2/2 ok); `itunes.apple.com/lookup?id=6785326793&country=ru`.
- Временные файлы (не в git): `%LOCALAPPDATA%\Temp\perehod-diag\m8-spikes\{sing-box-src, sfa, sfapple, mobile-core-proto,
  mobile-template.json, mobile-template-windows-fields.json, release-v1.14.11.json}`.
