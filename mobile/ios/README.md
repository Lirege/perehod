# Perehod для iOS (M8.1 / T8.1.1) — исходники, unsigned CI, сборка на Mac

Нативное iOS-приложение (SwiftUI) + NetworkExtension `PacketTunnelProvider`
(NETunnelProviderManager / NEVPNManager API) + libbox (sing-box v1.14.11) +
`perehod-mobile-core` (Rust staticlib, C ABI).

**Честно о продукте:** на iOS нет winws2/WinDivert и SNI-фрагментации; Perehod
Mobile — это VPN-клиент к вашему резерву (подписка INCY): выбранные сервисы и
«свои сайты» идут через туннель, остальной трафик и локальные/защищённые адреса
— напрямую (fail-open). Это **не VPN-анонимность** и не «DPI-обход как на ПК».
Per-app split (раздельный туннель по приложениям) на iOS **недоступен** — в UI
это явно написано, функция не обещается. Телеметрии и рекламы нет.

> **Статус:** исходники и CI готовы; **компиляция Swift/Xcode и сборка libbox
> локально не проверялись** (на машине разработки Windows, нет Mac/Xcode/Go-тулчейна
> под Apple). Проверка — в GitHub Actions macOS (unsigned) и на Mac владельца.
> Без Mac + Apple Developer Program (как организация) приложение не подписать и
> не установить на iPhone. На iPhone уже сейчас работает Phase 0 — экспорт
> `perehod-mobile.json` с ПК и импорт в `sing-box MT` (см.
> `docs/research/mobile-spike.md` §3.4).

## Структура `mobile/ios/`

```
mobile/ios/
  project.yml                        # XcodeGen: 2 таргета (PerehodApp + PerehodTunnel)
  Config/
    PerehodApp-Info.plist            # приложение
    PerehodTunnel-Info.plist         # NSExtension (packet-tunnel), principal class
    PerehodApp.entitlements          # packet-tunnel-provider + App Group
    PerehodTunnel.entitlements       # packet-tunnel-provider + App Group
  Shared/                            # компилируется в оба таргета
    AppGroup.swift                   # group.com.lirege.perehod, пути config.json, AppInfo
    MobileCore.swift                 # вызовы C ABI perehod_mobile_* + redact/ошибки
  PerehodApp/                        # SwiftUI-приложение
    PerehodApp.swift                 # @main, тема system/light/dark
    AppModel.swift                   # ObservableObject-состояние (аналог StateFlow)
    Models.swift, DomainRules.swift, ServiceCatalog.swift
    KeychainStore.swift              # Keychain, kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    SettingsStore.swift              # UserDefaults: тема, маршруты, выбранный сервер
    SubscriptionRepository.swift     # импорт incy:// / HTTPS (лимит 4 МиБ), config.json
    VPNManager.swift                 # NETunnelProviderManager, статус NEVPNStatus
    PerehodMobileCore-Bridging-Header.h
    Views/                           # Главная, Подписка, Маршруты, Настройки (RU)
  PerehodTunnel/                     # NetworkExtension
    PacketTunnelProvider.swift       # startTunnel/stopTunnel/sleep/wake/handleAppMessage
    LibboxBridge.swift               # Setup/CommandServer/startOrReloadService (libbox v1.14.11)
    TunnelPlatformInterface.swift    # PlatformInterface: openTun (TUN settings), NWPathMonitor
    PerehodMobileCore-Bridging-Header.h
  vendor/                            # НЕ коммитится (.gitignore): xcframework из CI/сборки
```

## Ключевые решения

- **Секреты:** ключ/URL подписки, `servers` и безопасный `view` хранятся только
  в **Keychain** (`kSecClassGenericPassword`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`,
  без синхронизации/бэкапа). Несекретные настройки — `UserDefaults`. В логи
  ничего не пишется; ошибки ядра/туннеля прогоняются через
  `perehod_mobile_redact`. `config.json` (содержит секреты) пишется в App Group
  container с `.completeFileProtectionUntilFirstUserAuthentication` и
  `isExcludedFromBackup = true`; `libbox` snapshot тоже лежит в App Group.
- **App Group:** `group.com.lirege.perehod` (в `Shared/AppGroup.swift`,
  `Config/*.entitlements`, `project.yml`). При смене Bundle ID/App Group нужно
  поменять значения во всех трёх местах и зарегистрировать их в Apple Developer
  Portal.
- **Bundle ID:** `com.lirege.perehod` (app), `com.lirege.perehod.tunnel`
  (расширение). Deployment target iOS 15.0 (как `-iosversion=15.0` у libbox).
  Entitlements: `com.apple.developer.networking.networkextension =
  [packet-tunnel-provider]` у обоих таргетов (нужен приложению для
  `NETunnelProviderManager` и расширению) + App Group у обоих.
- **VPN:** `NETunnelProviderManager` (семейство `NEVPNManager` API):
  `loadAllFromPreferences` → `NETunnelProviderProtocol` с
  `providerBundleIdentifier = com.lirege.perehod.tunnel`, `serverAddress =
  "Perehod"` (placeholder, внешнего сервера нет), `isOnDemandEnabled = false`,
  `includeAllNetworks = false` (split routing задаётся route-правилами sing-box),
  `saveToPreferences` → `loadFromPreferences` → `startVPNTunnel()`. Системный
  запрос разрешения на VPN iOS показывает сам при первом сохранении/старте.
  Статус — `NEVPNStatus` (`.connected/.connecting/.reasserting/.disconnecting/...`).
- **Расширение (`PerehodTunnel`):** читает `config.json` из App Group, поднимает
  `LibboxSetup` (пути в App Group/tmp, `debug=false`, `oomKillerEnabled=true` —
  лимит памяти NetworkExtension), `LibboxNewCommandServer`,
  `startOrReloadService(config, LibboxOverrideOptions(autoRedirect=false))`.
  `openTun` строит `NEPacketTunnelNetworkSettings`: IPv4 из `TunOptions`
  (`172.19.0.1/30`), DNS `172.19.0.2`, default route `0.0.0.0/0`, исключения из
  `TunOptions`; **IPv6 намеренно не включается** (IPv6-трафик идёт напрямую,
  fail-open). Дескриптор TUN — `packetFlow.value(forKeyPath: "socket.fileDescriptor")`
  или `LibboxGetTunnelFileDescriptor()` (как в официальном `sing-box-for-apple`).
  `startTunnel` при ошибке пробрасывает её (система снимает VPN — интернет
  напрямую); `stopTunnel`/`sleep`/`wake` → stop/pause/wake libbox;
  `handleAppMessage` понимает `"status"` и `"reload"` (перечитать `config.json`
  и перезапустить сервис); `serviceStop` от libbox → `cancelTunnelWithError(nil)`.
- **Импорт подписки:** `incy://crypt1/…` декодируется локально
  (`perehod_mobile_decode_incy`), HTTPS-ссылка скачивается `URLSession`
  (эфемерная сессия, таймауты 20/40 с, без cookies/кэша, тело ≤ 4 МиБ:
  проверка Content-Length и фактического размера), заголовки метаданных
  (`profile-title`, `subscription-userinfo`, …) пересылаются в нижнем регистре в
  `perehod_mobile_parse_subscription`. Конфиг собирает
  `perehod_mobile_build_config` (`proxy_domains` из включённых сервисов,
  `custom_proxy_domains` — свои сайты, `telegram_cidrs: []` при выключенном
  Telegram); выбранный сервер (`srv-N`) перемещается первым в `servers`.
- **UI (русский, system/light/dark):** вкладки Главная / Подписка / Маршруты /
  Настройки; вкладка «Подписка» — импорт/обновление/удаление (удаление
  останавливает VPN); «Маршруты» — 10 сервисов (по умолчанию YouTube, Discord,
  Twitch, Telegram, Instagram), свои домены (валидация `DomainRules`, ≤ 200),
  выбор сервера; «Настройки» — тема, честная пометка об отсутствии per-app split,
  «О приложении» с GPL-3.0 и notice про libbox/sing-box v1.14.11. Изменения
  маршрутов/сервера применяются при следующем запуске защиты.
- **Иконки приложения** в репозиторий не добавлены (для компиляции не нужны);
  перед TestFlight/App Store добавьте `Assets.xcassets` с AppIcon.

## CI: `.github/workflows/ios-build.yml`

Триггеры: `workflow_dispatch` и `push` по `mobile/ios/**`, `crates/mobile-core/**`,
`.github/workflows/ios-build.yml`. Раннер `macos-15` (Apple Silicon), без подписи
и архива.

1. **mobile-core-ios** — Rust targets `aarch64-apple-ios` + `aarch64-apple-ios-sim`,
   `cargo build --locked --release -p perehod-mobile-core`, проверка символов
   `perehod_mobile_*` через `nm`, сборка `PerehodMobileCore.xcframework`
   (`xcodebuild -create-xcframework`).
2. **libbox-xcframework** — shallow checkout `SagerNet/sing-box` тега `v1.14.11`
   с проверкой commit `dd41fd809165ededc39f55d8017713cc7a223b30`, Go `1.26.12`
   (`actions/setup-go`), патч Go для iOS (`sing-box/.github/patch_go_for_ios.sh`),
   `gomobile/gobind@v0.1.13`, `go run ./cmd/internal/build_libbox -target apple
   -platform ios/arm64` и `-platform iossimulator/arm64`, затем официальный
   `go run ./cmd/internal/merge_apple_xcframework` → `Libbox.xcframework`
   (слайсы device + simulator). Кэш Go-модулей/сборки.
3. **ios-unsigned** — скачивает оба xcframework в `mobile/ios/vendor/`,
   `brew install xcodegen`, `xcodegen generate`, затем
   `xcodebuild -project Perehod.xcodeproj -scheme PerehodApp -sdk iphonesimulator
   -destination 'generic/platform=iOS Simulator' ARCHS=arm64
   CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build`
   (`PerehodApp` зависит от `PerehodTunnel`, собираются оба таргета); проверяет
   наличие `Perehod.app/PlugIns/PerehodTunnel.appex` и загружает
   `build/xcodebuild.log` (артефакт `ios-build-log`, `if: always()`).

**Что CI не делает:** не подписывает, не архивирует IPA, не запускает VPN
(в симуляторе `NEPacketTunnelProvider` не работает), не проверяет живой туннель.

## Сборка на Mac (владелец)

Нужны: Mac с актуальным Xcode (16+, лучше новее), XcodeGen, Rust (`rustup`),
Go 1.26.12, Git, Homebrew.

```bash
brew install xcodegen
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
```

### 1. `PerehodMobileCore.xcframework` (Rust, device + simulator)

```bash
# из корня репозитория Perehod
cargo build --locked --release --target aarch64-apple-ios -p perehod-mobile-core
cargo build --locked --release --target aarch64-apple-ios-sim -p perehod-mobile-core
mkdir -p mobile/ios/vendor
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libperehod_mobile_core.a \
  -library target/aarch64-apple-ios-sim/release/libperehod_mobile_core.a \
  -output mobile/ios/vendor/PerehodMobileCore.xcframework
```

### 2. `Libbox.xcframework` (sing-box v1.14.11, официальный способ)

```bash
git clone --depth 1 --branch v1.14.11 https://github.com/SagerNet/sing-box.git /tmp/sing-box
cd /tmp/sing-box
git rev-parse HEAD            # dd41fd809165ededc39f55d8017713cc7a223b30
git tag -f v1.14.11           # build_libbox читает версию через git describe
bash .github/patch_go_for_ios.sh   # патч internal/cpu для iOS (нужен Go 1.26.12)
go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.13
go install github.com/sagernet/gomobile/cmd/gobind@v0.1.13
export PATH="$PATH:$(go env GOPATH)/bin"
export GOTOOLCHAIN=local

go run ./cmd/internal/build_libbox -target apple -platform ios/arm64
mkdir -p /tmp/libbox-device /tmp/libbox-sim
mv Libbox.xcframework /tmp/libbox-device/
go run ./cmd/internal/build_libbox -target apple -platform iossimulator/arm64
mv Libbox.xcframework /tmp/libbox-sim/

# из /tmp/sing-box; <repo> — путь к Perehod
go run ./cmd/internal/merge_apple_xcframework \
  -output <repo>/mobile/ios/vendor/Libbox.xcframework \
  /tmp/libbox-device/Libbox.xcframework /tmp/libbox-sim/Libbox.xcframework
```

Примечания: `build_libbox` собирает полный официальный набор тегов (включая
`with_naive_outbound`, `with_tailscale`), поэтому сборка тяжёлая (десятки минут,
нужно ~8 ГБ RAM); `patch_go_for_ios.sh` меняет установленный Go toolchain
(`go env GOROOT`) — при Homebrew-Go это обычно допустимо. Для сборки только под
устройство (без симулятора) достаточно `ios/arm64` без merge.

### 3. Генерация проекта и запуск

```bash
cd mobile/ios
xcodegen generate
open Perehod.xcodeproj
```

В Xcode для **обоих** таргетов (`PerehodApp` и `PerehodTunnel`):

1. Signing & Capabilities → выберите **Team** (Apple Developer Program,
   организация). При необходимости пропишите `DEVELOPMENT_TEAM` в
   `mobile/ios/project.yml` (`settings.base`).
2. Проверьте Bundle ID: `com.lirege.perehod` и `com.lirege.perehod.tunnel`
   (должны совпадать с App ID в Developer Portal). Для capability
   **Network Extensions** → Packet Tunnel Provider (entitlement
   `com.apple.developer.networking.networkextension` = `packet-tunnel-provider`
   нужен и приложению для `NETunnelProviderManager`, и расширению) и
   **App Groups** включите capability у обоих App ID.
3. App Groups у обоих таргетов: `group.com.lirege.perehod` (зарегистрируйте
   группу в Developer Portal). Entitlements уже в `Config/*.entitlements`.
4. Выберите устройство iPhone (симулятор — только UI: `NEPacketTunnelProvider` в
   симуляторе не запускается) и Run. При первом включении защиты iOS спросит
   разрешение на добавление VPN-конфигурации.

Если меняете Bundle ID / App Group, синхронно обновите:
`project.yml`, `Config/PerehodApp.entitlements`, `Config/PerehodTunnel.entitlements`,
`Shared/AppGroup.swift` (и `mobile/ios/README.md`).

### 4. Архив / TestFlight / Ad Hoc / самостоятельная сборка

Требуется Apple Developer Program **как организация** (правило App Store 5.4 для
VPN-приложений; 99 $/год, D-U-N-S, сайт/рабочий e-mail), одобренный entitlement
`Network Extension (Packet Tunnel Provider)`, App ID для обоих bundle id, App
Group. Варианты канала:

- **Development / Ad Hoc** (до 100 устройств/год по UDID) — сборка из Xcode
  (`Product → Archive` → Distribute App → Ad Hoc/Development) или:
  ```bash
  xcodebuild -project Perehod.xcodeproj -scheme PerehodApp -configuration Release \
    -destination 'generic/platform=iOS' -archivePath build/Perehod.xcarchive archive
  ```
  затем `xcodebuild -exportArchive` с `ExportOptions.plist` (method `ad-hoc` или
  `development`, `teamID`, `provisioningProfiles`). Пример шаблона:
  ```xml
  <key>method</key><string>ad-hoc</string>
  <key>teamID</key><string>XXXXXXXXXX</string>
  <key>signingStyle</key><string>automatic</string>
  ```
- **TestFlight** (внутренние до 100, внешние до 10 000 тестеров, сборка живёт
  90 дней) — Archive → Distribute App → App Store Connect → TestFlight; нужны
  App Store Connect, иконка, privacy policy и прохождение Beta App Review.
- **Самостоятельная сборка** (личный Team / AltStore/SideStore) — бесплатный
  Apple ID даёт сертификат на 7 дней; Network Extension entitlement на personal
  team не гарантируется, для VPN-приложения это ненадёжный канал.
- **App Store** — не обещаем: GPLv3 `libbox`/`sing-box` (см. ниже) и требования
  РФ к VPN-приложениям/лицензиям требуют отдельной юридической оценки.

## Чек-лист владельцу (из S9 §6.5)

| Что | Зачем | Срок/деньги |
|---|---|---|
| iPhone (iOS 15+, лучше 17/18+) для QA | Проверка VPN-расширения на устройстве (симулятор не подходит) | есть/нет; 0 ₽ |
| Mac с актуальным Xcode (или облачный Mac) | Сборка/подпись iOS-приложения (на Windows невозможно) | от 0 ₽ (если есть) / ~$50–200/мес облачный Mac |
| Apple Developer Program **как организация** | App Store/TestFlight, правило 5.4; Network Extension entitlement; Ad Hoc | **99 $/год**; D-U-N-S ~1–2 недели |
| Решение по GPLv3/App Store и каналу (TestFlight / Ad Hoc / только исходники + самостоятельная сборка) | Юридический риск, законы РФ о VPN | решение владельца/юриста |
| Решение по RU App Store (лицензия VPN / не публиковать в RU) | Правило 5.4 + локальные законы | решение владельца |
| (Опц.) платный Apple ID/зарубежный аккаунт для доступа к зарубежным клиентам | Альтернатива, если RU-стор недоступен | — |
| Тестовый ключ INCY (или фикстура) для живого QA | Проверка туннеля на телефоне | у владельца |

До появления Mac/аккаунта на iPhone работает **Phase 0**: с ПК
`ctl mobile export` → `perehod-mobile.json` → приложение `sing-box MT` (App Store
RU, free) → New Profile → Import File → Connect (см. `docs/research/mobile-spike.md`
§3.4). Это не требует нашего iOS-приложения и подписи.

## Лицензии и ограничения

- Приложение и `perehod-mobile-core` — **GNU GPL v3** (открытые исходники в
  этом репозитории, каталог `mobile/ios`).
- `libbox` — часть `sing-box` v1.14.11 (**GPLv3 + дополнительное условие**: не
  использовать имя и не подразумевать связь с SagerNet). Название приложения —
  только **Perehod**; «sing-box» в имени/описании не используется. Линковка
  `libbox` делает приложение производным GPLv3 → исходники открыты, `LICENSE`
  sing-box сохраняется (при сборке/распространении приложите `LICENSE` движка и
  ссылку на тег `v1.14.11`).
- GPLv3 и условия App Store (DRM/ограничения распространения) юридически
  конфликтны (прецедент VLC 2011); `sing-box MT` в App Store присутствует, но
  риск остаётся. Основной путь — открытые исходники + TestFlight/Ad Hoc/своя
  сборка; App Store — после отдельной юридической оценки.
- IPv6 в TUN не заворачивается (fail-open); per-app split на iOS недоступен;
  WARP и диагностика — после MVP (M8.2).
- Секреты (ключ INCY, UUID/пароли серверов) есть в `config.json` в App Group
  container — не пересылайте файлы контейнера/экспортированный JSON третьим
  лицам; логи приложения и туннеля секретов не содержат.

## Что не проверено

- **Локально не компилировалось:** на машине разработки нет macOS/Xcode/Swift,
  Go/Apple-тулчейна и `libbox.xcframework` (Windows). Первая проверка — CI
  `ios-build.yml` (unsigned сборка для симулятора) и Mac владельца.
- Сигнатуры Swift-обёртки libbox v1.14.11 (`LibboxSetupOptions`,
  `LibboxNewCommandServer`, `LibboxCommandServer`, `LibboxPlatformInterfaceProtocol`,
  `LibboxCommandServerHandlerProtocol`, `LibboxGetTunnelFileDescriptor`,
  `LibboxDNSModeDisabled`, `LibboxInterfaceType*`) взяты из официального
  `sing-box-for-apple` того же тега (`Library/Network/ExtensionProvider.swift`,
  `ExtensionPlatformInterface.swift`) и `docs/research/mobile-spike.md` §2.3;
  в CI они проверяются компилятором Swift. Если сборка `libbox-xcframework` в
  CI окажется тяжёлой/нестабильной — используйте урезанный набор тегов из S9
  §2.2 или соберите на Mac по инструкции выше.
- **Живой туннель не проверялся:** разрешение VPN, старт ≤ 3 с, YouTube/Discord
  через резерв, protected/локальные напрямую, стоп/отзыв разрешения → интернет
  напрямую, смена сети (Wi‑Fi/сотовая), память/батарея NetworkExtension, работа
  `handleAppMessage("reload")` на устройстве — это T8.1.2 (нужен iPhone +
  Apple-аккаунт + ключ INCY).
- Подпись/архив/TestFlight/App Review не выполнялись (нет Apple-аккаунта).
