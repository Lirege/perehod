# Perehod Mobile — Android MVP (T8.0.3a / M8.0)

Нативное Android-приложение (Kotlin + Jetpack Compose Material3) — тонкий клиент к
mobile-core и libbox (sing-box v1.14.11). **Это не DPI-обход как на ПК**: на
Android нет winws2/WinDivert; приложение поднимает `VpnService` и направляет
выбранные сервисы/свои сайты через резерв (подписку INCY), остальной трафик идёт
напрямую (fail-open). В UI и документации нет обещаний «VPN-анонимности».

## Структура

```
mobile/android/
  settings.gradle.kts, build.gradle.kts, gradle.properties
  app/build.gradle.kts                 # com.lirege.perehod, versionName 0.8.0-dev
  app/src/main/AndroidManifest.xml     # VpnService specialUse, permissions, queries
  app/src/main/cpp/
    CMakeLists.txt                     # perehod_jni.so (link с libperehod_mobile_core.so)
    perehod_jni.c                      # JNI-shim (UTF-16 <-> UTF-8, free_string)
  app/src/main/java/com/lirege/perehod/
    NativeCore.kt                      # external fun version/decodeIncy/parseSubscription/buildConfig/redact
    SecureStore.kt                     # EncryptedSharedPreferences (Keystore AES256-GCM)
    SettingsStore.kt                   # несекретные настройки (тема, маршруты, per-app)
    SubscriptionRepository.kt          # импорт incy/URL, HTTPS-загрузка, config.json
    PlatformLocalDns.kt                # NetworkTracker + платформенный DNS (DnsResolver)
    AndroidPlatformInterface.kt        # PlatformInterface libbox (openTun, protect, interfaces)
    LibboxRuntime.kt                   # LibboxSetup + CommandServer/OverrideOptions
    PerehodVpnService.kt               # VpnService + foreground notification + fail-open
    MainViewModel.kt, MainActivity.kt, ui/*.kt
  app/src/test/kotlin/.../DomainRulesTest.kt
.github/workflows/android-build.yml    # CI: mobile-core + libbox.aar + APK
```

## Ключевые решения

- **JNI:** Kotlin вызывает `NativeCore` (`libperehod_jni.so`); C-shim вызывает C ABI
  `perehod_mobile_*`, конвертирует **стандартный UTF-8** C ABI в UTF-16 `NewString`
  (и обратно `GetStringChars` → UTF-8), затем освобождает malloc-строку через
  `perehod_mobile_free_string`. `NewStringUTF` не используется для данных (только
  ASCII-фолбэк при OOM), поэтому кириллица и маска `•` (U+2022) корректны; эмодзи
  в UI не используются. Ссылки `libperehod_mobile_core.so` — через `DT_NEEDED` по
  имени (`IMPORTED_NO_SONAME`), библиотека лежит рядом в APK.
- **Секреты:** ключ/URL подписки, серверы (`servers` JSON с UUID/паролями/ключами) и
  безопасный `view` хранятся только в `EncryptedSharedPreferences` (MasterKey
  AES256_GCM в Android Keystore); `allowBackup=false` + `dataExtractionRules` +
  `backup_rules` исключают файлы/prefs из бэкапа и переноса. `config.json` пишется
  в `filesDir` (приватный каталог, содержит секреты) и не логируется. В UI
  показываются только `view`/маска источника; сетевые ошибки и ошибки ядра
  показываются без URL/тела/ключей; `PerehodVpnService.safeError` прогоняет текст
  через `NativeCore.redact`.
- **Импорт подписки:** `SubscriptionRepository` принимает `incy://crypt1/…`
  (локально через `NativeCore.decodeIncy`) или `https://`-URL (только https, без
  userinfo); скачивание — `HttpURLConnection` с таймаутами 10/20 с, лимитом тела
  4 МиБ и передачей `{url,status,headers,body}` в `NativeCore.parseSubscription`.
  Заголовки метаданных (`profile-title`, `subscription-userinfo`, …) пересылаются в
  нижнем регистре. Обновление повторяет импорт из сохранённого источника.
- **Конфиг:** `NativeCore.buildConfig` получает `{servers, options}`;
  `proxy_domains` = домены включённых сервисов (каталог 10 сервисов, по умолчанию
  YouTube/Discord/Twitch/Telegram/Instagram), `custom_proxy_domains` = свои сайты
  (валидация `DomainRules` + нормализация mobile-core); при выключенном Telegram
  передаётся `telegram_cidrs: []`; `direct_domains`/DoH/MTU — дефолты mobile-core.
  Выбранный сервер перемещается первым в массиве `servers`, чтобы стать `default`
  селектора `proxy`. Готовый JSON пишется в `filesDir/config.json`.
- **VpnService + libbox:** `PerehodVpnService` (foreground, канал
  `perehod_vpn`, тип `specialUse` + `PROPERTY_SPECIAL_USE_FGS_SUBTYPE="vpn"`,
  действие «Остановить»). `AndroidPlatformInterface` реализует `PlatformInterface`
  v1.14.11: `openTun` → `VpnService.Builder` по `TunOptions`/`OverrideOptions`
  (`172.19.0.1/30`, DNS `172.19.0.2`, маршрут `0.0.0.0/0`, `allowBypass`,
  per-app include/exclude), `autoDetectInterfaceControl` → `protect(fd)`,
  монитор сети `NetworkTracker`, платформенный DNS через `DnsResolver`
  (API 29+) / `Network.getAllByName` (API 26–28). `LibboxRuntime`:
  `Libbox.setup` (base/work/temp в приватных каталогах, `fixAndroidStack` как в
  SFA), `CommandServer(handler, platformInterface).start()`,
  `startOrReloadService(config, OverrideOptions(autoRedirect=false, include/exclude))`.
  Остановка/сбой/`onRevoke()` закрывают TUN и `CommandServer` — система снимает
  VPN, интернет идёт напрямую; при ошибке показывается уведомление «Не удалось
  запустить защиту — интернет идёт напрямую».
- **Per-app split:** режимы «выкл / только выбранные / кроме выбранных»;
  список — launcher-приложения (`<queries>` для MAIN/LAUNCHER, без
  `QUERY_ALL_PACKAGES`); пакеты сохраняются в `SettingsStore`. Свой пакет
  добавляется в include / исключается из exclude (как в SFA); изменения
  применяются при следующем запуске защиты.
- **UI (русский, Material3, тема system/light/dark):** вкладки Главная (статус,
  большая кнопка Вкл/Выкл, подписка/сервер, честная подпись «Защита доступа: обход
  блокировок. Это не VPN-анонимность: обычный трафик идёт напрямую»), Подписка
  (импорт, статус/метаданные, обновить/удалить), Маршруты (тумблеры сервисов,
  свои сайты, выбор сервера), Настройки (тема, per-app, «О приложении» с
  GPL-3.0 и notice про libbox/sing-box v1.14.11). Разрешение VPN — через
  `VpnService.prepare` + `ActivityResultContracts.StartActivityForResult`;
  POST_NOTIFICATIONS запрашивается на API 33+ перед стартом. Телеметрии нет.
- **Gradle:** Kotlin 2.0.21, AGP 8.7.3, Gradle 8.9, JDK 17, Compose BOM
  2024.12.01, `minSdk 26`, `compileSdk/targetSdk 35` (стабильно доступный
  compileSdk вместо 37 из S9; AGP 8.7.3 проверен с 35), NDK r28
  `28.0.13004108`, ABI `arm64-v8a`, `armeabi-v7a`, `x86_64`,
  `applicationId com.lirege.perehod`, `versionName 0.8.0-dev`, `versionCode 1`.
  Wrapper-бинарник в репозиторий не кладётся: CI использует
  `gradle/actions/setup-gradle` с `gradle-version: 8.9`; локально — Gradle
  8.9 или `gradle wrapper --gradle-version 8.9`.

## CI (`.github/workflows/android-build.yml`)

Триггеры: `workflow_dispatch` и `push` по `mobile/android/**` (а также
`mobile/README.md`, `.github/workflows/android-build.yml`,
`crates/mobile-core/**`). Окружение: `ubuntu-latest`, JDK 17 Temurin, Android SDK
(`platforms;android-35`, `build-tools;35.0.0`, `platform-tools`,
`cmake;3.22.1`), NDK `28.0.13004108`, Go `1.26.12`, Rust stable + Android
targets. Android SDK ставится через `android-actions/setup-android@v4`
(`v3` падал на `sdkmanager tools`: пакет `tools` удалён из репозитория SDK).

1. **mobile-core-test** — `cargo test --locked -p perehod-mobile-core` (host).
2. **mobile-core-android** (матрица 3 ABI) — `cargo build --locked --release
   --target <t> -p perehod-mobile-core` с NDK clang (`*26-clang`), `llvm-strip`,
   проверка экспортируемых символов `perehod_mobile_*`; артефакт
   `mobile-core-<abi>`.
3. **libbox-build** (матрица `android/arm64`, `android/arm`, `android/amd64`) —
   shallow checkout `SagerNet/sing-box` тега `v1.14.11` с проверкой commit
   `dd41fd809165ededc39f55d8017713cc7a223b30`; `go install
   github.com/sagernet/gomobile/cmd/{gomobile,gobind}@v0.1.13`;
   `go run ./cmd/internal/build_libbox -target android -platform android/<arch>`
   (официальный скрипт; собирает `libbox.aar` и `libbox-legacy.aar`, в артефакт
   идёт только `libbox.aar`); кэш Go-модулей/сборки.
4. **libbox-aar** — `go run ./cmd/internal/merge_aar -output libbox.aar …`
   (официальный мерж трёх ABI), артефакт `libbox-aar`.
5. **android-apk** — раскладывает `libbox.aar` в `app/libs/` и
   `libperehod_mobile_core.so` в `app/src/main/jniLibs/<abi>/`, затем
   `gradle --no-daemon :app:testDebugUnitTest` и
   `gradle --no-daemon :app:assembleDebug`; загружает
   `perehod-android-0.8.0-dev-debug.apk`, `SHA256SUMS.txt` (и `mapping/`, если
   появится). Debug-сборка без minify, поэтому mapping.txt для неё не создаётся.

Примечание по libbox: официальный `build_libbox` собирает полный набор тегов
(включая `with_naive_outbound`/`with_tailscale`) и строит оба AAR (main + legacy).
Это тяжелее урезанного набора из S9, зато воспроизводит официальный CI sing-box;
при проблемах CI допустим fallback на урезанные теги (`with_gvisor,with_quic,
with_wireguard,with_utls,http2legacy,badlinkname,tfogo_checklinkname0`) через
прямой `gomobile bind` с теми же флагами `-target/-androidapi 24/-javapkg=
io.nekohasekai/-libname=box`.

## Локальная сборка

Нужны: JDK 17 (Temurin), Android cmdline-tools, Go 1.26.12, Rust (rustup),
Git, CMake 3.22.1 (ставится через sdkmanager). На Windows libbox надёжнее
собирать в WSL2/Linux (в `build_shared/sdk.go` PATH склеивается через `:`).

```bash
# 1. Android SDK/NDK
sdkmanager --licenses
sdkmanager "platforms;android-35" "build-tools;35.0.0" "platform-tools" \
  "cmake;3.22.1" "ndk;28.0.13004108"

# 2. mobile-core под 3 ABI (из корня репозитория)
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
NDK="$ANDROID_SDK_ROOT/ndk/28.0.13004108"
TC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
build_core() { # <rust-target> <clang-prefix> <abi>
  local t="$1" cc="$2" abi="$3"
  local env_t="${t//-/_}" env_u="${env_t^^}"
  env "CC_${env_t}=$TC/${cc}-clang" "CXX_${env_t}=$TC/${cc}-clang++" \
      "AR_${env_t}=$TC/llvm-ar" "CARGO_TARGET_${env_u}_LINKER=$TC/${cc}-clang" \
      cargo build --locked --release --target "$t" -p perehod-mobile-core
  mkdir -p "mobile/android/app/src/main/jniLibs/$abi"
  cp "target/$t/release/libperehod_mobile_core.so" "mobile/android/app/src/main/jniLibs/$abi/"
}
build_core aarch64-linux-android aarch64-linux-android26 arm64-v8a
build_core armv7-linux-androideabi armv7a-linux-androideabi26 armeabi-v7a
build_core x86_64-linux-android x86_64-linux-android26 x86_64

# 3. libbox.aar из тега v1.14.11 (Linux/WSL2)
git clone --depth 1 --branch v1.14.11 https://github.com/SagerNet/sing-box.git /tmp/sing-box
cd /tmp/sing-box && git rev-parse HEAD   # dd41fd809165ededc39f55d8017713cc7a223b30
go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.13
go install github.com/sagernet/gomobile/cmd/gobind@v0.1.13
export PATH="$PATH:$(go env GOPATH)/bin"
for arch in arm64 arm amd64; do
  go run ./cmd/internal/build_libbox -target android -platform "android/$arch"
  mkdir -p "/tmp/libbox-$arch" && cp libbox.aar "/tmp/libbox-$arch/libbox.aar"
done
go run ./cmd/internal/merge_aar -output libbox.aar \
  /tmp/libbox-arm64/libbox.aar /tmp/libbox-arm/libbox.aar /tmp/libbox-amd64/libbox.aar
cp libbox.aar <repo>/mobile/android/app/libs/libbox.aar

# 4. APK (из mobile/android)
cd <repo>/mobile/android
gradle :app:testDebugUnitTest :app:assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

Требования `build_libbox`: `java --version` должен содержать `openjdk 17`,
`ANDROID_HOME` с принятой лицензией (`licenses/android-sdk-license`), NDK
`28.0.13004108` в `$ANDROID_HOME/ndk/`. `libbox.aar` и `jniLibs/` в git не
коммитятся (`.gitignore`). Для release-APK нужен keystore владельца вне
репозитория (`versionCode`/`versionName` — в `app/build.gradle.kts`).

## Ограничения и что не проверено

- **Локально Gradle/NDK/Go/JDK17/adb на машине разработки отсутствуют** —
  исходники написаны по документации и по коду официального клиента
  `sing-box-for-android` (commit `7c8204b…`, тег libbox v1.14.11). Сборка в
  GitHub Actions проверена и зелёная: `mobile-core` (host-тесты + 3 ABI),
  `libbox.aar` (3 ABI + merge), JVM unit-тесты и `assembleDebug`; артефакт
  `perehod-android-0.8.0-dev-debug.apk` — универсальный debug на 3 ABI
  (~101 МиБ; цель ≤45 МБ относится к arm64 release в T8.0.5). Живой прогон APK —
  на устройстве владельца.
  Точные сигнатуры libbox (`PlatformInterface`, `CommandServer`,
  `CommandServerHandler`, `TunOptions`, `OverrideOptions`, `SetupOptions`)
  взяты из `docs/research/mobile-spike.md` §2.3 и кода SFA того же тега.
- Живой тест VPN (разрешение ОК, YouTube/Discord через резерв, protected/локальные
  напрямую, стоп/отзыв → интернет напрямую, переключение сетей, battery drain,
  per-app на устройстве) не выполнялся — это T8.0.4/T8.0.5, нужен телефон.
  Сервис намеренно использует `START_NOT_STICKY`: после убийства процесса система
  снимает VPN (fail-open), а автоперезапуск без согласия пользователя не делается;
  watchdog/автоподъём — задача T8.0.4.
- `compileSdk/targetSdk 35` (не 37): выбран стабильный AGP 8.7.3/JDK 17; при
  обновлении AGP можно поднять до 37. `libbox.aar` собран с `minSdk 24` — с
  нашим `minSdk 26` совместим.
- `local` DNS реализован через `DnsResolver` (API 29+); на API 26–28 —
  `Network.getAllByName` (A/AAAA). `getInterfaces`/`NetworkTracker` используют
  `allNetworks` и исключают VPN-транспорт; при смене сети поведение нужно
  проверить на устройстве.
- CI требует прав на запуск workflows (публичный репозиторий: стандартные
  раннеры бесплатны; приватный — минуты). `libbox-build` тяжёлый (3 ABI ×
  сборка main+legacy); при нестабильности — кэш/урезанные теги (см. выше).
- Лицензии: приложение и mobile-core — **GPL-3.0**; `libbox` (sing-box v1.14.11)
  — GPLv3 + дополнительное условие (не использовать имя/не подразумевать связь с
  SagerNet). Название приложения — только «Perehod», описание — «клиент к вашей
  подписке». Google Play/сторы — отдельное решение; GPLv3 совместим с Play,
  но требует публикации исходников.
