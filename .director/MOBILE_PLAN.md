# Perehod Mobile — план Android/iOS (ветка M8)

Версия плана: 1.0 (31.12.2026). Решение владельца (автономный режим): «добавь в план версию под андроид и айос,
если это возможно; продолжайте в автономном режиме». Этот документ — дополнение к `.director/M6_VISION.md` и
`.director/PLAN.md`; Windows-этапы M6.1–M7.1 им не меняются.

## 0. Вердикт выполнимости

| Платформа | Выполнимость | Что нужно | Реальность в текущем окружении |
|---|---|---|---|
| **Android** | **Да, полноценно** (основная мобильная платформа) | JDK 17, Android SDK (platform 35, build-tools), NDK r27 (или сборка в GitHub Actions ubuntu-latest), Kotlin/Compose, `VpnService`, sing-box `libbox` (pinned v1.14.11), опционально Rust-ядро `perehod-mobile-core` (cargo targets `aarch64-linux-android` и др.) | Сейчас на машине **нет** JDK/Android SDK/NDK/эмулятора/устройства — нужна установка тулчейна (онлайн) либо сборка APK в CI; живой тест на телефоне — за владельцем (или эмулятор). |
| **iOS** | **Ограниченно: код и CI готовим, сборка/подпись/установка — только с macOS + Xcode + Apple Developer** | Mac с Xcode 16+, Apple Developer Program (99 $/год), entitlement **Network Extension (Packet Tunnel Provider)**, SwiftUI + `NEPacketTunnelProvider` + `libbox.xcframework` (сборка через gomobile/Xcode), Keychain, App Groups; канал: TestFlight / App Store / подпись для sideload | На Windows собрать/подписать iOS-приложение **невозможно**; Apple-аккаунта и Mac нет. Но: (1) **Phase 0** — экспорт готового `sing-box` JSON-профиля с ПК и импорт в официальный sing-box/подобный клиент на iOS/Android — работает **уже сейчас** без нашего iOS-приложения; (2) Swift-код и CI-workflow (macOS runner, сборка без подписи) можно подготовить заранее. |
| **Общее ядро** | Да | `crates/mobile-core` (чистый Rust без Windows-зависимостей): декодер `incy://crypt1`, парсинг подписки, генерация мобильного sing-box-конфига (TUN-инбаунд, outbounds, route rules, DNS), redaction | `perehod-common` уже платформенно-нейтрален (serde/sha2/hex/thiserror); `perehod-core::subscription` тоже (ring/hex/serde_json). Нужна тонкая обёртка C ABI/JSON (без новых внешних крейтов) + сборка под Android/iOS. |

**Главное продуктовое отличие мобильной версии (честно):** на Android/iOS **нет** winws2/WinDivert и
SNI-фрагментации без root. Perehod Mobile — это **VPN-клиент к резерву** (подписка INCY; опционально WARP, если
M6.3 Go): весь системный или выбранный трафик идёт через `sing-box` (libbox), защищённые/локальные адреса — напрямую
(fail-open), заблокированные сервисы и «свои сайты» — через туннель. Это закрывает YouTube/Discord/Telegram/
Instagram и IP-блокировки на телефоне, но не заменяет DPI-обход ПК. В UI и документации не обещать «DPI-обход как
на ПК» и «анонимность VPN»: формулировка — «Защита доступа через ваш резерв (подписка/WARP); обычный трафик идёт
напрямую».

## 1. Архитектура

```
┌──────────────────────────── Android (Kotlin + Compose) ────────────────────────────┐
│ UI (Главная/Подписка/Маршруты/Настройки)   EncryptedSharedPreferences/Keystore     │
│        │ IPC/Binder (foreground service)          │                                │
│ PerehodVpnService (VpnService) ── PlatformInterface (libbox) ── sing-box core      │
│        │                                                         (libbox.aar,      │
│        └── perehod-mobile-core (Rust .so, C ABI/JSON):           pinned 1.14.11)   │
│            crypt1 decode, subscription → sing-box JSON, config merge, redaction    │
└─────────────────────────────────────────────────────────────────────────────────────┘

┌──────────────────────────── iOS (SwiftUI + NetworkExtension) ──────────────────────┐
│ App (SwiftUI) — импорт подписки/ключа, статус, настройки маршрутов; Keychain       │
│ App Group (config JSON)                                                            │
│ PacketTunnelProvider (NEPacketTunnelProvider) ── libbox.xcframework ── sing-box    │
│        └── perehod-mobile-core (Rust static lib, C ABI/JSON)                       │
└─────────────────────────────────────────────────────────────────────────────────────┘

┌──────────── Windows (Perehod 0.4–0.7, Phase 0 / экспорт для телефона) ─────────────┐
│ ctl mobile export [--out profile.json] / UI «Экспорт для телефона»                 │
│   → стандартный sing-box JSON (tun inbound, outbounds из активной подписки,        │
│      route: protected/local → direct, выбранные сервисы/свои сайты → proxy, DNS)   │
│   → файл содержит секреты подписки (UUID/пароли): только по явному действию,       │
│      предупреждение, не логируется, не попадает в export_report/логи              │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

### 1.1 Переиспользование кода

- **`perehod-common`** — модели, `SubscriptionInput`, `redact`, метрики (по мере появления) — без изменений
  платформы (уже чистый Rust).
- **`perehod-core::subscription`** (`crypt1`, `links`, `singbox`-маппинг) — переиспользуется в новом крейте
  `crates/mobile-core` (или feature-гейтом в `core`); новый крейт компилируется в `cdylib`/`staticlib` для
  Android/iOS и предоставляет C ABI: `perehod_mobile_parse_subscription(input_json) -> json`,
  `perehod_mobile_build_config(subscription_json, options_json) -> json`, `perehod_mobile_redact(text)`.
  Никаких новых внешних крейтов не требуется (serde/serde_json/ring/hex уже в workspace).
- **`libbox` (sing-box v1.14.11)** — официальная мобильная библиотека sing-box (используется
  sing-box-for-android / sing-box-for-apple). Не модифицируем; собираем/берём pinned-версию, проверяем SHA-256,
  кладём `LICENSE` и ссылку на исходники тега; в названии приложения и UI не используем имя «sing-box» и не
  подразумеваем связь с SagerNet (доп. условие лицензии).
- **`tg-ws-proxy` на мобильных не используется** (Windows-мост для Telegram Desktop). Telegram на телефоне идёт
  через туннель/маршрут (`Telegram` → proxy) либо через встроенный прокси Telegram; это документируется.
- **winws2/NetGuard/служба/UI egui** — только Windows, в мобильные сборки не входят.

### 1.2 Лицензии и юридические ограничения

- `sing-box` — **GNU GPL v3** + доп. условие (не использовать имя/не подразумевать связь). `libbox` — часть
  sing-box → статическая/динамическая линковка в мобильное приложение делает приложение производным GPL v3.
  Решение (автономно): исходники мобильных приложений и `mobile-core` — в этом же публичном репозитории под
  **GPL-3.0**, с `LICENSE`/`THIRD_PARTY` (сохранить `LICENSE` sing-box, ссылка на тег `v1.14.11`, наш исходный
  код открыт). Название приложения — **Perehod** (без «sing-box»), описание — «клиент к вашей подписке».
- **App Store + GPLv3** — известный юридический риск (условия Apple ограничивают распространение/DRM). Для iOS:
  основной путь — открытый исходный код + сборка владельцем (Xcode/AltStore/TestFlight) и/или отдельное решение
  после юридической оценки; не обещать App Store до проверки. Android — GitHub Releases (APK) + F-Droid/свой
  канал; Google Play — опционально позже (GPLv3 допустим в Play).
- Не использовать чужие товарные знаки; не распространять ключи/подписку; приложение не собирает телеметрию.

## 2. Функции мобильной версии (MVP → 1.0)

**MVP (Android 0.8.0 / iOS 0.9.0):**
1. Импорт подписки INCY: ключ `incy://crypt1/…` или URL подписки; декодирование локально (`mobile-core`),
   показ имени/срока/маски источника без секретов; хранение секрета в `EncryptedSharedPreferences`/Keystore
   (Android) или Keychain (iOS); `allowBackup=false` / исключение из бэкапа.
2. Генерация мобильного `sing-box` JSON: `tun` inbound (auto_route), outbounds из подписки (VLESS/Reality,
   VMess, Trojan, Shadowsocks, Hysteria2, SOCKS/HTTP), `direct`, DNS (DoH через direct/прокси, fallback),
   route rules: локальные/private + protected (github, opencode, yandex, gosuslugi, steam, домены из
   `assets/seed/services.json` protected) → `direct`; выбранные сервисы (YouTube, Discord, Twitch, Instagram,
   Telegram, …) и «свои сайты» → `proxy`; по умолчанию — `direct` (fail-open, не полный туннель); опция
   «Весь трафик через резерв» — позже (M8.2).
3. VPN-переключатель: Android `VpnService` (согласие ОС, foreground notification с действиями
   «Остановить/Статус», `START_STICKY`/watchdog, Battery optimization подсказка); iOS
   `NEPacketTunnelProvider` (NEVPNManager, on-demand по возможности). Старт ≤ 3 с, остановка/сбой/отзыв
   разрешения → трафик напрямую (fail-open), без «дыры» в безопасности (не kill-switch по умолчанию; явно
   написано в UI).
4. Маршруты: выбор сервисов (по каталогу, как на ПК, компактный список с тумблерами) и «свои сайты»
   (домены); статус туннеля/пинг/ошибка; выбор сервера из подписки (список/авто).
5. **Экспорт профиля**: с ПК (`ctl mobile export`) и из приложения (поделиться JSON/файлом) — для официальных
   клиентов/других устройств; предупреждение «файл содержит секреты подписки».
6. UI: русский, тёмная/светлая/системная тема, крупные тумблеры, доступность (TalkBack/VoiceOver), никакой
   телеметрии; «О приложении» с лицензиями и ссылкой на исходники.

**После MVP (M8.2 / 1.0):** WARP (если M6.3 Go; на Android/iOS — через WG-endpoint sing-box или встроенный
WARP-профиль; регистрация wgcf-совместимым способом/импорт; спайк), полный туннель (опция), per-app split
(Android), автозапуск по Wi‑Fi/мобильной сети, виджет/Quick Settings tile, диагностика (пинг/скорость/DNS),
синхронизация профиля сети, EN-локализация, Play Store/TestFlight/App Store.

## 3. Дорожная карта M8 и версии

Существующая Windows-дорожная карта сохраняется: M6.1 — 0.4.0, M6.2 — 0.5.0, M6.3 — 0.6.0, M7.0 — 0.7.0,
M7.1 — 1.0.0 (Windows). Мобильная ветка идёт **параллельно** после стабилизации M6.2 (общие форматы подписки) и
не блокирует Windows-релизы.

| Этап | Версия | Содержимое |
|---|---|---|
| **M8-P0 / подготовка** | входит в Windows 0.4–0.7 (аддитивно) | `crates/mobile-core` + `ctl mobile export`/UI-экспорт; спайк S9 (mobile-core/libbox/сборка), исследование S10 (iOS/лицензии/сторы); CI-каркас |
| **M8.0 — Android MVP** | **0.8.0** (`v0.8.0-android` / APK) | Kotlin/Compose приложение, `VpnService` + libbox, импорт INCY, маршруты, «свои сайты», выбор сервера, экспорт, RU UI, APK (arm64-v8a + универсальный) в GitHub Releases; QA-отчёт |
| **M8.1 — iOS MVP** | **0.9.0** (`v0.9.0-ios`, после появления Mac/Apple Dev) | SwiftUI + NetworkExtension + libbox.xcframework, Keychain, App Groups, TestFlight/sideload; исходники и CI (macOS runner); без Apple-аккаунта — только сборка без подписи + инструкция |
| **M8.2 / M9 — Multiplatform 1.0** | **1.0.0** | паритет функций ПК/Android/iOS (WARP, диагностика, EN, темы/доступность), единый релиз-процесс, аудит секретов/лицензий, публикация |

### 3.1 Задачи M8

| ID | Задача | Суть / результат | Слож. | Зависит | Критерии приёмки |
|---|---|---|---|---|---|
| S9 | Спайк mobile-core/libbox | Проверить сборку `libbox` из тега sing-box `v1.14.11` (AAR Android; xcframework Apple — по возможности в CI), размеры, API `PlatformInterface`, лицензии; проверить сборку `perehod-mobile-core` под `aarch64-linux-android` (и x86_64 эмулятор) и `aarch64-apple-ios`; выбрать способ FFI (C ABI/JSON vs JNI-обвязка) без новых крейтов; проверить экспорт sing-box JSON в официальный клиент Android | M | — | Отчёт `docs/research/mobile-spike.md`: версии/URL/SHA-256/лицензии, команды сборки, размеры, рабочий прототип или точная блокировка; вердикт Go/No-Go по каждому пункту |
| S10 | Исследование iOS/сторы/лицензии | Требования Apple (Developer Program, Network Extension entitlement, review 5.4), совместимость GPLv3/libbox с App Store/TestFlight/AltStore, варианты подписи; проверить импорт sing-box JSON в официальные iOS-клиенты (по докам/отзывам; живьём — когда появится устройство) | S | — | Раздел в `docs/research/mobile-spike.md` и решение в `DECISIONS.md`; чек-лист владельцу (что нужно купить/включить) |
| T8.0.1 | `crates/mobile-core` + C ABI | Чистый Rust-крейт: обёртка над `common`/`core::subscription` (без Windows-зависимостей), функции parse/build/redact через JSON C ABI; юнит-тесты на фикстурах (INCY crypt1, стандартные ссылки, sing-box JSON golden); интеграция в workspace с feature/профилем сборки под хост | M | S9 | `cargo test -p perehod-mobile-core` зелёный; golden-конфиг валиден для sing-box 1.14.11 (spike S9); секреты не логируются; `scripts\check.ps1` зелёный |
| T8.0.2 | Экспорт для телефона (Windows) | `ctl mobile export [--out file.json] [--service …]` + IPC `mobile.export_profile`/кнопка UI «Экспорт для телефона»: генерирует мобильный sing-box JSON из активной подписки и маршрутов; предупреждение о секретах; файл не попадает в отчёт/логи; тесты | S/M | T8.0.1, подписка | Live на сети владельца: экспортированный JSON импортируется в официальный sing-box на Android (или эмуляторе) и поднимает YouTube/Discord через резерв; секрет-скан пуст |
| T8.0.3 | Android-приложение: каркас и UI | Gradle/Kotlin/Compose (или выбранный стек по S9), тема, экраны Главная/Подписка/Маршруты/Настройки/О приложении, импорт ключа/URL, хранение секрета (Keystore/EncryptedSharedPreferences), вызов mobile-core, сборка APK в CI/локально | M/L | S9, T8.0.1 | APK собирается воспроизводимо; unit/UI-тесты; секреты не в логах/бэкапе; RU-строки |
| T8.0.4 | Android `VpnService` + libbox | Запуск/остановка VPN, foreground notification, PlatformInterface, конфиг из T8.0.1/T8.0.2, fail-open при отзыве/сбое/остановке, watchdog, per-app split (исключить/включить приложения), on-demand по сети (опц.), Quick Settings tile (опц.) | L | T8.0.3, S9 | Live/эмулятор: разрешение VPN → старт ≤ 3 с; YouTube/Discord через резерв; protected/локальные напрямую; стоп/отзыв → интернет напрямую; батарея/память в бюджете (RAM idle ≤ 80 МБ, drain ≤ 5%/ч в покое — измерить) |
| T8.0.5 | Android QA и релиз 0.8.0 | Прогон на устройстве владельца/эмуляторе (сценарии: Wi‑Fi/мобильная сеть, смена сети, авиарежим, отзыв VPN, убийство процесса, смена сервера), `docs/qa/MOBILE-REPORT.md`, APK + SHA-256, GitHub Release `v0.8.0-android` | M | T8.0.4 | Чек-лист QA пройден (что не проверено — явно); 0 P0/P1; APK ≤ 45 МБ (arm64) |
| T8.1.1 | iOS-приложение: исходники и CI | SwiftUI + NetworkExtension (PacketTunnelProvider), Keychain/App Group, libbox.xcframework, вызов mobile-core, сборка unsigned в GitHub Actions macOS (без подписи); инструкция сборки/подписи | L | S10, T8.0.1, T8.0.2 | Проект компилируется в CI (unsigned); инструкция для Xcode; без Apple-аккаунта не релизится — честный статус |
| T8.1.2 | iOS QA и релиз 0.9.0 | На Mac/устройстве владельца: TestFlight/AltStore/App Store (по решению), сценарии QA как Android, лицензионная проверка; `MOBILE-REPORT.md` | M | T8.1.1, Apple Dev | 0 P0/P1; секреты в Keychain; отчёт |
| T8.2.1 | WARP и общие фичи 1.0 | WARP на мобильных (если M6.3 Go, спайк), полный туннель (опция), пер-app split iOS (если доступно), диагностика/пинг, EN-локализация, синхронизация тем/настроек | L | M6.3, T8.0, T8.1 | Паритет с ПК по согласованному списку; тесты/QA |

**Порядок запуска:** S9 + S10 можно делать сразу после/параллельно M6.1 (только исследования/сборка в temp);
T8.0.1/T8.0.2 — после M6.2 (стабильные форматы подписки/сервисов); T8.0.3–T8.0.4 — Android-волна; T8.1.x — по
мере появления Mac/Apple-аккаунта. Windows-этапы M6.1–M7.1 остаются приоритетом Директора.

## 4. Безопасность и приватность

- Секреты подписки: только Keystore/Keychain; не логируются, не кладутся в `Intent` extras/URL/аналитику;
  Android backup исключён; iOS Keychain `WhenUnlockedThisDeviceOnly`; экспортированный JSON — файл с секретами,
  создаётся по явному действию, показывается предупреждение, не попадает в отчёты/логи.
- Никакой телеметрии, аналитики, рекламы; сетевые соединения — только подписка/выбранные сервисы/обновления
  (последние — по кнопке).
- Fail-open: остановка/сбой/отзыв VPN-разрешения/смена сети → трафик идёт напрямую (ОС сама снимает VPN);
  приложение не блокирует интернет и не прописывает системный прокси/DNS без явного действия (DNS — внутри
  VPN-туннеля/через sing-box, не глобальная смена DNS).
- Разрешения Android: `INTERNET`, `FOREGROUND_SERVICE`, `POST_NOTIFICATIONS`, `ACCESS_NETWORK_STATE`
  (минимум); никаких контактов/локаций/телефонии. iOS: только NetworkExtension + локальные настройки.
- Обновления: GitHub Releases с SHA-256; Android APK подписывается ключом владельца (вне репо, как feed-ключ);
  iOS — подпись Apple; авто-обновление — позже, только с проверкой подписи.

## 5. Окружение и что нужно от владельца

| Что | Зачем | Статус |
|---|---|---|
| JDK 17 + Android SDK (cmdline-tools, platform 35, build-tools) + NDK r27 (или CI с Android) | Сборка APK, Rust-таргеты Android | Нет на машине; план — установка в рамках S9 или CI GitHub Actions |
| Android-устройство (или эмулятор) | Живой QA `VpnService`/VPN-согласия | Нет в окружении; попросить владельца подключить телефон по USB (отладка) или проверить APK вручную |
| Ключ подписи APK (keystore) | Релизные APK без переустановки | Сгенерировать владельцу вне репо (как feed seed); пароль не в git |
| Mac + Xcode 16+ + Apple Developer Program (99 $/год) | Сборка/подпись/TestFlight iOS, Network Extension entitlement | Нет; без этого iOS — только Phase 0 (экспорт профиля) + исходники/CI без подписи |
| Решение по App Store/GPL и каналу (TestFlight/AltStore/GitHub) | Дистрибуция iOS | Автономно: исходники GPLv3; канал — по появлении Apple-аккаунта; до этого Phase 0 |
| Ключ INCY | Живые проверки туннеля на телефоне | Сейчас нет; единый список исключений (Phase 0 можно проверить на фикстурах/эмуляторе с тестовым outbound) |

## 6. Риски

| Риск | Мера |
|---|---|
| GPLv3 `libbox` + App Store несовместимы/спорны | Открытые исходники (GPLv3), без имени sing-box; iOS — TestFlight/sideload/свой канал; App Store — отдельное решение владельца; Phase 0 не требует нашего приложения |
| Apple не даёт Network Extension entitlement/аккаунт | Phase 0 (экспорт sing-box JSON) уже закрывает iOS; native iOS — по мере аккаунта |
| libbox API нестабилен (experimental) | Пин v1.14.11, SHA-256, изоляция за PlatformInterface-обёрткой, спайк S9 до кода |
| Android 14+ ограничения фоновых сервисов/батарея | Foreground service type, `VpnService` + `START_STICKY`, подсказка про battery optimization, замер drain |
| Нет устройства/эмулятора в окружении | Сборка APK + unit/инструментальные тесты; живой QA — владелец; честно фиксировать в отчёте |
| «DPI-обход как на ПК» ожидания | Честные тексты: мобильный = VPN-клиент к резерву; без root SNI-фрагментация недоступна |
| Секреты в экспортированном JSON/логах | Явное предупреждение, файл только по действию, redaction, secret-scan в QA/отчётах |
| Новые внешние зависимости (Kotlin/Compose/AndroidX/Swift-пакеты/libbox) | Минимизировать, фиксировать версии/лицензии в `docs/THIRD_PARTY.md`, сборка офлайн после кэша; Rust-часть без новых крейтов |

## 7. Ближайшие шаги (автономный режим)

1. S9/S10 — исследовательский субагент: `docs/research/mobile-spike.md` (libbox/pins/сборка/FFI/iOS-требования/
   лицензии/Go-No-Go), без изменений продукта и системного окружения (только temp/скачивания по необходимости).
2. T8.0.1/T8.0.2 — после завершения M6.1/M6.2-фундамента (не блокируют Windows-релизы 0.4.0/0.5.0): добавить
   `crates/mobile-core` и `ctl mobile export` (Phase 0 — сразу полезно и для Android, и для iOS).
3. Android-волна (T8.0.3–T8.0.5) — после установки Android-тулчейна/CI; релиз `v0.8.0-android`.
4. iOS-волна (T8.1.x) — при появлении Mac/Xcode/Apple Developer; до этого исходники + CI unsigned.

## 8. Уточнения по итогам спайков S9/S10 (`docs/research/mobile-spike.md`)

- **libbox:** готовых AAR/xcframework нет — собирать из тега sing-box `v1.14.11` (Go 1.26.12 + форк
  `sagernet/gomobile@v0.1.13`, Android NDK **r28 `28.0.13004108`**, JDK 17, compileSdk 37; для Apple — macOS/Xcode
  + патч Go). Оценка размера: arm64 APK ~37,7 МБ, universal ~130 МБ; libbox ~20–30 МБ на ABI. Лицензия GPLv3 +
  запрет имени/ассоциации → мобильные исходники в репо под GPL-3.0.
- **Phase 0 подтверждён:** официальные `sing-box for Android` и `sing-box MT` (iOS, есть в RU App Store, free)
  импортируют локальный `.json`; шаблон мобильного конфига (`tun` `auto_route` + `dns_mode:"hijack"`,
  `route.final=direct`, DoH `detour:"proxy"`/local, `sniff`+`hijack-dns`+`reverse_mapping`, `TELEGRAM_CIDRS`) прошёл
  `sing-box 1.14.11 check/format`. Экспорт: `sing-box JSON` (основной) + опционально `links` (v2rayN-формат).
- **mobile-core:** `common` и `core::subscription` платформенно-нейтральны; прототип C ABI/JSON без новых крейтов
  собран (release DLL 1,1 МБ, тесты 2/2, конфиг прошёл `sing-box check`); нужны rustup targets
  (`aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`, `aarch64-apple-ios`,
  `aarch64-apple-ios-sim`) и NDK/Xcode clang для `ring`; JNI — тонкий shim (`jni 0.22.5` в кэше есть, но без
  `cesu8/combine`; проще C ABI). Новых внешних крейтов в Rust-часть не нужно.
- **Android-сборка:** на машине нет JDK 17/SDK/NDK/Go/adb → основной путь GitHub Actions `ubuntu-latest`
  (публичный репо: стандартные раннеры бесплатны) для `libbox` AAR + `mobile-core` + APK; локально — Temurin 17 +
  cmdline-tools (`platforms;android-37`, `build-tools`, `ndk;28.0.13004108`) + Go 1.26.12 (~2,5–4 ГБ, 1–2 ч),
  libbox лучше в WSL2/CI. Живой QA на телефоне — владелец (устройства в окружении нет).
- **iOS:** Apple Developer Program **как организация** (правило 5.4 для VPN-приложений, 99 $/год, D-U-N-S),
  entitlement `packet-tunnel-provider`, App Groups, Keychain; каналы — TestFlight (100/10 000), Ad Hoc (100
  устройств), самосборка (AltStore/SideStore — 7 дней/платный аккаунт), App Store — только после юридической
  оценки GPLv3 и требований РФ к VPN-лицензиям. Симулятор — UI без VPN; сроки 1–2 мес до TestFlight/Ad Hoc
  после появления аккаунта.
- **WARP/Telegram:** WARP на мобильных — M8.2 (usque не портирован, WG в сети владельца не проходит; нужен спайк);
  Telegram — через `TELEGRAM_CIDRS` + домены в `proxy` (tg-ws-proxy на мобильные не переносится).
- **Порядок:** T8.0.1 + T8.0.2 (Phase 0) — сразу после T6.1.x (дают рабочий экспорт для iPhone/Android уже
  сейчас), затем CI-каркас libbox → Android-волна T8.0.3–T8.0.5 → iOS T8.1.x по появлении Mac/аккаунта.