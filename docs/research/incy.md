# Spike B: подписка INCY, `incy://crypt1/` и outbounds sing-box

- **Дата исследования:** 27.12.2026
- **Статус:** исследование завершено. Реальный ключ владельца **не использовался**; INCY-клиенты **не устанавливались и не
  запускались**; сеть и система не менялись. Для проверки `crypt1` и конфигов sing-box использовались только публичные
  фикстуры и временные файлы в `%TEMP%\opencode\incy-research\`.
- **Что читалось:**
  - GitHub `INCY-DEV/incy-docs` @ `f49d3860849f9d046946e05a9d17cd4e0599330e` (25.12.2026), `ru/dev-docs/*.md`:
    `deep-links.md`, `subscription-format.md`, `share-links.md`, `full-xray-config.md`, `hwid.md`,
    `app-management.md`, `premium-api.md`, `routing.md`, `autorouting.md`, `admin-hwids.md`, `README.md`
    (кэш: `%TEMP%\opencode\incy-research\docs\`);
  - GitHub `INCY-DEV/incy-link-encoder` @ `455f00c34fa28d99b974bb30e9254b9f56fd7337` (23.08.2026, v1.3.0, MIT):
    `src/core.ts`, `src/index.ts`, `src/web.ts`, `src/sync.ts`, `README.md`, `test/index.test.ts`,
    `assets/incy_assets_a.bin`, `assets/incy_assets_b.bin` (кэш: `%TEMP%\opencode\incy-research\enc\`);
  - GitHub `SagerNet/sing-box` tag `v1.14.11` (23.12.2026): `docs/configuration/**`, `option/*.go`,
    `transport/v2ray/*.go`, релиз `sing-box-1.14.11-windows-amd64.zip` (скачан в `%TEMP%`, распакован, `sing-box check`
    запускался только на временных конфигах, без запуска прокси/TUN);
  - публичный сайт `docs.incy.cc` (sitemap), README `INCY-DEV/incy-platforms`;
  - `.director/PLAN.md` (§0, §3, §5.4, §6, §7, §8, §10, §11), `.opencode/skills/exec-engines/SKILL.md`,
    `AGENTS.md`; для стиля — `docs/research/zapret.md`.

Обозначения достоверности: **[локально]** — прочитано/посчитано/проверено на этой машине; **[онлайн]** — проверено
через GitHub API/raw 27.12.2026; **[не проверено]** — не проверялось (причина указана).

---

## 1. Ключ INCY и подписка: что именно вводит пользователь

### 1.1 Что такое «ключ INCY»

Отдельного «API-ключа INCY» в документации нет. «Ключ» владельца — это **ссылка на подписку**, которую выдаёт
провайдер (панель провайдера; в README энкодера упоминается, например, шаблон Remnawave `INCY_CRYPT1_LINK`
**[онлайн]**). INCY — клиент, который забирает эту подписку по HTTPS и парсит тело. В Perehod пользователь сам вставляет
ключ/URL в настройках; никакого логина в INCY или обмена с серверами INCY для получения ключа нет.

Что пользователь может вставить как «ключ INCY» **[онлайн, deep-links.md]**:

| Форма | Пример | Что это |
|---|---|---|
| URL подписки | `https://sub.example.com/<token>` | Обычная HTTPS-подписка; INCY запрашивает её с INCY-заголовками |
| `incy://crypt1/<payload>` | `incy://crypt1/AAECAwQF…` | Обфусцированный вариант `incy://add/<url>`: внутри AES-256-GCM payload с `url` подписки (и опциональным `n` — именем) |
| `incy://add/<url>` | `incy://add/https://sub.example.com/<token>` | Прямое добавление подписки/конфигурации |
| `incy://import/<data>` | `incy://import/https://…` или base64 `.conf` | Автоопределение: URL подписки, конфиг сервера, несколько URL, сырой WireGuard/AmneziaWG `.conf` |

Прочие deep links (`incy://connect|open|disconnect|close|toggle|status`, `incy://routing/…`, `incy://autorouting/…`,
`incy://onadd/…`) управляют приложением INCY и для импорта подписки в Perehod не нужны. После импорта через `crypt1`
INCY хранит флаг `importedViaCrypt1=true` и при Share/Copy/QR снова отдаёт `incy://crypt1/…`, а не открытый URL
**[онлайн, deep-links.md]**.

### 1.2 Форматы тела подписки (что может вернуть сервер)

**[онлайн, subscription-format.md, full-xray-config.md]**:

| Формат | Признак / структура | Примечание для парсера Perehod |
|---|---|---|
| Base64 со ссылками | base64 (в т.ч. URL-safe `-`/`_`) → строки `vless://…`, `vmess://…`, … | Основной формат; декодировать base64, затем построчно |
| Открытые ссылки (plain text) | `vless://…` по одной на строку | Тот же построчный парсер |
| JSON-массив полных Xray-конфигов | `[ { "inbounds": […], "outbounds": […], … }, … ]` | Каждый элемент — один сервер; балансировщики/обсерватории/`routing` внутри |
| Одиночный полный Xray-конфиг | объект с **обязательно обоими** полями `inbounds` и `outbounds` | Один сервер; INCY патчит `log`, inbounds, `stats`, DNS |
| Объект только с `outbounds` | `{ "outbounds": […] }` | Разбирается как список отдельных серверов |
| Смешанный формат | ссылки серверов + специальные строки + метаданные | Спецстроки извлекаются и в список серверов не попадают |
| Сырой `.conf` WireGuard/AmneziaWG | многострочный INI `[Interface]` + `PrivateKey` (+ `[Peer]`, опционально `[Device]`) | Plain или base64; парсится как **одна** серверная запись; `[Interface]` обязательна |
| AmneziaWG-серверы списком/контейнером | `amneziawg://<base64url-conf>#Name`, `awg://…` или JSON `{"type":"amneziawg","version":1,"servers":[…]}`, в т.ч. элементом JSON-массива | **Только iOS/Android**; Desktop INCY это игнорирует (`.conf` парсит как обычный WireGuard) |

Специальные строки в mixed-body **[онлайн, subscription-format.md]**: `://autorouting/onadd/{url|base64}`,
`://autorouting/add/{url}`, `://routing/onadd/{url|base64}`, `://routing/add/{base64}`, `://onadd/{url|base64}`,
`://routing/{base64}`, `#announce:`, `#profile-title:`, `#support-url:`, `#profile-web-page-url:`, `#announce-url:`,
`#profile-update-interval:`, `#profile-description:`, `#routing-geo-update-interval:`, `#hide-url:`, `#hide-check:`
(последний в теле читают только iOS/Android, Desktop игнорирует). **Приоритет:** HTTP-заголовки важнее значений из тела;
inline-метаданные — fallback.

### 1.3 HTTP-запрос подписки и заголовки

Заголовки запроса (клиент INCY → сервер) **[онлайн, subscription-format.md]**:

| Заголовок | Значение |
|---|---|
| `User-Agent` | `INCY/<version>/<platform>` |
| `Accept` | `*/*` |
| `Accept-Language` | язык устройства (`ru-RU`, …) |
| `Accept-Encoding` | Android/Desktop: `gzip`; iOS: `gzip, deflate, br` |
| `x-app-version` | версия приложения |
| `x-device-locale` | язык устройства |
| `x-client` | `INCY` |
| `x-hwid` | HWID (если включена отправка HWID) |
| `X-Device-ID` | alias `x-hwid` на Android |
| `x-device-os` | `iOS` / `Android` / `Linux` / `Windows` |
| `x-ver-os` | версия ОС |
| `x-device-model` | модель устройства |

Ключевые заголовки ответа **[онлайн, subscription-format.md, app-management.md]** (полный справочник — в
`app-management.md`, здесь важное для импорта):

| Заголовок | Значение и поведение |
|---|---|
| `profile-title` / `subscription-name` / `content-disposition` | Имя подписки; `profile-title` до 25 символов, поддерживает `base64:` (первая строка — имя, остальные — описание); fallback по порядку |
| `profile-description` | Описание, поддерживает `base64:` |
| `profile-update-interval` | Интервал обновления подписки в часах (целое > 0); в теле — `#profile-update-interval: N`; приоритет у заголовка |
| `routing-geo-update-interval` | Интервал обновления геофайлов, ч (`0`–`8760`) |
| `subscription-userinfo` | `upload=…;download=…;total=…;expire=…` (байты/Unix-секунды; `expire` > 32 000 000 000 трактуется как мс); значение `0` скрывает блок трафика |
| `new-domain` / `new-url` | Миграция адреса подписки; `new-url` приоритетнее; только HTTP-заголовки (в теле `#new-*` не поддерживаются); применяется после проверки владельца доменов через API INCY; `new-url` без смены домена игнорируется |
| `hide-url` | `1`/`true`/`yes` → INCY не показывает и не экспортирует URL (Share/Copy/QR/backup); fallback `#hide-url:` в теле; в Premium API — `hide_url` |
| `hide-check` | Скрыть кнопку «Проверить»; в теле читают только iOS/Android; в Premium API — `settings.hideCheck` |
| `routing` / `autorouting` | Профиль маршрутизации: base64, полная ссылка (`incy://autorouting/onadd/https://…`) или `off` |
| `sort-order` | `ping` \| `name` \| `none` |
| `premium-url`, `support-url`, `support-email`, `profile-web-page-url`/`homepage`, `announce`, `announce-url`, `banner-*`, `expiry-banner-*`, `fragmentation-*`, `noises-*`, `server-address-resolve-*`, `no-limit-enabled` (iOS), `per-app-proxy-*` (Android) | UI/маршрутизация/фрагментация/шум/DoH-резолв и пр.; для M2 не обязательны, кроме `hide-url`, интервала обновления и имени |

Поведение при ошибках **[онлайн, app-management.md, premium-api.md]**: `404` и `410` могут означать, что провайдер удалил
подписку; при временной ошибке INCY оставляет прежний список серверов и откладывает повтор; резервные хосты
(`settings.fallbackHosts` из Premium API) перебираются только при сетевых ошибках/таймауте/5xx/429, на `404`/`410`
перебора нет.

### 1.4 HWID, лимиты устройств и Premium API

HWID **[онлайн, hwid.md]** — UUID в верхнем регистре `8-4-4-4-12` из первых 32 hex-символов SHA-256. Для **Desktop
(Windows)**:

```
machineId = HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
deviceId  = SHA256("<machineId>|<COMPUTERNAME>|<os.name>|<os.arch>|<user.name>")   // hex
hwid      = hashToUuid(SHA256("incy_hwid_" + deviceId))                           // UUID 8-4-4-4-12, upper
```

(на Linux — `/etc/machine-id` + hostname + `os.name` + `os.arch` + `user.name`; iOS — `identifierForVendor` + модель
устройства; Android — `ANDROID_ID` + поля `Build.*`). Хранение на Desktop: `{configDir}/device_id` и
`{configDir}/hwid`; `shortHWID` = первые 8 символов (только для UI).

Где участвует **[онлайн, hwid.md, premium-api.md, admin-hwids.md]**:

- заголовки `x-hwid`, `x-device-os`, `x-ver-os`, `x-device-model` при включённой отправке HWID; провайдер может
  форсировать отправку через Premium API `settings.alwaysHwidEnable: true` (пользователь не может отключить);
- Premium API: `GET /api/subscription/config?h=<sha256(domain_lower)>&hwid=<sha256(hwid)>` → AES-256-GCM JSON
  `{encrypted, iv, data, tag}` (KDF и детали шифрования внутренние, не публикуются; certificate pinning на
  Android/Desktop); содержит `isPremium`, `deviceLimitExceeded`, `settings` (`fallbackHosts`, `resolveAddress`,
  `hostHeader`, `fragment*`, `serverAddressResolve*`, `defaultPingProtocol`, `adminHwids`, …);
- лимит устройств: при `totalDevices >= maxDevices` сервер отдаёт `isPremium: false` + `deviceLimitExceeded: true`;
  **базовый VPN продолжает работать**, отключаются только Premium-функции;
- `adminHwids` — HWID с админ-привилегиями провайдера (правка серверов, push); Perehod это не нужно.

**Вывод для Perehod:** для получения списка серверов достаточно обычного GET подписки; HWID и Premium API не нужны,
если провайдер не требует HWID для самой подписки. Если требует — это предмет решения владельца (см. §4.5, §5.1, §6.3).

---

## 2. Декодирование `incy://crypt1/...`

Источник: `INCY-DEV/incy-link-encoder` @ `455f00c…` (`src/core.ts`, `src/index.ts`, `README.md`,
`test/index.test.ts`) и `deep-links.md` **[онлайн]**; проверка — Node v18 inline на этой машине **[локально]**.

### 2.1 Wire format

```text
incy://crypt1/<base64url( iv(12) || ciphertext || tag(16) )>
```

| Свойство | Значение |
|---|---|
| Префикс | строго `incy://crypt1/` (регистрозависим; хвостовые `/` после payload библиотека снимает) |
| Кодирование payload | base64url без паддинга (RFC 4648 §5: `-`→`+`, `_`→`/`, затем base64; паддинг при декодировании восстанавливается) |
| Шифр | AES-256-GCM, IV 12 байт, tag 16 байт |
| Минимальная длина wire | 29 байт (12 + 1 + 16); иначе `payload too short` |
| Plaintext | компактный UTF-8 JSON с отсортированными ключами: `{"url":"https://…","v":1}` или `{"n":"<≤128>","url":"https://…","v":1}` |
| `v` | версия схемы payload, сейчас `1`; `parsePlaintext` её **не проверяет** |
| `n` | опциональное имя провайдера; `encryptLink` обрезает до 128 символов; при импорте INCY показывает в окне подтверждения и предзаполняет имя |
| `url` | URL подписки (тот же, что в `incy://add/<url>`); `parsePlaintext` требует непустую строку |

### 2.2 KDF и ключ K1

Ключ симметричный и **публичный** (лежит в npm-пакете и в каждом клиенте INCY; это обфускация, не секрет)
**[онлайн, README/src]**:

```
seed = "incy" + "deep" + "crypt1" + "v2026.06"          // 22 байта
     + A[1024..1056]                                     // 32 байта из assets/incy_assets_a.bin (файл 4096 байт)
     + B[2048..2080]                                     // 32 байта из assets/incy_assets_b.bin (файл 4096 байт)
K1   = SHA-256(seed)                                     // 32 байта, ключ AES-256-GCM
fingerprint = SHA-256(K1) = b6bf708471cc90043232967660aade86a50b4e57929db2e53c5fa34db624c08c
```

Длина `seed` = 22 + 32 + 32 = 86 байт **[локально]**. В самом пакете ассеты инлайнятся в `src/keymat.ts` (base64);
`deriveKey()` проверяет `SHA-256(K1) == EXPECTED_KEY_FINGERPRINT` и бросает `fingerprintMismatchError` при
расхождении. Для Rust-порта достаточно хранить 64 нужных байта (или весь seed) + константу fingerprint и проверять
fingerprint в тесте/при старте; полные 8 КиБ ассетов не обязательны.

Контрольные SHA-256 ассетов **[локально, скачаны с pinned-коммита]**:

| Файл | Размер | SHA-256 |
|---|---:|---|
| `assets/incy_assets_a.bin` | 4096 | `29047e8cbf382932a491608ae9202e3efe447f2739f81dca25b37019dc24d8f7` |
| `assets/incy_assets_b.bin` | 4096 | `0cc7e650c25b10bd53587f01424bc901810ba6ea43af4dac49a3e7d9c5ac10ec` |

### 2.3 Алгоритм декодирования (псевдокод)

```rust
// 1. Проверка префикса и выделение payload (регистрозависимо)
let Some(rest) = link.strip_prefix("incy://crypt1/") else { return Err(InvalidPrefix); };
let payload = rest.trim_end_matches('/');
if payload.is_empty() { return Err(EmptyPayload); }

// 2. base64url (без паддинга) -> wire
let wire = base64_url_nopad_decode(payload)?;      // - -> +, _ -> /, добить '=' до кратности 4
if wire.len() < 12 + 16 + 1 { return Err(TooShort); }

// 3. Разбор wire
let (iv, ct_tag) = wire.split_at(12);
let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);

// 4. AES-256-GCM decrypt(K1, iv, ct, tag, aad = пусто)
let pt = aes256_gcm_decrypt(K1, iv, ct, tag).map_err(|_| AuthFailed)?;   // "authentication failed"

// 5. UTF-8 + JSON
let json: Value = serde_json::from_slice(&pt).map_err(|_| MalformedPlaintext)?;
let url = json.get("url").and_then(Value::as_str).filter(|s| !s.is_empty())
    .ok_or(MissingUrl)?;
let name = json.get("n").and_then(Value::as_str).filter(|s| !s.is_empty());
// v не проверяется библиотекой; Perehod: если v присутствует и != 1 — предупреждение/ошибка (см. ниже)
Ok(DecryptedLink { url: url.to_owned(), name: name.map(str::to_owned) })
```

Детали поведения библиотеки, которые стоит повторить (или осознанно ужесточить) **[онлайн, src/core.ts]**:

- `parseLink` снимает **все** хвостовые `/` (`replace(/\/+$/g, "")`); пустой payload → `decryptLink: empty payload`;
- base64url-декодер библиотеки заменяет `-`/`_` и добивает паддинг; не-URL-safe base64 с `+`/`/` тоже пройдёт;
- ошибки аутентификации GCM → `decryptLink: authentication failed`; невалидный JSON/UTF-8 → `decryptLink: malformed plaintext`;
  отсутствие/пустой `url` → `decryptLink: missing url field`; неверный/пустой префикс → `decryptLink: expected the incy://crypt1/ prefix`;
- `parsePlaintext` игнорирует `v`, лишние поля игнорирует, `n` не обрезает (обрезка до 128 — только при шифровании);
- `encryptLink` по контракту принимает **http(s) URL подписки** (share-ссылки в v1 не поддерживаются); в коде схемы
  URL не валидируются, кроме непустой строки, — проверка на вызывающем;
- `SCHEMES` — реестр схем (`crypt1` сейчас; при ротации ключа добавляется `crypt2` с новыми salt/keymat/fingerprint,
  старые `crypt1`-ссылки продолжают работать «вечно»).

**Рекомендации для Rust-реализации в Perehod:**

1. Реализовать реестр схем (`SCHEMES: &[Scheme]` с полями `host`, `prefix`, `key`, `fingerprint`), а не хардкод только
   `crypt1`; неизвестная схема `incy://cryptN/…` → типизированная ошибка `UnsupportedCryptScheme` (не пытаться
   расшифровать как `crypt1`).
2. После расшифровки валидировать `url`: абсолютный `https://` (допускать `http://` только по явному решению, см. §6.3),
   без `user:pass@`, без управляющих символов; `incy://…` и прочие схемы внутри `url` отклонять (защита от редиректа
   на deep link/локальные схемы).
3. `name` обрезать до 128 символов (как INCY при показе) и санитизировать для UI (управляющие символы, переводы строк).
4. `v`: если поле есть и не равно `1` — вернуть `UnsupportedPayloadVersion` (библиотека его не проверяет; для версии
   схемы 1 ожидается `1`).
5. Тесты: pinned-вектор из `test/index.test.ts` + негативные кейсы (см. §2.4). Секреты/ключ владельца в тестах не нужны.

### 2.4 Проверенные векторы и негативные тесты

Проверка выполнена Node v18 inline: ассеты скачаны с pinned-коммита, KDF и AES-256-GCM реализованы через `node:crypto`
**[локально]**:

- `SHA-256(K1)` совпал с `EXPECTED_KEY_FINGERPRINT` (`b6bf7084…c08c`) — `true`;
- **официальный детерминированный вектор** (`test/index.test.ts:53-58`): IV `000102030405060708090a0b`, URL
  `https://sub.example.com/test-vector`, plaintext `{"url":"https://sub.example.com/test-vector","v":1}`:

  ```text
  incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg
  ```

  расшифрован в `{"url":"https://sub.example.com/test-vector","v":1}`; повторное шифрование тем же IV дало
  **байт-в-байт** тот же `crypt1`-линк (tag hex `beea697cd79fe9a28d654c0e9b873e4a`); вариант с хвостовыми `///`
  декодируется так же;
- **публичный пример из `deep-links.md`** (payload усечён в этой доке; токен маскирован):
  `incy://crypt1/FZEVXuV39UEX1yHB3nkrgdPdrJ3s…` → JSON `{"url":"https://incsub.myincteam.org/••••••••","v":1}`
  (схема `https:`, хост `incsub.myincteam.org`, путь 17 символов, ключи `url,v`). Это пример из документации INCY,
  не ключ владельца;
- негативные проверки: изменение байта в payload → `authentication failed`; замена `crypt1` на `crypt2` → ошибка
  префикса; `INCY://crypt1/…` (верхний регистр) → ошибка префикса; `incy://crypt1/` (пусто) → `empty payload`;
  `incy://crypt1/AAAA` → `too short`;
- пример из README (`incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGK…`) — **усечённый** (`…`), декодировать его
  нельзя; полный вектор брать из теста.

### 2.5 Что это значит для безопасности

`crypt1` — **обфускация, а не защита секрета** **[онлайн, README, deep-links.md]**: ключ публичен, цель — не дать
ботам/сканерам распознать VPN-URL. Следствия для Perehod:

- не считать `crypt1` защитой токена подписки: токен всё равно нельзя логировать/показывать без маски;
- хранить в Perehod нужно **извлечённый URL подписки** (и/или исходный `incy://crypt1/…`, если нужен повторный импорт),
  но в зашифрованном DPAPI виде; флаг `imported_via_crypt1` — для метаданных/маски, не для безопасности;
- при компрометации ключа INCY введёт `crypt2`, но `crypt1` останется навсегда; наш реестр схем должен пережить
  добавление новой схемы без переписывания парсера.

---

## 3. Протоколы INCY → outbound sing-box v1.14.11

Источники: `subscription-format.md`, `share-links.md`, `full-xray-config.md` @ `f49d386…` **[онлайн]**;
`docs/configuration/**` + `option/*.go` @ `SagerNet/sing-box v1.14.11` **[онлайн]**; проверка `sing-box check` на
временных конфигах **[локально]**.

### 3.1 Что реально отдаёт INCY и что умеет sing-box

**[онлайн, subscription-format.md]**: INCY парсит VLESS, VMess, Trojan, Shadowsocks, Hysteria2, SOCKS5, HTTP-proxy,
WireGuard и AmneziaWG. Схемы `ssr://`, `tuic://`, `hysteria://` приложение **распознаёт, но не парсит — серверы
пропускаются**. То есть **TUIC в обычных подписках INCY не отдаёт** (несмотря на упоминание TUIC в `PLAN.md` §7 для
sing-box); Hysteria2 отдаёт. AmneziaWG в подписках — только iOS/Android-клиенты; Desktop INCY трактует `.conf` как
обычный WireGuard, а `amneziawg://`/`awg://` и JSON-контейнер игнорирует. Полные Xray-конфиги передаются в ядро Ferrum
(документация INCY также называет клиент «built on Xray-core»), поэтому теоретически в `outbounds` полного конфига
может встретиться больше протоколов — проверять на реальной подписке **[не проверено]**.

| Протокол INCY | Схема INCY | Outbound sing-box v1.14.11 | Статус маппинга в Perehod (предложение) |
|---|---|---|---|
| VLESS | `vless://uuid@host:port?…#name` | `type: "vless"` | Основной; Reality/TLS/utls, ws/grpc/http/httpupgrade/quic; `xhttp`/`splithttp`/`kcp` — **не поддержаны sing-box** |
| VMess | `vmess://base64(json)` | `type: "vmess"` | Да; `security`, `alter_id`, `tls`, `transport` |
| Trojan | `trojan://password@host:port?…#name` | `type: "trojan"` | Да; пароль в userinfo, TLS по умолчанию, transports как VLESS |
| Shadowsocks | `ss://…` (современный и SIP002) | `type: "shadowsocks"` | Да; методы/пароль; плагины только `obfs-local`/`v2ray-plugin` |
| Hysteria2 | `hysteria2://` / `hy2://` | `type: "hysteria2"` | Да; пароль, TLS, obfs, `up`/`down`, порты/hopping |
| SOCKS5 | `socks://`, `socks5://` | `type: "socks"` (`version: "5"`) | Да; username/password опциональны |
| HTTP-proxy | `http://user:pass@host:port` | `type: "http"` | Да, только при наличии `@` в URL (иначе INCY считает строку ссылкой на подписку); TLS если `https://` |
| WireGuard | `wireguard://` / `wg://`, сырой `.conf` | **`endpoints[]`**, `type: "wireguard"` | Outbound `type:"wireguard"` в 1.14.11 **удалён** (проверено: «WireGuard outbound is deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use WireGuard endpoint instead»); использовать endpoint |
| AmneziaWG | `amneziawg://` / `awg://`, `.conf` с `Jc/S1…/H1…`, JSON-контейнер | нет | **Не поддержан** (нет обфускации AWG); пропускать с предупреждением |
| SSR / TUIC / Hysteria1 | `ssr://`, `tuic://`, `hysteria://` | (tuic outbound есть, но INCY не парсит) | INCY их и так пропускает; не реализуем в M2 |
| Полный Xray JSON | `inbounds` + `outbounds` | нет 1:1 | Требует отдельного решения: best-effort извлечение первого proxy-outbound или пропуск с ошибкой (см. §3.3, §6.3) |

**Транспорты sing-box v1.14.11** (`option/v2ray_transport.go` enum `http,ws,quic,grpc,httpupgrade`) **[онлайн +
локально `sing-box check`]**: `tcp` — это отсутствие `transport`; `http` (HTTP/2, host/path/headers), `ws`
(path/headers/max_early_data/early_data_header_name/…), `quic` (требует TLS), `grpc` (в официальной Windows-сборке
1.14.11 тег `with_grpc` **не включён**, используется lite-реализация `v2raygrpclite`; `service_name`, опции ping),
`httpupgrade` (host/path/headers). Отдельного `xhttp`/`splithttp`, `kcp` (mKCP) и `DomainSocket` в sing-box **нет**:
`sing-box check` на `transport.type = "kcp"` и `"xhttp"` падает с `unknown transport type`.

### 3.2 Маппинг параметров share-ссылок

Общие правила:

- `#…`-фрагмент: всё до первого `?` — имя сервера (URL-decoded); после `?` может быть `serverDescription=<base64>`
  (до 30 символов) **[онлайн, share-links.md]**; в sing-box имя не хранится в outbound — использовать как display-name
  и генерировать уникальный `tag` (например, `srv-001`), т.к. теги должны быть уникальны;
- `host` → `server`, `port` → `server_port`; IPv6 `[::1]` — без скобок; пароли/UUID/пути — URL-decode;
- `network` в outbound sing-box (`tcp`/`udp`) — это **не транспорт** INCY, а разрешённые сети для dialer; по умолчанию
  оба, не путать с `type=tcp` (отсутствие `transport`);
- `security=none|tls|reality`; для Trojan `security` по умолчанию `tls`, для VLESS — `none`;
- `alpn` (строка через запятую) → массив `tls.alpn`; `sni` → `tls.server_name`; для Trojan fallback — `peer`;
- `insecure=1` (Hysteria2) → `tls.insecure: true` (VLESS/Trojan такого параметра в share-links нет);
- `flow` (`xtls-rprx-vision`) → `outbound.flow`; `packet_encoding` в INCY-ссылках не задаётся — оставить дефолт sing-box
  (`xudp`).

#### VLESS / Trojan / VMess

| Параметр INCY | sing-box v1.14.11 | Примечание |
|---|---|---|
| VLESS: `uuid` из userinfo | `vless.uuid` | |
| Trojan: пароль из userinfo; VLESS `encryption=none` | `trojan.password`; для VLESS не поле | `encryption` игнорировать |
| `type=tcp` | без `transport` | `flow=xtls-rprx-vision` только с tcp/reality/tls (по смыслу Xray) |
| `type=ws` + `path`, `host` | `transport: {"type":"ws","path":"…","headers":{"Host":"…"}}` | path URL-decoded |
| `type=grpc` + `serviceName`, `authority` | `transport: {"type":"grpc","service_name":"…"}` | `authority` в sing-box не выставляется (проверить в M2) |
| `type=http` (h2) + `path`, `host` | `transport: {"type":"http","host":["…"],"path":"…"}` | `host` в INCY-ссылке строка → массив |
| `type=quic` (+ `quicSecurity`, `key`) | `transport: {"type":"quic"}` | sing-box QUIC transport без доп. шифрования; совместимость с Xray QUIC проверить в M2 |
| `type=httpupgrade` | `transport: {"type":"httpupgrade","host":"…","path":"…"}` | |
| `type=xhttp` / `splithttp`, `kcp` | **нет** | сервер пропускать с причиной `UnsupportedTransport` (или честно показывать в UI «не поддержано») |
| `security=none` | `tls` отсутствует/`enabled:false` | |
| `security=tls` + `sni`, `alpn`, `fp`, `pcs`, `ech`, `vcn`, `fm` | `tls: {"enabled":true,"server_name":sni,"alpn":[…],"utls":…}` | `pcs`/`ech`/`vcn`/`fm` — см. ниже |
| `security=reality` + `pbk`, `sid`, `spx`, `sni`, `fp` | `tls: {"enabled":true,"server_name":sni,"utls":{…},"reality":{"enabled":true,"public_key":pbk,"short_id":sid}}` | `spx` (spiderX) в outbound sing-box не задаётся — игнорировать/проверить в M2 |
| `fragmentPackets`, `fragmentLength`, `fragmentInterval` | `tls.fragment` / `tls.record_fragment` / `fragment_fallback_delay` | **Не 1:1**: в sing-box нет диапазонов длины/интервала; можно включить `fragment` или `record_fragment`; точное поведение не совпадает |
| VMess JSON: `add, port, id, ps, scy, aid, net, tls, sni, fp, path, host, type, alpn` | `server`, `server_port`, `uuid`, display-name, `security` (`scy`, дефолт `auto`), `alter_id` (`aid`, дефолт 0), `transport` по `net`, `tls.enabled` при `tls=="tls"` + `server_name=sni` + `utls`, `alpn` | `net`: `tcp`→нет transport, `ws`→ws, `grpc`→grpc (`path`/`serviceName`), `h2`→http, `quic`→quic; `kcp`/`xhttp` — нет; `type` (headerType) игнорируется если `none`; `meta.serverDescription` не в outbound |
| `sort-order`, `only Wi-Fi`/`only Mobile` | не в outbound | метки в имени сохранять как display-name; фильтрация отображения — не задача sing-box |

#### TLS-детали (важно для совместимости)

- **uTLS `fingerprint`** **[онлайн, TLS docs + локально `sing-box check`]**: sing-box принимает только `chrome`,
  `firefox`, `edge`, `safari`, `360`, `qq`, `ios`, `android`, `random`, `randomized` (пусто → `chrome`). Xray-значения
  `hellochrome_120/131/133`, `hellofirefox_120/148`, `helloios_13/14`, `helloedge_106`, `hellosafari_26_3`,
  `hello360_11_0`, `helloqq_11_1`, `hellogolang`, `randomizednoalpn`, `unsafe` в sing-box **не принимаются**:
  проверено — `fingerprint: "hellochrome_120"` → `unknown uTLS fingerprint`. Предлагаемая таблица маппинга (проверить
  в M2): точные значения — как есть; `randomizednoalpn` → `randomized`; `hellochrome_*` → `chrome`;
  `hellofirefox_*` → `firefox`; `helloios_*` → `ios`; `helloedge_*` → `edge`; `hellosafari_*` → `safari`;
  `hello360_*` → `360`; `helloqq_*` → `qq`; `hellogolang` → `utls.enabled=false` (или `randomized`);
  `unsafe` → `utls.enabled=false`; неизвестное — `chrome` + предупреждение.
- **Пины сертификата (`pcs`, `pinSHA256`)**: в sing-box поле `tls.certificate_public_key_sha256` — список
  **стандартного base64** (32 байта; не base64url: проверено — строка с `-`/`_` не декодируется, `unknown field`/`illegal
  base64`). Семантика тоже различается: Xray `pinnedPeerCertSha256` — SHA-256 сертификата (DER), а sing-box
  `certificate_public_key_sha256` — SHA-256 **публичного ключа** (SPKI). Прямой перенос не гарантирован: в M2 проверить на
  реальном сервере; при несовпадении — либо не использовать пин, либо отклонять сервер (решение владельца).
- **ECH (`ech`/`echConfigList`)**: в sing-box `tls.ech.config`/`config_path` — PEM-строки ECH-конфига (или загрузка из
  DNS), а не base64 Xray-список; прямой маппинг не гарантирован — в M2 не поддерживать (игнорировать с предупреждением
  или считать `UnsupportedTlsOption`).
- `vcn` (`verifyPeerCertByName`), `fm` (`finalmask`), `pqv` (`mldsa65Verify`) — аналогов в sing-box outbound нет;
  игнорировать с предупреждением (или отклонять сервер, если критично).
- `insecure`/`allowinsecure` — только у Hysteria2 (`tls.insecure: true`); для VLESS/Trojan не задавать.

#### Shadowsocks

- Современный: `ss://base64(method:password)@host:port#name?serverDescription=…`; SIP002:
  `ss://base64(method:password@host:port)#name…` (бывает и `ss://method:password@host:port`). Маппинг:
  `server`, `server_port`, `method`, `password`; метода проверять по списку sing-box (`2022-blake3-aes-128-gcm`,
  `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`, `none`, `aes-128/192/256-gcm`, `chacha20-ietf-poly1305`,
  `xchacha20-ietf-poly1305`, `aes-*-ctr`, `aes-*-cfb`, `rc4-md5`, `chacha20-ietf`, `xchacha20`). Плагины (если встретятся
  в ссылке) — только `obfs-local` и `v2ray-plugin`; в документации INCY параметры плагинов не описаны **[не проверено]**.

#### Hysteria2

| Параметр INCY (`share-links.md`) | sing-box v1.14.11 | Примечание |
|---|---|---|
| `hysteria2://password@host:port1,port2-port3` / `hy2://` | `type:"hysteria2"`, `server`, `server_port`, `password` | Пароль из userinfo (URL-decode; при `user:pass` — как единая строка, алиаса userpass в sing-box нет); Desktop INCY берёт первый порт из адресной части |
| `mport` (список портов/диапазонов, напр. `443,5000-6000`), `mportHopInt` (сек) | `server_ports: ["443:443","5000:6000"]` (формат `"начало:конец"`), `hop_interval: "<N>s"`, при необходимости `hop_interval_max` | `server_port` игнорируется при заданном `server_ports`; `hop_interval` по умолчанию `30s`; `server_ports` конфликтует с `server_port` — проверить, что `sing-box check` не ругается (в нашем полном конфиге оба поля прошли) |
| `sni`, `alpn`, `insecure=1`, `fp` | `tls.enabled:true`, `server_name`, `alpn[]`, `insecure`, `utls{enabled,fingerprint}` | `tls` для hysteria2 **обязателен** |
| `pinSHA256` | `tls.certificate_public_key_sha256` | см. предупреждение о семантике пинов выше |
| `obfs`, `obfs-password` | `obfs: {"type": obfs, "password": "…"}` | типы sing-box: `salamander`, `gecko`; неизвестный тип → предупреждение/пропуск |
| `up`, `down` | `up_mbps`, `down_mbps` | целые Mbps; если пусто — BBR |
| `fm` | нет | игнорировать |

#### SOCKS5, HTTP-proxy, WireGuard, AmneziaWG

- **SOCKS5**: `socks://username:password@host:port` (или `socks5://`) → `{"type":"socks","server":host,"server_port":port,
  "version":"5","username":…,"password":…}`; userinfo опционален (анонимный SOCKS). В документации пример с
  query-параметрами `serverDescription` — игнорировать всё, кроме `#name?serverDescription=`.
- **HTTP-proxy**: `http://user:pass@host:port` (INCY распознаёт только при `@` в URL) → `{"type":"http","server":host,
  "server_port":port,"username":…,"password":…}`; если схема `https://` — добавить `tls.enabled:true` (в доке INCY
  указан только `http://`).
- **WireGuard** (`wireguard://secretKey@host:port?publickey=KEY&address=ADDR&mtu=1500&reserved=1,22,33#name`,
  `wg://`): в sing-box 1.14.11 **outbound `type:"wireguard"` удалён** (deprecated с 1.11.0, удаление в 1.13.0; проверено:
  `sing-box check` с `outbounds[].type="wireguard"` → `initialize outbound[0]: WireGuard outbound is deprecated in
  sing-box 1.11.0 and removed in sing-box 1.13.0, use WireGuard endpoint instead`; легаси-поля вроде `local_address`
  дают `unknown field`). Использовать `endpoints[]`:

  ```json
  {
    "type": "wireguard",
    "tag": "srv-001",
    "address": ["10.0.0.2/32"],
    "private_key": "<secretKey>",
    "mtu": 1500,
    "peers": [{
      "address": "host.example.com", "port": 51820,
      "public_key": "<publickey>",
      "allowed_ips": ["0.0.0.0/0", "::/0"],
      "reserved": [1, 22, 33]
    }]
  }
  ```

  (endpoint с `tag`, используемым в `route.final`/`route.rules[].outbound`, прошёл `sing-box check`; `peers[].allowed_ips`
  обязателен по докам; `address` из ссылки — локальные CIDR, через запятую; `mtu` по умолчанию в INCY-ссылке 1500,
  у sing-box endpoint дефолт 1408 — задавать явно; `allowinsecure` — «информационный», игнорировать). Для сырого
  `.conf` маппить `PrivateKey`, `Address`, `MTU`, `[Peer] PublicKey`→`public_key`, `PresharedKey`→`pre_shared_key`,
  `AllowedIPs`→`allowed_ips`, `Endpoint`→`address`+`port`, `PersistentKeepalive`→`persistent_keepalive_interval` (сек);
  `DNS` из `.conf` в sing-box endpoint не поле — DNS настраивается в `dns`/`route` Perehod; `[Device]` без `[Interface]`
  отвергать; при наличии маркеров AmneziaWG (`Jc/Jmin/Jmax/S1–S4/H1–H4/I1–I5`, `HeaderProtectionKey`,
  `ContentPaddingAddition`, `RandomTrailers`, `DisableCookies`) — не выдавать за рабочий WG-конфиг в sing-box:
  пропускать с предупреждением `UnsupportedAmneziaWg` (или, как делает Desktop INCY, парсить только `[Interface]`+
  `[Peer]` как обычный WG — но обфускация AWG работать не будет; для Windows-клиента INCY это тоже так).
- **AmneziaWG** (`amneziawg://`, `awg://`, JSON-контейнер `{"type":"amneziawg","version":1,"servers":[…]}`): в sing-box
  не поддержан; в обычной Windows-подписке INCY, скорее всего, не встретится (Desktop INCY сам его игнорирует).

### 3.3 Полные Xray-конфиги и profile-routing

- **Определение** **[онлайн, full-xray-config.md]**: объект с обоими полями `inbounds` и `outbounds`. INCY патчит
  `log`, локальные inbounds (рекомендованные `127.0.0.1:10808` SOCKS/mixed и `127.0.0.1:10809` HTTP), добавляет
  `stats:{}` при `observatory`/`burstObservatory`, DNS. Имя сервера — `remarks` (иначе первый поддерживаемый
  proxy-outbound), описание — `meta.serverDescription`; `log.maskAddress` (напр. `"half"`).
- **Почему не 1:1**: в sing-box нет `balancers` (`leastPing`), `observatory`/`burstObservatory`, Xray-`routing.rules`
  (`domainStrategy`, `geoip:`/`geosite:` inline), `freedom`/`blackhole` как Xray-протоколов (в sing-box — `direct`/
  `block` и `route.rules[].action`/`rule_set`), нет `stats`, `maskAddress` и т.п. Полный конфиг — это, по сути,
  отдельный Xray-конфиг с балансировкой, который sing-box не воспроизводит.
- **Предложение для M2**: в MVP **не** транслировать полные Xray-конфиги: при встрече возвращать элемент
  `SkippedServer{ reason: "FullXrayConfigUnsupported" }` (или, как fallback, best-effort взять первый proxy-outbound
  (`vless`/`vmess`/`trojan`/`shadowsocks`/`socks`/`http`/`wireguard`) из `outbounds[]` и преобразовать его
  `settings`+`streamSettings` в наш `ProxyServer`; `routing`/`balancers` игнорировать с предупреждением). Решение —
  за Директором/владельцем (см. §6.3), т.к. неизвестно, отдаёт ли провайдер владельца такие конфиги.
- **Routing-профили INCY** (`routing`/`autorouting` заголовки, `#`-строки, `://routing/…`): формат с полями `Name`,
  `GlobalProxy`, `RemoteDNSType/Domain/IP`, `DomesticDNS*`, `DirectSites/DirectIp/ProxySites/ProxyIp/BlockSites/BlockIp`,
  `DomainStrategy`, `FakeDNS`, гео-категориями `geosite:`/`geoip:` и геофайлами `geoip.dat`/`geosite.dat`
  **[онлайн, routing.md]**. В M2 Perehod строит свой `route`/`dns` по `PLAN.md` (DPI-цели → direct, proxy-цели →
  outbound подписки, protected → direct, DoH); импорт routing-профилей INCY — не задача M2 (в M3 можно конвертировать
  `DirectSites/ProxySites` в sing-box `rule_set`, но `geoip.dat`/`geosite.dat` Xray не совместимы с sing-box
  `rule_set` 1:1 — нужны `.srs`/исходники).

### 3.4 Проверено `sing-box check` [локально]

Бинарь: `sing-box 1.14.11` (Windows amd64; Go 1.26.12; build tags: `with_gvisor,with_quic,with_dhcp,with_wireguard,
with_utls,with_acme,with_clash_api,with_tailscale,with_cloudflared,with_naive_outbound,with_purego,with_usbip,
with_openvpn,with_openconnect,http2legacy,badlinkname,tfogo_checklinkname0`; `CGO: disabled`). `sing-box check`
проверяет только декодирование/инициализацию конфига, **без сетевых подключений**; TUN/подключение не запускались.

| Проверка (временный JSON в `%TEMP%\opencode\incy-research\checks\`) | Результат |
|---|---|
| Полный конфиг: `tun` (Windows-поля `interface_name`, `address`, `mtu`, `auto_route`, `strict_route`, `stack:"system"`, `dns_mode:"hijack"`) + `mixed` inbound + `dns.servers[{type:"https"…,domain_resolver:"local"}, {type:"local"}]` + `route.auto_detect_interface/default_domain_resolver/rules/final` + outbounds VLESS Reality (`flow:xtls-rprx-vision`, `utls.chrome`), VLESS ws, VLESS grpc, VMess ws, Trojan TLS, Shadowsocks, Hysteria2 (`server_ports:["443:8443"]`, `hop_interval:"30s"`, `obfs.salamander`), SOCKS, HTTP, `direct` | `exit 0`, вывод пуст |
| VLESS `transport: {"type":"kcp"}` | `exit 1`: `outbounds[0].transport: unknown transport type: kcp` |
| VLESS `transport: {"type":"xhttp"}` | `exit 1`: `unknown transport type: xhttp` |
| VLESS `tls.utls.fingerprint: "hellochrome_120"` | `exit 1`: `unknown uTLS fingerprint: hellochrome_120` |
| `tls.certificate_public_key_sha256: ["<standard base64 32B>"]` | `exit 0` |
| то же поле со строкой base64url (с `-`/`_`) | `exit 1`: `cannot unmarshal string into Go value of type uint8` / `illegal base64 data` |
| `outbounds: [{"type":"wireguard","tag":"wg"}]` | `exit 1`: `initialize outbound[0]: WireGuard outbound is deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use WireGuard endpoint instead` (легаси-поля `server`/`local_address` дополнительно дают `unknown field`) |
| `endpoints: [{"type":"wireguard",…"peers":[{…"reserved":[1,22,33]}]}]` + `route.final/rules` на тег endpoint | `exit 0` |
| transports `http`, `ws`, `grpc`, `quic`, `httpupgrade`; `utls.fingerprint:"randomized"` | `exit 0` (синтаксис) |

Минимальный скелет конфига, прошедший `sing-box check` (не финальный конфиг M2, а проверенная опора):

```json
{
  "log": {"level": "warn"},
  "dns": {
    "servers": [
      {"type": "https", "tag": "doh", "server": "dns.google", "server_port": 443,
       "path": "/dns-query", "domain_resolver": "local"},
      {"type": "local", "tag": "local"}
    ],
    "final": "doh"
  },
  "inbounds": [
    {"type": "tun", "tag": "tun-in", "interface_name": "perehod-tun",
     "address": ["172.19.0.1/30"], "mtu": 1500,
     "auto_route": true, "strict_route": true, "stack": "system", "dns_mode": "hijack"},
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}
  ],
  "outbounds": [
    {"type": "vless", "tag": "srv-001", "server": "example.com", "server_port": 443,
     "uuid": "bf000d23-0752-40b4-affe-68f7707a9661", "flow": "xtls-rprx-vision",
     "tls": {"enabled": true, "server_name": "www.microsoft.com",
             "utls": {"enabled": true, "fingerprint": "chrome"},
             "reality": {"enabled": true, "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
                         "short_id": "0123456789abcdef"}}},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "auto_detect_interface": true,
    "default_domain_resolver": "local",
    "rules": [
      {"inbound": ["mixed-in"], "action": "route", "outbound": "srv-001"},
      {"domain_suffix": ["example.org"], "action": "route", "outbound": "direct"}
    ],
    "final": "srv-001"
  }
}
```

Замечания по Windows TUN (проверить в M2): официальный `sing-box-1.14.11-windows-amd64.zip` содержит только
`sing-box.exe` (73 859 584 B), `libcronet.dll` (9 901 056 B) и `LICENSE` (808 B) — **`wintun.dll` в архиве нет**
**[локально]**; откуда именно Windows-сборка 1.14.11 грузит `wintun.dll` (рядом с exe/в PATH/системный) и какую версию —
нужно проверить при первом запуске TUN в M2 и положить `wintun.dll` в `%ProgramData%\Perehod\engines\` (или рядом с
`sing-box.exe`) с пином версии и SHA-256. В docs sing-box Windows TUN поддержан (`tun` inbound: `strict_route`,
`dns_mode` и пр.), но `wintun.dll` в документации/репозитории не упоминается; в `go.mod` есть косвенная зависимость
`golang.zx2c4.com/wintun` **[онлайн]**.

---

## 4. Модель `SubscriptionInput`, DPAPI, ошибки и маска UI

Опора: `PLAN.md` §5.4 (`proxy.import_subscription{secret}`, «Секреты по IPC обратно не отдаются — только факт
наличия/маска»), §5.5 (`%ProgramData%\Perehod\`, ACL SYSTEM+Administrators), §8 («подписка с маской» в настройках),
§9 (логи без секретов), §2 инвариант 7 (секреты только в DPAPI-хранилище), `exec-engines`.

### 4.1 Модель `SubscriptionInput`

Предлагается в `crates/common` (рядом с IPC-моделями; в скелете `crates/common/src/lib.rs` пока только комментарий):

```rust
/// Что пользователь/UI передал для импорта подписки или серверов.
/// Передаётся в daemon внутри `proxy.import_subscription{secret}` (и только в одну сторону).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum SubscriptionInput {
    /// Готовая HTTPS-ссылка на подписку: `https://host/path?token=…`
    SubscriptionUrl(String),
    /// «Ключ INCY»: deep link `incy://crypt1/<payload>` (также поддержать `incy://add/<url>` и `incy://import/<url>`)
    IncyKey(String),
    /// Набор share-ссылок серверов (`vless://…`, `vmess://…`, `trojan://…`, `ss://…`, `hysteria2://…`, …)
    Links(Vec<String>),
    /// Готовый JSON sing-box (один outbound или `{ "outbounds": [...] }`), вставленный/импортированный из файла
    SingBoxJson(String),
}
```

JSON-представление на границе IPC (пример):

```json
{"kind": "incy_key", "value": "incy://crypt1/…"}
{"kind": "subscription_url", "value": "https://sub.example.com/…"}
{"kind": "links", "value": ["vless://…", "hysteria2://…"]}
{"kind": "sing_box_json", "value": "{\"outbounds\":[…]} "}
```

Важно различать:

- `SubscriptionUrl` и `IncyKey` — **источники подписки** (URL может быть получен после декодирования `crypt1`); в
  обоих случаях Perehod делает HTTP GET и парсит тело подписки;
- `Links` — готовые серверы без HTTP-запроса (например, пользователь вставил одну или несколько share-ссылок);
- `SingBoxJson` — **не** Xray full-config из подписки INCY, а JSON в формате sing-box; валидировать, что это объект
  с `outbounds[]` (или один outbound), и извлекать только поддерживаемые типы (`vless`, `vmess`, `trojan`,
  `shadowsocks`, `hysteria2`, `socks`, `http`, `wireguard` как endpoint, `direct`/`block`); секреты внутри (`uuid`,
  `password`, `private_key`) — такие же секреты, как токен подписки: не логировать, хранить только в DPAPI;
- при `IncyKey` поддержать только безопасные действия: `crypt1` (обязательно), `add`/`import` с http(s)-URL (полезно
  для полноты; если внутри не URL, а share-ссылка/`.conf` — можно вернуть `UnsupportedDeepLinkAction` в M2).

Результат импорта (санитизированная модель для IPC/UI, без секретов):

```rust
pub struct SubscriptionView {
    pub id: String,                       // стабильный id (uuid/хэш без секрета)
    pub display_name: String,             // из crypt1.n / profile-title / profile-name / host
    pub masked_source: String,            // "https://sub.example.com/••••••••" | "incy://crypt1/••••"
    pub source_kind: SourceKind,          // SubscriptionUrl | Crypt1 | Links | SingBoxJson
    pub imported_via_crypt1: bool,        // флаг INCY; при экспорте/Share сохранять crypt1-форму
    pub hide_url: bool,                   // из заголовка hide-url / #hide-url / Premium API (если увидим)
    pub servers: Vec<ServerView>,         // name, protocol, transport, security-бейджи, tag; без uuid/паролей
    pub servers_count: usize,
    pub skipped: Vec<SkippedServer>,      // index/name, reason (UnsupportedTransport, AmneziaWg, …)
    pub update_interval_hours: Option<u32>,
    pub userinfo: Option<SubscriptionUserInfo>, // upload/download/total/expire (не секрет)
    pub updated_at: Option<DateTime<Utc>>,
}
```

Внутренняя модель сервера (`ProxyServer` / `Outbound`) — нормализованная, из неё компилируется sing-box JSON;
сырой секрет (URL подписки, `uuid`, пароли, `private_key`) в `SubscriptionView` не попадает.

### 4.2 Конвейер импорта и DPAPI

```text
UI (ввод/вставка) ──proxy.import_subscription{secret: SubscriptionInput}──► daemon
  1. classify/normalize: trim, определить kind (если пришёл строкой — автоопределение: https:// → SubscriptionUrl;
     incy:// → IncyKey; список/JSON → Links/SingBoxJson)
  2. resolve: crypt1 → {url, name?}; проверить https + отсутствие user:pass + нормализовать URL
  3. fetch (если подписка): HTTPS-only, таймаут, лимит размера, INCY-совместимые заголовки (см. §4.5), без HWID по умолчанию
  4. parse body: base64/plain/JSON/conf → Vec<ProxyServer> + skipped + metadata (имя, hide-url, интервал, userinfo)
  5. persist: секреты/серверы → DPAPI-блоб; метаданные/маска → state.json (без секретов)
  6. ответ UI: SubscriptionView (маска + факт наличия секрета); секрет обратно по IPC не отдаётся
```

**DPAPI.** В `perehod-win` (или `crates/win`) обёртка над `CryptProtectData`/`CryptUnprotectData` (`windows-sys` /
`windows` crate): `CRYPTPROTECT_UI_FORBIDDEN`, опционально `CRYPTPROTECT_LOCAL_MACHINE`; blob хранить в
`%ProgramData%\Perehod\` (ACL SYSTEM+Administrators, как `config.json`/`state.json` по `PLAN.md` §5.5) — например
`secrets.bin`/`subscription.dat` с версией формата и списком записей `{id, protected_blob}`; ключ шифруется целиком
(URL, серверы, пароли). Никаких секретов в `config.json`, `state.json`, `logs/`, `reports/`, `export_report`,
событиях IPC `log`/`toast`, UI-логах и `tracing`-полях.

**Открытый вопрос по scope DPAPI:** служба `perehod-daemon` работает как SYSTEM → `CryptProtectData` без
`LOCAL_MACHINE` зашифрует blob под SYSTEM-профилем (пользователь UI его не расшифрует; для службы это ок). Machine-scope
(`LOCAL_MACHINE`) сможет расшифровать любой локальный пользователь (но файл и так закрыт ACL SYSTEM+Administrators).
Нужно решение Директора: (а) machine scope + ACL (просто, переживает смену пользователя), (б) user scope для
`--console`/пользовательского режима, (в) отдельный ключ в Credential Manager — для M1/M2. В любом варианте:
`zeroize`/`secrecy` для строк с секретами в памяти, не выводить `Debug` с секретами.

**Файл/формат секретов** (предложение): `%ProgramData%\Perehod\secrets\subscriptions.bin` — magic+version, для каждой
записи `id`, `dpapi_blob`; при старте — `CryptUnprotectData`, ошибка расшифровки → запись считается повреждённой,
UI показывает «ключ недоступен, вставьте заново», без падений. При смене ключа/удалении подписки — перезапись файла.

### 4.3 Маска UI и запрет утечек

- В UI (настройки/карточка подписки) показывать **маску**: `https://sub.example.com/••••••••` (схема+хост, путь/query/
  fragment заменены на `••••`), для `crypt1` — `incy://crypt1/••••` (не раскрывать payload), для share-ссылок —
  `vless://••••@host:port` (UUID/пароль скрыты); имя провайдера — из `n`/`profile-title` (санитизировать);
- «показать URL» в UI **не делать** (в INCY аналог — `hide-url`); кнопки Share/Copy/QR для подписки в Perehod не
  нужны; если появятся — при `hide_url=true` или `imported_via_crypt1=true` не отдавать открытый URL;
- `hide-url` из заголовка/тела учитывать как `hide_url` в `SubscriptionView` (запрет экспорта, если экспорт появится);
- в логах/ошибках/`SkippedServer`/`toast` — только `id`, имя, маскированный URL, хост, статус, причина; **никогда**
  полный URL, query, fragment, `crypt1`-payload, `uuid`, пароли, `private_key`, `public_key` (публичный ключ WG
  формально не секрет, но лучше не логировать), `subscription-userinfo` целиком (только поля по необходимости);
- `export_report` / диагностика — явный фильтр/redaction, тест «секрет не встречается в логах/отчёте» (как в приёмке M2
  `PLAN.md`: «секретов нет в логах/отчётах»);
- ошибки HTTP-клиента не должны содержать URL с токеном (reqwest `Error` может включать URL — маппить в свой тип,
  логировать только хост/код).

### 4.4 Типизированные ошибки

Предлагаемый `SubscriptionError` (в `crates/common`; `Display` — безопасный текст без секретов; для UI — русские
сообщения, для логов — код + безопасные детали):

| Вариант | Когда | Безопасное сообщение/деталь |
|---|---|---|
| `EmptyInput` | пустая строка/пустой список | «Пустой ключ или ссылка» |
| `InvalidScheme` | не `https://`/`incy://`/share-link/JSON | схема входа, без значения |
| `UnsupportedDeepLink { action }` | `incy://connect`, `incy://routing/…`, неизвестное действие | только имя действия |
| `UnsupportedCryptScheme { host }` | `incy://crypt2/…` и т.п. | имя схемы (не payload) |
| `Crypt1Malformed { reason }` | нет префикса/пусто/base64/слишком коротко | `reason`: prefix/empty_payload/base64/short |
| `Crypt1AuthFailed` | GCM tag mismatch / неверный ключ | «Не удалось расшифровать ссылку crypt1» |
| `Crypt1PayloadInvalid { reason }` | не JSON/UTF-8, нет `url`, пустой `url`, `v != 1`, недопустимая схема `url` | причина без содержимого |
| `UrlInvalid` | не absolute https, userinfo в URL, управляющие символы | «Некорректный адрес подписки» |
| `InsecureScheme` | `http://` (если политика HTTPS-only) | «Разрешён только https» |
| `TooLarge { limit }` | тело > лимита (см. §4.5) | лимит в байтах |
| `HttpTimeout` / `HttpTransport` | таймаут/сеть/TLS | класс ошибки (без URL) |
| `HttpStatus { status }` | не 2xx | код; `404`/`410` → отдельный `SubscriptionGone` («подписка удалена/истекла») |
| `BodyDecode { reason }` | не base64/не UTF-8/слишком много вложенности | причина без тела |
| `JsonInvalid { reason }` | не JSON/неожиданная структура | причина/позиция без содержимого |
| `NoSupportedServers` | после парсинга 0 поддерживаемых серверов | счётчики skipped по причинам |
| `ServerSkipped { index, reason }` | не ошибка всего импорта, а элемент `skipped[]` | `UnsupportedTransport{xhttp}`, `AmneziaWg`, `FullXrayConfigUnsupported`, `UnknownProtocol{ssr\|tuic\|hysteria}`, `MalformedLink`, … |
| `HwidRequired` | сервер требует HWID/вернул 403/401 (эвристика по тексту/статусу — уточнить в M2) | «Провайдер требует HWID» (без значения) |
| `Storage` / `Dpapi` | ошибка записи/шифрования | код ошибки ОС, без blob |
| `UnsupportedInput` | `SingBoxJson` не содержит поддерживаемых outbound | «В JSON нет поддерживаемых серверов» |

Правило: частичный успех лучше полного отказа — битые/неподдерживаемые серверы попадают в `skipped[]` с причиной,
остальные импортируются (как у INCY: битая base64-запись AWG пропускается, остальные серверы грузятся).

### 4.5 Лимиты и политика HTTP-клиента

Предложение для M2 (уточнить по реальной подписке владельца):

- **Только HTTPS** для подписки; `http://` отклонять с `InsecureScheme` (или разрешать только по явной галочке
  «разрешить http» — решение Директора). Редиректы: не более 5, каждый target — только `https://`, без downgrade на
  `http`, без перехода на нестандартные порты? (порты 443/8443 допустимы); `user:pass@` в URL запрещать;
- **Таймауты:** connect ≤ 10 с, общий запрос ≤ 20 с (блокирующие вызовы не в async-потоке); ограничение размера тела
  ≤ 4 МиБ (отдельно для JSON — можно ≤ 8 МиБ, но IPC-лимит `PLAN.md` 1 МиБ на сообщение; тело читать в память с
  ранним обрывом при превышении); максимум серверов — например, 500 (защита от гигантских подписок), глубина JSON —
  ограниченная;
- **Заголовки запроса:** `Accept: */*`, `Accept-Encoding: gzip, br/deflate` (включить соответствующие фичи
  HTTP-клиента), `User-Agent`: политика — либо честный `Perehod/<ver>/Windows`, либо INCY-совместимый
  `INCY/<ver>/Windows` + `x-client: INCY`, `x-app-version`; **эмпирически** проверить на подписке владельца, не режет
  ли сервер/Cloudflare честный UA (при онлайн-проверке сайтов INCY Cloudflare отдавал `error code: 1010` на
  не-браузерный UA `[онлайн]`, но это не доказывает требования сервера подписки). Не отправлять `x-hwid` по умолчанию
  (см. ниже); `Accept-Language: ru-RU` — опционально;
- **HWID:** по умолчанию **не отправлять** `x-hwid`/`X-Device-ID`; если провайдер требует HWID (`alwaysHwidEnable`
  или 403) — вернуть `HwidRequired`, показать пользователю понятное сообщение и не подставлять HWID INCY-клиента
  владельца (это может занять слот устройства в `maxDevices` или изменить привязку). Если владелец разрешит отправку —
  генерировать **стабильный HWID Perehod** (например, UUID из SHA-256 `"perehod_hwid_" + machineGuid`), отправлять
  вместе с `x-device-os: Windows`, `x-ver-os`, `x-device-model`; помнить, что это отдельное устройство для провайдера
  и может расходовать лимит. Не реализовывать Premium API (внутренний KDF не опубликован, certificate pinning,
  HWID-хэш) — для списка серверов он не нужен; `fallbackHosts` тогда недоступны (см. §5);
- **Обновление подписки:** `profile-update-interval` (часы) сохранять; в M2 — ручное «Обновить» + автообновление по
  расписанию (M3/по решению); при ошибке обновления **не затирать** последний удачный список серверов (как INCY),
  показывать `updated_at` и ошибку; `404`/`410` → `SubscriptionGone` (не долбить сервер, попросить новый ключ);
  `new-url`/`new-domain` — не применять автоматически без проверки владельца домена (в INCY это делает Premium API);
  в M2 игнорировать с предупреждением, менять URL только вручную через UI;
- **`SingBoxJson`/`Links`:** без сети; лимит размера JSON ≤ 1 МиБ (IPC-лимит), количество серверов то же.

---

## 5. Риски и запасные пути

### 5.1 Риски

| Риск | Проявление | Митигация / запасной путь |
|---|---|---|
| HWID-привязка и лимит устройств | Провайдер требует `x-hwid` или `alwaysHwidEnable`; новый HWID съедает слот `maxDevices` → `isPremium:false` + `deviceLimitExceeded:true` (VPN базово работает) | M2: запрос без HWID; при 403 — `HwidRequired` + вопрос владельцу; не использовать HWID INCY-клиента; при необходимости — согласованный стабильный HWID Perehod; `deviceLimitExceeded` не ломает VPN (только Premium) |
| Нестандартная подписка | Full Xray JSON (балансировщики/обсерватории/`routing`), mixed-body, AmneziaWG-контейнер, экзотические форматы, Cloudflare/UA-фильтр, `new-url`/`fallbackHosts` | Парсер устойчив к неизвестному: `skipped[]` с причинами; full Xray — MVP пропуск или best-effort первый outbound (§3.3); UA/заголовки настраиваемо; `fallbackHosts` недоступны без Premium API — при недоступности хоста UI показывает ошибку и просит новый URL/хост; `new-url` вручную |
| Чего не умеет sing-box | VLESS `xhttp`/`splithttp`, mKCP, DomainSocket; Xray-пины/ECH/finalmask/pqv; uTLS `hello*`/`randomizednoalpn`; AmneziaWG; WireGuard-outbound удалён; TUIC в INCY нет | Пропуск с `UnsupportedTransport`/`UnsupportedTlsOption` и показом в UI; маппинг uTLS по таблице (§3.2) с предупреждением; WG → `endpoints[]`; AWG пропуск; TUIC/Hysteria1/SSR не реализовывать; при массовых пропусках — запасной путь ниже |
| Ротация `crypt1` → `crypt2` | Ключ скомпрометирован/ротирован, новые ссылки `incy://crypt2/…` | Реестр `SCHEMES`; `crypt1` поддерживать вечно; неизвестная схема → `UnsupportedCryptScheme` + обновление Perehod |
| Утечка секретов | Логи/отчёт/IPC/UI/ошибки содержат URL, токен, `crypt1`-payload, uuid/пароль | DPAPI, маска в UI, `SubscriptionView` без секретов, redaction в логах/отчётах, тесты «секрета нет в логах»; `hide-url` учитывать |
| Обновление подписки | Провайдер сменил токен/домен; временный сбой; 404/410; подписка истекла | Последний удачный список сохраняется; ошибка на видном месте; `SubscriptionGone` для 404/410; ручная замена URL; автообновление — по расписанию `profile-update-interval` (M3/решение) |
| TUN + WinDivert на Windows | Одновременный перехват трафика; `wintun.dll` отсутствует в архиве sing-box; `strict_route`/`auto_route` конфликты (документация sing-box предупреждает про VirtualBox и др.) | M2: проверка на стенде; при конфликте — `include-routes` (TUN только для proxy-целей, `PLAN.md` §3); `wintun.dll` скачать отдельно, пин версии/SHA-256 в seed/feed и `THIRD_PARTY.md`; `sing-box check` перед запуском; `auto_detect_interface`; откат в DPI/Direct при падении |
| Полные Xray-конфиги | Провайдер отдаёт только их или смешивает с share-ссылками | В M2: если доля таких серверов велика — вернуться к best-effort конвертеру (первый proxy-outbound) или решить вопрос с владельцем (попросить провайдера/использовать ссылку с share-ссылками); всегда показывать `skipped` в UI |
| Лицензии/распространение | INCY-доки без явной лицензии; sing-box GPLv3 + clause; wintun.dll отдельно | Доки не вендорить, только цитировать со ссылкой; `incy-link-encoder` MIT (ключ публичный); sing-box.exe скачивать по pinned URL+SHA-256, класть `LICENSE`, `THIRD_PARTY.md`, исходники/ссылку на исходники (GPLv3); wintun.dll — отдельный пин и лицензия в `THIRD_PARTY.md` |

### 5.2 INCY как внешний клиент (запасной путь)

`PLAN.md` §7/§11 предусматривает запасной вариант «INCY используется как внешний клиент». Что нашлось в документации
**[онлайн]**:

- `full-xray-config.md` рекомендует для пользовательских полных конфигов локальные inbounds `127.0.0.1:10808`
  (SOCKS/mixed) и `127.0.0.1:10809` (HTTP) — но это рекомендация для конфигов, а не гарантия, что Desktop-клиент INCY
  всегда поднимает локальный SOCKS/HTTP-порт;
- `app-management.md` упоминает на Desktop пользовательские режимы (TUN/System Proxy/Proxy Only/Split-tunneling,
  per-app proxy настраивается пользователем) — стабильного документированного «режима внешнего прокси/локального
  порта» в прочитанных доках нет **[не проверено]**;
- значит, запасной путь на M2: (1) если подписка не парсится/не поддержана — владелец продолжает пользоваться INCY
  Desktop как обычно, а Perehod работает в режимах DPI/Direct без VPN-фолбэка (или пользователь вставляет в Perehod
  обычную ссылку/JSON sing-box, полученную от провайдера); (2) если эмпирически выяснится, что INCY Desktop даёт
  стабильный локальный SOCKS/HTTP (напр. `127.0.0.1:10808`/`10809`) — Perehod может использовать его как
  `socks`/`http` outbound в sing-box (тогда sing-box TUN → INCY-прокси), но это требует отдельной проверки и
  согласования с владельцем (двойной VPN/TUN, конфликты портов).

---

## 6. Что проверить эмпирически

### 6.1 Владельцу (с реальным ключом, вручную; секрет в чат/отчёт не писать)

1. **Форма ключа:** что именно выдаёт провайдер — `https://…` или `incy://crypt1/…`? Если `crypt1`, после реализации
   декодера в M2 проверить, что наш декодер даёт рабочий URL (сам URL/токен не присылать; достаточно «декодируется,
   хост такой-то»).
2. **Ответ подписки:** локально (браузер/`curl`, без публикации токена) зафиксировать: HTTP-статус, `Content-Type`,
   форму тела — base64 / plain / JSON-массив Xray / одиночный full Xray / `.conf`; какие протоколы и транспорты реально
   есть (VLESS tcp/ws/grpc/xhttp/reality? Hysteria2? Shadowsocks? WireGuard? полные Xray-конфиги?); заголовки
   `profile-title`, `profile-update-interval`, `hide-url`, `subscription-userinfo`, `new-domain`/`new-url`.
3. **HWID:** работает ли запрос **без** `x-hwid`; не отвечает ли 403/401 без него; есть ли в кабинете привязка к
   устройствам/`maxDevices`/`alwaysHwidEnable`; можно ли получить «обычную» ссылку подписки для сторонних клиентов.
4. **User-Agent/Cloudflare:** не блокируется ли запрос с не-INCY UA (например, `Perehod/…`); если да — согласовать
   политику UA (`INCY/<ver>/Windows` + `x-client: INCY`) или считать это риском.
5. **Домен/миграция:** не использует ли провайдер `new-domain`/`new-url`/`fallbackHosts`; если да — как обновлять URL
   без Premium API (вручную или попросить владельца вставить новый ключ).
6. **Провайдер и подписка:** является ли провайдер Premium (тогда возможны `fallbackHosts`, `alwaysHwidEnable`,
   `resolveAddress`/`hostHeader`, `defaultPingProtocol`); истёк ли срок; каков интервал обновления.
7. **Работа в sing-box на Windows:** после сборки M2 — поднимается ли TUN с `wintun.dll` (какую версию положили),
   нет ли конфликта с WinDivert/антивирусом, проходят ли целевые сервисы через VPN-фолбэк; работают ли реальные
   VLESS Reality/ws/grpc, Hysteria2, SS, WireGuard-endpoint; какие серверы попали в `skipped` и почему.

### 6.2 В M2 (инженерные проверки и автотесты)

- **Юнит-тесты `crypt1`:** pinned-вектор из `test/index.test.ts` (IV/URL/полный линк/tag), публичный пример из
  `deep-links.md` (маскированный), хвостовые `/`, неверный префикс/регистр, `crypt2`, пустой payload, короткий wire,
  битый base64, изменённый байт → `Crypt1AuthFailed`, не-JSON/пустой `url`/`v!=1`, `n` > 128; проверка fingerprint
  `SHA-256(K1) == b6bf7084…c08c`.
- **Парсер подписок (фикстуры, без реальных секретов):** base64 (обычный и URL-safe), plain, mixed со спецстроками и
  `#`-метаданными, JSON-массив/одиночный full Xray/объект с `outbounds`, сырой WG `.conf`, AWG `.conf` (должен быть
  `UnsupportedAmneziaWg`), `amneziawg://`/JSON-контейнер, `ssr://`/`tuic://`/`hysteria://` → `skipped`, битые строки не
  ломают остальные.
- **Маппинг outbounds:** golden-тесты JSON для VLESS (tcp/ws/grpc/http/httpupgrade/quic, reality/tls, utls-таблица),
  VMess, Trojan, Shadowsocks, Hysteria2 (порты/hopping/obfs/up/down), SOCKS, HTTP, WG-endpoint; проверка, что
  `xhttp`/`kcp` дают `ServerSkipped{UnsupportedTransport}`, `hellochrome_*` маппится по таблице, пины нормализуются в
  standard base64; желательно интеграционно прогонять `sing-box check` на сгенерированном конфиге (в M2/CI —
  отдельным шагом, если бинарь доступен; в репозиторий бинарь не коммитим).
- **HTTP-клиент:** HTTPS-only, редиректы (downgrade/лимит), таймауты, лимит размера, gzip/br, 404/410 → `Gone`,
  ошибки без URL/токена, UA-политика, без `x-hwid` по умолчанию, `HwidRequired` при 403.
- **DPAPI и IPC:** round-trip `CryptProtectData`/`CryptUnprotectData` (включая повреждённый blob), в `SubscriptionView`
  нет секретов, `proxy.import_subscription` не возвращает секрет, логи/`export_report` не содержат URL/токен/uuid/
  пароль (автотест с фиктивной подпиской), маска UI для `https://`, `crypt1`, share-ссылок.
- **sing-box в Windows (интеграция):** `sing-box check` перед стартом; TUN + `wintun.dll` (найти/положить, зафиксировать
  версию+SHA-256); `route.rules` (DPI-цели → `direct`, proxy-цели → outbound подписки, protected → `direct`), DoH
  (`dns.servers` `https` + `domain_resolver`), `auto_detect_interface`; конфликт с WinDivert (fallback —
  include-routes, `PLAN.md` §3); kill/restart sing-box → откат в DPI/Direct; teardown TUN/маршрутов/DNS; `job object`
  убивает `sing-box.exe`; готовность (процесс жив + контрольная проба); отсутствие секретов в аргументах командной
  строки/логах (конфиг sing-box с секретами — только во временном файле с ограниченным ACL или в памяти/через
  `-c`-файл в `%ProgramData%` с ACL; не логировать).
- **Проверка на реальной подписке владельца:** какие форматы/протоколы/транспорты реально встречаются, какие
  `skipped`, работает ли VPN-фолбэк для цели, недоступной через DPI; гибрид не ломает контрольные пробы.

### 6.3 Открытые вопросы Директору/владельцу

1. **DPAPI scope:** machine scope + ACL SYSTEM+Administrators или user scope? Где хранить (`secrets.bin` в
   `%ProgramData%\Perehod\`) и кто владелец секрета — служба или UI?
2. **HWID-политика:** отправлять ли `x-hwid` вообще? Если провайдер требует — генерировать ли HWID Perehod (какой
   алгоритм/стабильность) и согласен ли владелец расходовать слот устройства? Или при `HwidRequired` честно
   останавливаться и просить владельца решить (сменить тариф/получить обычную ссылку/использовать INCY отдельно)?
3. **User-Agent:** честный `Perehod/<ver>/Windows` или INCY-совместимые `User-Agent: INCY/<ver>/Windows` +
   `x-client: INCY` (маскировка под клиент INCY)? Есть ли риск блокировки/нарушения правил провайдера?
4. **HTTP vs HTTPS:** разрешать ли `http://`-подписки (сейчас в плане — HTTPS-only)? Как обрабатывать self-signed/TLS
   ошибки?
5. **Full Xray config и routing-профили:** поддерживать ли в M2 best-effort (первый proxy-outbound) или пропускать с
   `SkippedServer`; нужен ли импорт routing-профилей INCY (`DirectSites`/`ProxySites`) или Perehod строит свой route
   по `PLAN.md`?
6. **WireGuard/AmneziaWG:** включать ли WG-endpoint в MVP M2 (если в подписке владельца он есть) или отложить;
   AmneziaWG — только пропуск с предупреждением (согласны)?
7. **Обновление подписки:** ручное в M2 или сразу фоновое по `profile-update-interval`? Нужен ли `new-url`/`new-domain`
   (вручную/по подтверждению) или игнорировать до M3?
8. **Запасной путь INCY как внешний клиент:** проверять ли локальные порты INCY Desktop (`127.0.0.1:10808/10809`) как
   прокси-фолбэк или ограничиться «INCY отдельно + Perehod только DPI»?

---

## 7. Ссылки, версии, SHA-256 и лицензии

### 7.1 Источники

| Что | Где (pinned) | Дата/версия | Лицензия |
|---|---|---|---|
| Документация INCY для разработчиков | `https://github.com/INCY-DEV/incy-docs/tree/f49d3860849f9d046946e05a9d17cd4e0599330e/ru/dev-docs` | commit 25.12.2026, `docs(push-api): …`; сайт `https://docs.incy.cc` | В репозитории на pinned-коммите **нет файла лицензии** (`LICENSE` отсутствует в git tree) — только ссылаться, не копировать |
| `incy-link-encoder` (crypt1) | `https://github.com/INCY-DEV/incy-link-encoder/tree/455f00c34fa28d99b974bb30e9254b9f56fd7337` | v1.3.0, 23.08.2026 (release 21:20 UTC, коммит 21:27 UTC); npm `@incy/link-encoder` | **MIT** (README); ключ/ассеты публичны |
| `incy-platforms` (README клиента) | `https://github.com/INCY-DEV/incy-platforms/tree/90922597488eace917ad70b0cdb774de4db96740` | README: «Cross-platform proxy client built on Xray-core» | не проверялось |
| sing-box docs + исходники | `https://github.com/SagerNet/sing-box/tree/v1.14.11/docs/configuration` | tag `v1.14.11`, commit 23.12.2026, published 10:07 UTC | **GNU GPL v3** + дополнительное условие: «no derivative work may use the name or imply association with this application without prior consent» |
| sing-box release Windows amd64 | `https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-windows-amd64.zip` | 23.12.2026, 31 399 608 B, SHA-256 `8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405` | GPLv3 + clause; внутри только `sing-box.exe`, `libcronet.dll`, `LICENSE` (без `wintun.dll`) |
| sing-box release Windows arm64 (справочно) | `https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-windows-arm64.zip` | 28 065 665 B, SHA-256 `a5f7c429fd35d258310f47ecd5a2ba94e1758dd41ae7ef2608072389010c3312` | — |
| sing-box release Windows amd64 legacy Win7 (справочно) | `https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-windows-amd64-legacy-windows-7.zip` | 25 397 560 B, SHA-256 `d86c90f7c0d9051f423bc065a5a16627a44d50079423434b4863430022a39f56` | — |
| `sing-box` LICENSE (raw) | `https://raw.githubusercontent.com/SagerNet/sing-box/v1.14.11/LICENSE` | 791 B | GPL-3.0 + name clause (см. выше) |

### 7.2 Ключевые хэши/константы

| Что | Значение |
|---|---|
| `EXPECTED_KEY_FINGERPRINT` = SHA-256(K1) | `b6bf708471cc90043232967660aade86a50b4e57929db2e53c5fa34db624c08c` |
| `assets/incy_assets_a.bin` (4096 B) | `29047e8cbf382932a491608ae9202e3efe447f2739f81dca25b37019dc24d8f7` |
| `assets/incy_assets_b.bin` (4096 B) | `0cc7e650c25b10bd53587f01424bc901810ba6ea43af4dac49a3e7d9c5ac10ec` |
| SHA-256 прочитанных INCY-доков (для сверки кэша) | `deep-links.md` `46d75121aac5b70451d57e331b93b5166bbc57157d7c6c8fe74154bedaf26e09`; `subscription-format.md` `c404aada459b67471bf25feed74194e58b6fde54cdc34f312ca4bd9638908b91`; `share-links.md` `61731988016931b04d4393821715e1957aa5b3c4b0fc9780c9309a865ec2c822`; `full-xray-config.md` `20ac079f3f21b15cf0ccbfce7535a1e8a062921b991fee9a19e6159379a0e25c`; `hwid.md` `142403780e954b25e7d2a79f8658476176416d14f32cb02a8387d19e7acc8891`; `premium-api.md` `340fdf5f7042acf0d9df3c2d7f64b16d4defed8eef2a386a9cc0ede734ad02b5`; `app-management.md` `e25e68c1555ea3ba52fcd4cc813c4026e68421ed5d6700abccf1cf77489921f0` |
| Исходники энкодера (для сверки) | `src_core.ts` `69dadc9851864ddd60a031bfc1fb4b7894b2ea7ab493cc9e137ace79c9dc45db`; `src_index.ts` `0a8f030dc414608ef9906a57752c7eb366d82130b169c0908ff423870b38a789`; `test_index.test.ts` `e747b4e4675683c0585a9393f006f6221727fb0f8eadbcc7840f13417fac55a2`; `README.md` `292eafc6c99115d34f7f85f7f264069cde9002253245d6b767e307cd52733d65` |

### 7.3 Что не проверялось / ограничения исследования

- **[не проверено]** реальный ответ подписки владельца, его формат, протоколы, заголовки, требование HWID/UA — ключ
  владельца не использовался;
- **[не проверено]** сетевое подключение через outbounds, TUN/WinDivert/DNS на Windows, `wintun.dll`, конфликт
  TUN+WinDivert, поведение `strict_route`/`auto_route` — требует запуска sing-box с правами и стенда M2;
- **[не проверено]** совместимость `pcs`/`pinSHA256` с `certificate_public_key_sha256`, ECH, Xray QUIC/h2, gRPC lite
  против реальных серверов Xray/Ferrum — проверять в M2 на реальных ссылках;
- **[не проверено]** наличие локального SOCKS/HTTP-порта у INCY Desktop для запасного пути «внешний клиент»; в доках
  только рекомендация портов `127.0.0.1:10808/10809` для пользовательских full-Xray-конфигов;
- **[не проверено]** лицензия `incy-docs` (файла нет) и условия использования ключа/подписки у провайдера владельца —
  уточнить у владельца/провайдера; в доке только цитаты и ссылки.

