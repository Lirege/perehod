# Perehod — стратегия тестирования и приёмки

Согласовано с `docs/architecture.md`, `docs/formats.md`, `.director/PLAN.md` §10 и `.director/DECISIONS.md`.

## 1. Гейты и запреты

- Единый гейт перед каждым отчётом: `powershell -ExecutionPolicy Bypass -File scripts\check.ps1` →
  `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`;
  итог — `ALL CHECKS PASSED`.
- Запрещены `todo!()`, `unimplemented!()`, пустые заглушки «вернуть Ok и ничего не делать», отключённые
  (`#[ignore]` без причины) и удалённые тесты.
- `cargo test` — без сети (кроме явно `#[ignore]`/opt-in интеграционных с реальными движками/подпиской),
  без админ-прав, без реальных секретов; временные каталоги — во временной папке ОС, убираются за собой.
- Детерминизм: время/сеть/процессы — через инъекцию (traits/функции), фиксированные фикстуры; никаких
  `sleep`-гонок в тестах (ожидания — с таймаутом и polling).
- Каждая задача M1/M2/M3 несёт свои юнит-тесты и, где применимо, интеграционные с mock-движками.

## 2. Тесты по кратам/модулям (что и как проверяем)

### `perehod-common`
- Serde round-trip всех моделей (`ServiceDef`, `StrategyProfile`, `ProbeResult`, `SubscriptionInput/View`,
  `TelegramBridgeState`, IPC-конверты) + `deny_unknown_fields` там, где нужно.
- Табличные тесты валидации полей (диапазоны портов, id, enum-значения), коды ошибок/их `Display` без секретов.

### `perehod-core`
- **State machine/policy**: переходы `Off/Active/Paused/SafeMode` × `ServiceRuntime`; запрет `protected` под
  desync; пауза; смена сети → перевалидация; откаты при провале контрольной пробы.
- **Scoring/classifier**: формула score (пограничные значения), pass_rate, mbps, latency; «моргающие»
  кандидаты; 2 провала подряд → «плохая для сети»; классификация `ProbeClass` по фикстурам ответов.
- **Валидатор `StrategyProfile`** (см. `formats.md` §3.3): на 8 seed-профилях — `Ok`; негативные фикстуры на
  каждое правило (raw_args, ipset, protected-домен во включающем списке, фильтр без hostlist кроме Discord Voice,
  инъекции `: @ % # " \n`, путь с `..`/абсолютный, неизвестный blob/type/opts, `repeats` 0/13, `seqovl` вне
  диапазона, `payload=all`, несовпадение `capture` с union).
- **Компилятор winws2**: golden argv для всех 8 seed-профилей (полный массив аргументов; проверяются:
  `--wf-tcp-out`/`--wf-udp-out`, порядок `--lua-init`, `--blob=zero4:0x00000000` для `general-fake-tls-auto*`,
  `--hostlist-exclude` с `protected-exclude.txt`, отсутствие `--ipset/--template/--import`, step-level `payload`
  в multi-phase профилях, `tls_mod` с `=` и запятыми, порядок desync, cwd=bin, длина argv ≤ 30000).
  Тест «нет `: ` / инъекций в собранных значениях».
- **`crypt1`**: pinned-вектор из `incy-link-encoder` (IV, URL, полный линк, tag) — decrypt + re-encrypt
  бит-в-бит; публичный пример из `deep-links.md` (маскированный); хвостовые `/`; неверный префикс/регистр;
  `crypt2` → `UnsupportedCryptScheme`; пустой payload/короткий wire/битый base64 → `Crypt1Malformed`; изменённый
  байт → `Crypt1AuthFailed`; не-JSON/пустой `url`/`url` не https/`v!=1`/`n>128` → `Crypt1PayloadInvalid`;
  проверка `SHA-256(K1) == b6bf7084…c08c`.
- **Парсеры подписок** (фикстуры в `crates/core/tests/fixtures/subscriptions/`): base64 (обычный и URL-safe),
  plain, mixed со спецстроками и `#`-метаданными, JSON-массив/одиночный full Xray/объект `outbounds`, сырой
  WG `.conf`, AWG `.conf` → `AmneziaWg`, `amneziawg://`/JSON-контейнер, `ssr://`/`tuic://`/`hysteria://` → skip,
  битые строки не ломают остальные; лимиты (4 МиБ, 500 серверов); ответы с `profile-title`/`hide-url`/
  `profile-update-interval`/`subscription-userinfo`.
- **Маппинг outbounds** (golden JSON): VLESS (tcp/ws/grpc/http/httpupgrade/quic; reality/tls; flow; utls-таблица),
  VMess, Trojan, Shadowsocks, Hysteria2 (порты/hopping/obfs/up/down), SOCKS, HTTP, WG → `endpoints[]`; `xhttp`/`kcp`
  → `SupportedTransport=false`/skip; pcs/pinSHA256 → standard base64; ECH/vcn/fm → предупреждение; теги уникальны.
- **Генератор конфига sing-box**: структура (log/dns/inbounds tun+mixed/outbounds/route rules) на фикстуре
  подписки; DPI-цели/protected → direct, proxy-цели → outbound; отсутствие секретов в логах/событиях.
- **Redaction/маска**: фиктивные секреты (`https://sub.example/token`, `incy://crypt1/...`, `tg://proxy?...`,
  `dd<32hex>`, uuid, пароли, private_key) не встречаются в выводе `redact()`/`mask()`/`SubscriptionView`/
  сериализованных событиях; маска `https://host/••••`, `incy://crypt1/••••`, `vless://••••@host:port`.
- **Telegram-формула/конфиг**: сборка `config.json` (все ключи, `check_updates:false`), формула
  `tg://proxy?server=127.0.0.1&port=<p>&secret=dd<hex>`, валидация secret (32 hex), классификация ошибок по
  фикстурам логов (`port_busy`, `Address already in use`, `already running`, `Listening on`).
- **Пробы**: разбор HTTP/YouTube Range/STUN-ответов на фикстурах (mock-транспорт), пороги pass/degraded/fail,
  классификация; без реальной сети.

### `perehod-win`
- **DPAPI**: `CryptProtectData`/`CryptUnprotectData` round-trip (machine scope), повреждённый blob → ошибка;
  файл `subscriptions.bin` — запись/чтение/повреждение/удаление (юнит-тест на временном каталоге, без админа;
  реальный machine-scope тест — интеграционный, с пометкой).
- **Job supervisor**: запуск `cmd /c timeout`/`ping` (безобидный процесс) в job object, kill-on-close/терминация
  дерева, ожидание выхода с таймаутом; тест на идемпотентность teardown.
- **Named pipe**: сервер+клиент на уникальном имени (тестовый pipe), JSON-lines фрейминг, лимит 1 МиБ, ACL-дескриптор
  (проверка, что создаётся; интеграционно — подключение UI-клиента), обработка обрыва/мусора.
- **NetGuard**: парсинг/формирование снапшота (маршрут/DNS/timestamps/службы/hosts-хэш) на фикстурах; логика
  «удалять только созданное нами» (снапшот до/после), идемпотентность restore; реальные `netsh`/`sc` — только
  read-only проверки или ручной смоук (без изменения сети в `cargo test`).
- **Single instance/мьютекс**, `--console` парсинг аргументов, path-безопасность распаковки (zip-slip).

### `perehod-engines`
- **Установщик движков**: SHA-256/size проверка (good/bad hash, неверный размер), распаковка zip с
  `archive_root`, защита от `../` в zip (фикстура), `exe`-архив, идемпотентность, отсутствие LICENSE → ошибка/нота;
  для zapret — `ipset-all.txt` = `203.0.113.113/32`, `protected-exclude.txt` создан.
- **DPI адаптер**: на mock-процессе (trait `ProcessLauncher`) — команда/аргументы/cwd, готовность, kill job,
  teardown, классификация ошибок; классификация `HostMismatch`/`StartTimeout`; без запуска winws2.
- **Proxy адаптер**: mock-процесс, запись конфига с ограниченным ACL и удаление после остановки, `sing-box check`
  как опциональный шаг (если бинарь есть — `#[ignore]`/opt-in), падение → откат.
- **Telegram адаптер**: mock-процесс; генерация каталога/маркеров/config.json; предпроверки (порт занят,
  чужой процесс, нет exe); готовность (TCP-connect к тестовому listener'у); watchdog backoff; teardown
  идемпотентен; redaction `proxy.log` хвоста.

### `perehod-daemon`
- Конфиг/состояние: загрузка/сохранение, миграции, повреждённый JSON → дефолты + предупреждение, отсутствие
  секретов в файлах.
- IPC-проводка: `hello/get_state/set_mode/set_service/pick_strategy/probe_service/pause/get_diagnostics/
  export_report` на mock-движках и фиктивных часах; события подписки; end-to-end сценарий «включить DPI →
  пробы → коммит → провал → откат → Direct».
- `--console` smoke: процесс стартует, отвечает на `hello`, завершается по `stop_daemon`.

### `perehod-ui` и `perehod-ctl`
- UI: модели экранов (Статус/Сервисы/Диагностика/Настройки) без GUI — преобразование `CoreState`/событий в
  view-model, маска подписки, статусы трея; IPC-клиент на тестовом pipe (запрос/ответ/события/таймаут).
- `ctl`: парсинг аргументов и форматирование вывода (`status`, `probe`, `report`), ошибки подключения.

## 3. Интеграция и ручные проверки

Автоматизируемо локально (CI/машина разработчика):
- Все `scripts/check.ps1`, юнит- и интеграционные тесты на mock-движках, фикстурах и временных каталогах.
- `scripts\install.ps1`/`uninstall.ps1` — только с явного разрешения владельца (создают службу/каталоги
  ProgramData); проверка dry-run частей (построение путей/ACL) — в тестах.
- Если в CI/на машине есть `sing-box.exe` — опциональный прогон `sing-box check` на сгенерированном конфиге
  (`#[ignore]`/скрипт, не часть обязательного гейта).

Только владелец / ручной смоук (админ-права, реальная сеть, секреты) — оформляется в `docs/manual-smoke.md`
(создаётся в T1.8) и выполняется с согласия владельца:
1. Установка движка zapret 2.0.0 (скачивание, SHA-256), запуск DPI из службы, проверка WinDivert/teardown,
   timestamps/hosts, отсутствие чужих служб.
2. Автоподбор на сетях Билайн/Ростелеком/ТИС Диалог: YouTube/Discord работают либо честно «DPI не помог».
3. Убийство `winws2.exe` → ≤ 2 с деградация → рестарт/Direct, интернет не пропадает > 5 с.
4. Kill службы/стоп при активном DPI → фильтры сняты, Direct OK.
5. KV: контрольные пробы зелёные при активной стратегии; красный контроль → авто-откат.
6. M2: импорт реального ключа INCY (ввод в UI, без секретов в чате), VPN-фолбэк, TUN+WinDivert, `wintun.dll`,
   Telegram (tg-ws-proxy в user-сессии, `tg://`, перезапуск службы, медиа/текст), стоп/креш sing-box → DPI/Direct,
   `proxy.log`/отчёты без секретов.
7. M3: обновление feed с плохим движком/профилем → откат; свежая установка по инструкции.

## 4. Приёмка этапов: какие проверки доказывают критерий

| Критерий приёмки (PLAN §10) | Чем доказывается |
|---|---|
| M1: `scripts/check.ps1` зелёный | Запуск гейта (вывод в отчёте) |
| M1: убийство winws2 → ≤ 2 с деградация → рестарт/Direct, интернет не пропадает > 5 с | Интеграционный тест на mock-процессе (тайминги state machine) + ручной смоук `manual-smoke.md` §1–2 с `winws2.exe` |
| M1: kill службы/стоп при активном DPI → фильтры сняты, Direct OK | Юнит-тесты NetGuard (снапшот/restore, только наше), job supervisor kill-on-close + ручной смоук |
| M1: контрольные пробы зелёные; красный контроль → авто-откат | Тесты state machine/scoring (фикстуры проб, сценарий красного контроля) + `ProbeEngine` mock |
| M1: сети Билайн/Ростелеком/ТИС Диалог (ручная) | `manual-smoke.md` (владелец), фиксация результата в отчёте |
| M1: никаких ручных `.bat` | Проверка кода/ревью: нет `.bat`/`cmd`, компилятор argv в `core`; тест golden argv |
| M1/M4: автоподбор по seed-профилям (ipset off), 2 прогона с ранним выходом, `best_strategy` первым, история по сети | Тесты `pick_strategy`/scoring/истории/cancel/прогресса (fixtures) + golden argv (нет `--ipset`) |
| M1: секреты не в логах/отчётах | Автотесты redaction/export_report с фиктивными секретами |
| M2: VPN-фолбэк поднимает цель, недоступную через DPI | Golden-тесты генератора конфига, `sing-box check`, mock-адаптер; ручной смоук с реальной подпиской |
| M2: гибрид не ломает контрольные пробы | Тесты правил `route` (protected/DPI-цели → direct) + ручной смоук |
| M2: стоп/креш sing-box возвращает DPI/Direct | Интеграционный тест на mock + ручной смоук |
| M2: ссылка Telegram открывает Telegram и переживает перезапуск службы | Тесты формул/конфига/teardown + ручной смоук `manual-smoke.md` |
| M2: секретов нет в логах/отчётах (подписка, Telegram) | Автотесты redaction (URL, crypt1, tg secret, uuid/пароль/private_key), проверка zip-отчёта |
| M3: обновление с плохим движком/профилем откатывается | Тесты верификатора подписи Ed25519/A-B слотов/отката (фикстуры) + ручной смоук |
| M3: свежая установка по инструкции работает | `manual-smoke.md` (чистая машина/ВМ) |
| M3: «всё заблокированное» покрывается списком с контрольными пробами | Тесты каталога/списков + ручная проверка на сетях |

## 5. Фикстуры и организация

- `crates/core/tests/fixtures/`: `subscriptions/*.txt|json` (фиктивные, токены вымышленные), `profiles/*.json`
  (копии seed для golden), `probes/*.json`, `logs_tg/*.log` (без реальных секретов — фиктивные hex).
- `assets/seed/profiles/*.json` — источник golden argv (тесты читают их из репозитория).
- Pinned-векторы (`crypt1`, fingerprint, blob-имена) — константы в тестах / `tests/vectors.rs`.
- Временные файлы — `std::env::temp_dir()`/`tempfile` (добавить `tempfile` в dev-dependencies при необходимости,
  согласование Директора на новую зависимость).
- Никаких бинарей движков в репозитории и тестах; интеграционные смоуки с реальными движками — только вручную
  (`manual-smoke.md`) или opt-in скриптом вне гейта.
