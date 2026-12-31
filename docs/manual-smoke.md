# Perehod — ручные проверки (smoke) для владельца

Документ для проверок, которые нельзя автоматизировать в `cargo test`: реальные
движки (winws2, sing-box, tg-ws-proxy), права администратора, WinDivert/TUN,
реальные сети (Билайн, Ростелеком, ТИС Диалог), ключ INCY и Telegram Desktop.

**Правила безопасности**
- Не запускайте проверки на рабочей машине в момент важных звонков/созвонов:
  WinDivert перехватывает трафик, а античиты/банки могут реагировать на смену сети.
- Все команды с правами администратора — только из PowerShell, запущенного
  «от имени администратора», и только по вашей команде.
- Секреты (ключ INCY, ссылка `tg://`, `secret`, HWID) не копируйте в чат, git,
  отчёты и логи. Для проверки достаточно фраз «импорт прошёл, серверов N».
- После каждой проверки убеждайтесь, что интернет работает напрямую (Direct):
  `perehod.exe ctl status`, `sc query WinDivert`, `netsh interface tcp show global`.

Обозначения: **[M1]** — доступно после сборки M1; **[M2]** — после M2; **[M3]** — после M3;
**[M4]** — после доводки M4 (живая сеть владельца, быстрый подбор, новый UI, Telegram через DPI/CF-прокси);
**[M5]** — после 0.2.0 (единый `perehod.exe`, автозапуск в трей, темы, свои сайты, Telegram-статистика,
управление службой из UI). Все команды ниже — через единый
`C:\ProgramData\Perehod\bin\perehod.exe` (`ctl …` или сокращение без `ctl`: `perehod.exe status`).
Прежние `perehod-daemon.exe`/`perehod-ui.exe`/`perehod-ctl.exe` в поставку 0.2.0 не входят.

## 0. Сборка и установка (M1, M5)

```powershell
# из корня репозитория
cargo build --release
powershell -ExecutionPolicy Bypass -File scripts\check.ps1   # гейты: ALL CHECKS PASSED

# Проще всего: двойной клик по install.cmd (сам запросит UAC) или:
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
# уже из PowerShell администратора (без повторного UAC):
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -NoElevate
# если движки не установились — позже:
& "$env:ProgramData\Perehod\bin\perehod.exe" daemon --install-engines
```

Ожидаемо [M5]:
- `C:\ProgramData\Perehod\` содержит `bin\`, `seed\`, `engines\zapret\2.0.0\`, `logs\`, `config.json`;
- в `bin\` ровно один exe — `perehod.exe` (старых `perehod-daemon.exe`/`perehod-ui.exe`/`perehod-ctl.exe`
  нет; при обновлении поверх 0.1.0 они удаляются);
- `Get-Service perehod-daemon` → `Running`, `sc qc perehod-daemon` → `AUTO_START` и
  `BINARY_PATH_NAME : "C:\ProgramData\Perehod\bin\perehod.exe" --service`,
  `sc qfailure perehod-daemon` → действия restart;
- `& "$env:ProgramData\Perehod\bin\perehod.exe" --version` → `perehod 0.2.0 (by Lirege)`;
- `& "$env:ProgramData\Perehod\bin\perehod.exe" ctl hello` отвечает версией и «служба Windows»;
  `perehod.exe service status` → `Служба perehod-daemon: работает (Running)`;
  `perehod.exe autostart status` → включён `"C:\ProgramData\Perehod\bin\perehod.exe" --tray`;
- `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Perehod` →
  `"C:\ProgramData\Perehod\bin\perehod.exe" --tray` (отключается `-NoAutostart`);
- `perehod.exe ctl status` (или `perehod.exe status`) показывает сервисы `youtube`, `discord` и контрольные
  (`opencode`, `github`, `yandex`, `gosuslugi`, `steam`), состояние «выключено»;
- движок `zapret 2.0.0` установлен: `bin\winws2.exe`, `lua\*.lua`, `lists\ipset-all.txt`
  содержит `203.0.113.113/32` (не пустой!), `lists\protected-exclude.txt` создан,
  `lists\list-general-user.txt` содержит `co.uk` (для CF-прокси Telegram-моста);
- в `logs\daemon.log` нет секретов, запуск без ошибок.

Проверка ACL [M4]/[M5]: `C:\ProgramData\Perehod` — данные/секреты только SYSTEM+Administrators; у обычного
пользователя есть traverse корня и чтение+выполнение `bin\perehod.exe` (можно запускать `perehod.exe` — окно,
`--tray`, `ctl` — из `C:\ProgramData\Perehod\bin\` без админа).

## 1. DPI: автоподбор и работа (M1, M4, M5)

1. Запустите `perehod.exe` (из `C:\ProgramData\Perehod\bin\`) — обычный пользователь, без админа.
   Окно «Perehod — Переход · by Lirege» (по умолчанию тёмная тема, 5 разделов: Статус, Сервисы, Telegram,
   Диагностика, Настройки), вкладка «Статус»: индикатор связи зелёный. Повторный запуск `perehod.exe` не
   создаёт второе окно, а показывает уже открытое (в том числе свёрнутое в трей); в диспетчере задач ровно
   один UI-процесс `perehod.exe`. [M5] Запуск `perehod.exe --tray` стартует скрыто в трей (окно не
   показывается, процесс один); закрытие окна крестиком сворачивает в трей; в трее иконка статуса, меню
   (Открыть, Пауза 30/60, Выкл, Выход). «Выйти из приложения»/трей-«Выход» завершают только UI — служба и
   обход продолжают работать.
2. Нажмите «Подобрать и включить» (или `perehod.exe ctl pick`). [M4] В карточке подбора видны прогресс-бар,
   текущая стратегия/проба/прогон и кнопка «Отменить подбор» (`perehod.exe ctl cancel`); `get_state.pick`
   обновляется без блокировки. Ожидаемо: при известной истории `best_strategy` пробуется первой и подбор
   занимает ~8–10 с; на новой сети перебор идёт с ранним выходом (первый провал цели сразу отбрасывает
   кандидата, контрольные пробы остаются; при первом надёжно прошедшем кандидате перебор останавливается).
   Отмена/`mode off` возвращает откат за ≤ 1–3 с и не помечает стратегию «плохой». [M5] Возврат режима
   «Авто»/«Только DPI» после «Выкл» сам запускает лучшую стратегию из истории или подбор (если она не
   активна). В `perehod.exe ctl status` активные сервисы `youtube`/`discord` показывают `DPI (<стратегия>)`.
3. Проверьте `winws2.exe` в диспетчере задач (от администратора) — один процесс,
   дочерний к процессу службы `perehod.exe --service` (job object). Служба `zapret` НЕ создаётся.
4. Проверьте YouTube (видео реально играет) и Discord (gateway/голосовой канал —
   профиль Discord Voice). Контрольные сервисы (OpenCode, GitHub, Яндекс, Госуслуги,
   Steam) открываются как обычно. [M4] Проба `youtube_video` реально скачивает 2 МиБ через InnerTube
   (ANDROID_VR) + Range; в «Диагностике» должны быть `youtube/video` со скоростью (Мбит/с), `discord/gateway`,
   `discord/cdn`, `discord/voice` — `ok`, а контрольные — `ok`. `Unknown` у видео означает смену API YouTube,
   а не сбой сети/стратегии (стратегия не штрафуется).
5. `perehod.exe ctl diag` — последние пробы (OK/FAIL с классами), статус движка,
   сводка NetGuard (timestamps/WinDivert-службы).

Критерии приёмки M1 (пункты PLAN §10):
- [ ] **Kill движка:** при активном DPI завершите `winws2.exe` (`taskkill /IM winws2.exe /F`).
  Ожидаемо: ≤ 2 с деградация (health-тик 0.5 с), затем рестарт/следующий кандидат или Direct;
  обычный интернет не пропадает дольше 5 с. Смотрите `logs\daemon.log` и `perehod.exe ctl status`.
- [ ] **Остановка службы/стоп при активном DPI:** `perehod.exe ctl mode off` (или «Остановить обход» в UI
  с подтверждением), затем `Stop-Service perehod-daemon`. Ожидаемо: `winws2.exe` завершён, `sc query WinDivert`
  не показывает работающую службу (или она была до нас и мы её не трогали), `perehod.exe ctl status`
  после старта службы — «выключено», интернет напрямую работает.
- [ ] **Служба убита аварийно:** при активном DPI завершите процесс службы
  (`(Get-CimInstance Win32_Service -Filter "Name='perehod-daemon'").ProcessId` → `Stop-Process -Id <PID> -Force`,
  не путать с UI-процессом `perehod.exe`). Job object должен завершить `winws2.exe` (kill-on-close). Проверьте
  `tasklist /FI "IMAGENAME eq winws2.exe"`, `sc query WinDivert`, `netsh interface tcp show global`
  (`timestamps` не должен остаться включённым, если до нас был выключен). Запустите службу снова —
  NetGuard должен восстановить чистоту, Direct работает.
- [ ] **Красный контроль:** временно заблокируйте один контрольный домен (например,
  `opencode.ai` через `C:\Windows\System32\drivers\etc\hosts` → `127.0.0.1 opencode.ai`,
  потом верните файл!). При активном DPI или подборе проба контроля должна упасть →
  авто-откат в Direct (или SafeMode, если Direct тоже плох), событие в UI/логе.
  После восстановления hosts — всё снова работает.
- [ ] **Сети Билайн / Ростелеком / ТИС Диалог:** на каждой сети запустите
  «Подобрать и включить»; YouTube и Discord работают через DPI **или** в отчёте честно
  фиксируется «DPI не помог» + Direct/фолбэк. Запишите выбранную стратегию и результат
  (без секретов).
- [ ] **Никаких .bat:** убедитесь, что в `C:\ProgramData\Perehod` и в репозитории нет
  `.bat`, которые нужно запускать вручную; `perehod.exe ctl report` собирает отчёт.

## 2. Работа с сетью и паузами (M1)

- **Пауза:** трей → «Пауза 30 мин» (или `perehod.exe ctl pause 30`). `perehod.exe ctl status`
  → «пауза до ...»; `health` не дёргает пробы; по истечении (или `perehod.exe ctl resume`) —
  перевалидация.
- **Смена сети:** переключитесь на другую Wi-Fi/точку доступа. В логе — событие смены
  отпечатка сети, активный DPI остановлен, Direct работает; в `state.json` — история по
  новому отпечатку.
- **Отчёт:** `perehod.exe ctl report` → путь к zip в `C:\ProgramData\Perehod\reports\`.
  Распакуйте: нет `secrets\*`, нет `config.json`/`proxy.log` tg-ws-proxy, нет ключей/uuid/паролей;
  хвост `daemon.log` очищен (redaction).

## 3. VPN-фолбэк и подписка INCY (M2)

1. Получите у провайдера ссылку подписки (обычный `https://…` или `incy://crypt1/…`).
   Не присылайте её в чат. В UI «Настройки» → «Подписка» (или
   `perehod.exe ctl proxy import --file C:\path\key.txt`, где в файле только ключ/URL).
2. Ожидаемо: импорт без ошибок, в UI маска `https://host/••••` или `incy://crypt1/••••`,
   число серверов и `skipped` (если есть неподдерживаемые транспорты — например `xhttp`).
   В `secrets\subscriptions.bin` — DPAPI-блоб (не читаемый напрямую), в логах — ни URL,
   ни `crypt1`-payload, ни uuid/паролей (проверьте `logs\daemon.log` поиском).
3. Проверьте `perehod.exe ctl proxy refresh` — обновление вручную; при ошибке сети прежний
   список серверов не теряется. [M5] Удаление подписки в UI — с подтверждением.
4. VPN-фолбэк: сервис, недоступный через DPI (или при `route=vpn` у сервиса), переводится
   в `Proxy`; `sing-box.exe` запущен из `engines\sing-box\1.14.11\`; `sing-box check`
   проходит; TUN-адаптер `perehod-tun` виден (`Get-NetAdapter`), `wintun.dll` лежит рядом
   с `sing-box.exe`.
5. Гибрид: DPI-цели идут через winws2, proxy-цели — через sing-box; контрольные пробы
   (OpenCode/GitHub/Яндекс/Госуслуги/Steam) зелёные.
6. Стоп/креш `sing-box.exe` (`taskkill /IM sing-box.exe /F`) → откат в DPI/Direct,
   интернет не пропадает.
7. Секреты: `perehod.exe ctl report` → в zip нет ключа/подписки/uuid/паролей/`tg://`-ссылки.

Если в подписке только полные Xray-конфиги/AmneziaWG — ожидаемо `skipped` с причиной;
запасной путь — попросить у провайдера стандартную подписку со share-ссылками или
использовать INCY отдельно, Perehod остаётся в DPI/Direct.

## 4. Telegram-мост (M2, M4, M5)

1. Убедитесь, что `engines\tg-ws-proxy\1.12.0\TgWsProxy_windows.exe` установлен
   (`perehod.exe daemon --install-engines --only tg-ws-proxy`), SHA-256 совпал. [M4] Также включите
   DPI-обход (кнопка «Подобрать и включить») и проверьте, что в `engines\zapret\2.0.0\lists\list-general-user.txt`
   есть `co.uk`: Telegram-мост ходит через CF-прокси `*.co.uk`, и без обхода ТСПУ рвёт TLS. На сетях с
   блокировкой Telegram по IP без рабочего DPI может понадобиться VPN-подписка.
2. [M5] Проверьте дефолты: `config.telegram.enabled=true`, в `%ProgramData%\Perehod\config.json` →
   `telegram.enabled: true`; в `%LocalAppData%\Perehod\tg-ws-proxy\TgWsProxy_data\config.json` движка →
   `pool_size: 0` (прямой WS-пул отключён — на сетях с блокировкой Telegram по IP он только шумит
   `WS pool refill failed`; CF-фолбэк остаётся), `no_secure: false`, `cfproxy: true`, `h2: true`,
   `check_updates: false`, маркеры `.first_run_done_mtproto`/`.ipv6_warned` на месте. Значение `secret`
   (32 hex) не копируйте в чат/отчёт.
3. [M5] Служба сама запускает мост после старта; если сессия пользователя ещё недоступна
   (`SessionUnavailable`), запуск повторяется с backoff 5/15/30/60 с (без спама ошибок в логе). Ручной
   «Подключить»/`perehod.exe ctl telegram connect` сбрасывает расписание. Ожидаемо:
   `perehod.exe ctl telegram status` → `Running`, порт 1443 слушается
   (`netstat -ano | findstr 1443`), процесс `TgWsProxy_windows.exe` работает в вашей пользовательской сессии
   (не в session 0), диалогов первого запуска нет.
4. В UI «Telegram» до подключения клиента — жёлтый индикатор «Мост работает · Telegram ещё не подключался —
   нажмите „Открыть в Telegram“ или скопируйте ссылку». Нажмите «Показать ссылку» (ссылка появляется только
   после этой кнопки; в логи не пишется) → «Скопировать ссылку» (в буфере `tg://proxy?...`, тост) или
   «Открыть в Telegram» (проверяются обработчик `tg://` и наличие `Telegram.exe`; при битом обработчике —
   понятный тост с подсказкой, а не молчаливый «успех»). Подтвердите прокси в Telegram Desktop.
   Запасной путь: отправить скопированную ссылку себе в «Избранное» и нажать на неё в Telegram; либо
   вручную: Telegram → Настройки → Продвинутые настройки → Тип подключения → Прокси → MTProto,
   сервер `127.0.0.1`, порт `1443`, secret — из ссылки (не пересылать посторонним и не писать в отчёт).
5. Отправьте/примите текст и медиа (фото/файл). Проверьте `proxy.log` (секреты не копировать): должны
   появиться строки `stats: total=N active=… cf=… up=… down=…` с ростом `total`, `cf>0` (или `ws>0`),
   `up/down>0`, `bad=0`. В UI — зелёный индикатор «Telegram подключён · активных соединений: N · через
   Cloudflare: M» и строка статистики (всего/активно/CF/пул/H2/ошибок/↑↓). Если `bad` растёт — в Telegram
   сохранён старый прокси/секрет: удалите его и откройте новую ссылку. Если на аккаунте без Premium не идут
   медиа — оставьте в «DC → IP» только `4:149.154.167.220` (или очистите поле) в настройках tg-ws-proxy
   (см. `docs/research/tg-ws-proxy.md`). Звонки Telegram мост не поддерживает.
6. Остановите/перезапустите службу `perehod-daemon` (`Stop-Service` → `Start-Service` или кнопки
   «Перезапустить службу…»/«Остановить службу…»/«Запустить службу…» в UI): ссылка `tg://` должна остаться
   той же (постоянный `secret`), мост перезапускается, Telegram переподключается; [M4] при остановке службы
   мост отключается (`shutdown()`), а при старте осиротевшие процессы `TgWsProxy_windows.exe` из нашего
   каталога добиваются; после `perehod.exe ctl telegram disconnect` процессов `TgWsProxy_windows.exe` 0,
   порт 1443 свободен (раньше родитель PyInstaller оставался и держал порт).
7. Аварийный случай: завершите `TgWsProxy_windows.exe` при работающем мосте → watchdog
   перезапускает (backoff), статус в UI; после нескольких неудач — `Failed`, интернет/DPI
   не затронуты (fail-open). Занятый порт 1443 → `Failed` с понятной причиной; после освобождения порта
   «Подключить» работает.
8. Секреты: в `logs\daemon.log`, `report*.zip` нет `secret`, `dd<hex>`, `tg://proxy?...`.
   Файлы `TgWsProxy_data\config.json` и `proxy.log` содержат секрет — в отчёт не попадают; `daemon` читает
   только хвост `proxy.log` ≤ 64 КиБ и извлекает только числа `stats:` (`client_stats`/`client_seen`).

## 5. Покрытие, обновления, установка для друзей (M3)

- **Списки:** подключите общие списки (Flowseal, Re:filter, geosite) → проверьте сайты
  из списка и контрольные; `ipset` остаётся выключенным; неожиданные поломки — красный
  контроль → откат.
- **QUIC [M5]:** в «Настройках» радио «Fake QUIC (подмена)» / «Блокировать UDP/443» рабочие: меняют
  `config.quic_policy`, сохраняют `config.json`, пишут в лог «политика QUIC: …» и при активной стратегии
  перезапускают её (в argv `winws2.exe` для UDP/443 — `--payload=quic_initial --lua-desync=drop`); YouTube
  играет в обоих режимах; при блокировке UDP/443 браузер переходит на TCP.
- **Античиты:** запустите процесс из списка (например, `vgc`/FACEIT) → автопауза DPI,
  уведомление в UI; после завершения — возврат.
- **Обновления feed:** `perehod.exe ctl updates check/apply`; подмена манифеста/хэша/подписи
  должна отклоняться; плохой движок/профиль → авто-откат на предыдущий слот (A/B).
- **Чистая установка:** на чистой машине/ВМ повторите `scripts\install.ps1` по инструкции
  → служба, UI, DPI, подписка, Telegram; `scripts\uninstall.ps1 -RemoveData` (и `-RemoveLocalData`)
  удаляет всё.

## 6. Доводка M4 (живая проверка владельца; историческая запись 0.1.0)

Проверено Директором на машине владельца (Windows 11, DPI-сеть с блокировкой YouTube/Discord/Telegram).
В 0.1.0 бинари назывались `perehod-ctl.exe`/`perehod-ui.exe`; в 0.2.0 те же команды — через
`perehod.exe ctl …` и `perehod.exe`:
- `perehod.exe ctl pick` после миграции истории: **8.4–8.5 с**, выбрана `general-simple-fake` (score 0.933);
  в логе `NetGuard: снапшот снят` до старта `winws2`; миграция истории отработала (notice в логе).
- Через активный DPI: YouTube 200, Discord gateway 200, CDN достижим (403), контрольные (GitHub/Яндекс/
  OpenCode/Госуслуги/Steam) 200; проба `youtube/video` Ok ~460 мс, 25–36 Мбит/с; `discord/*` Ok.
- `perehod.exe ctl cancel` во время подбора: `cancelled`, откат к прежней `general-simple-fake` за ~1 с, статус
  «Подбор: отменён — откат», `winws2` жив; `mode off`: `winws2` завершён, YouTube/Discord напрямую таймаут,
  контрольные 200 (fail-open); `mode auto` + `pick` вернули DPI за ~9 с.
- Telegram: мост из службы в сессии пользователя (SessionId 1), порт 1443 LISTENING, `telegram status/link/
  disconnect/connect` работают; `connect/status/link` — ссылка `tg://proxy?...` стабильна (постоянный secret);
  CF-прокси `kws2.pclead.co.uk` через DPI отвечает TLS/WS (`101 Switching Protocols` на `/apiws`).
- UI: ровно один процесс UI (`perehod.exe`, в 0.1.0 — `perehod-ui.exe`), второй запуск выходит за ~80 мс;
  тёмная тема, заголовок «Perehod — Переход · by Lirege», 5 экранов; прогресс подбора/кнопка «Отменить
  подбор» (см. скриншоты в `%LOCALAPPDATA%\Temp\perehod-diag\ui3_*.png` / `ui4_*.png` на машине владельца).

Осталось проверить владельцу (не блокирует):
1. Открыть YouTube-видео и Discord (текст + голос) в браузере/клиенте при активном DPI.
2. Telegram Desktop: «Показать ссылку» → «Открыть в Telegram» → подтвердить прокси → отправить текст/медиа
   (в M5 проверено на portable Telegram 7.5.4: подключение и трафик через CF есть; отправку/приём
   текста и фото владельцу стоит подтвердить в своём Telegram).
3. При наличии ключа INCY — вставить в «Настройки → Подписка» (не в чат!) и проверить VPN-фолбэк/TUN и
   CIDR Telegram.
4. По возможности — на другой сети/мобильной точке (Билайн/Ростелеком/ТИС Диалог): «Подобрать и включить»,
   `perehod.exe ctl report` и результат (стратегия/время/работает ли YouTube/Discord).

## 7. M5 (0.2.0): один exe, автозапуск, темы, свои сайты, Telegram, служба

Живой прогон M5 и найденные/исправленные баги — `docs/qa/M5-REPORT.md`, `docs/qa/M5-BUGS.md`.
Проверено на установленной 0.2.0 (Windows 11, масштаб 125%, сеть владельца):
- `bin\` и архив — только `perehod.exe`; `sc qc perehod-daemon` →
  `"C:\ProgramData\Perehod\bin\perehod.exe" --service`; `perehod.exe --version`,
  `perehod.exe service status`, `perehod.exe autostart status`, `perehod.exe ctl hello`,
  сокращение `perehod.exe status --json`;
- `--tray`: скрытый старт, повторный `perehod.exe` показывает окно (UI-процесс 1);
- темы Тёмная/Светлая/Системная: живое переключение, `%LocalAppData%\Perehod\ui-settings.json`,
  светлый заголовок окна в светлой теме;
- автозапуск-тумблер в «Настройках»: выкл/вкл меняет `HKCU Run\Perehod`, тосты;
- QUIC-радио: `config.json.quic_policy`, лог, пере-применение стратегии, argv winws2;
- «Мои сайты и приложения»: `Patreon` (`patreon.com`) — запись в `custom-sites.json`, блок в
  `list-general-user.txt` (`# >>> Perehod custom domains` … `# <<< Perehod custom domains`) с сохранением
  `co.uk`; `curl https://patreon.com/` до — TLS reset, после — HTTP 403 Cloudflare; «Проверить» →
  «Успех · 412 мс»; тумблер выкл/вкл; удаление с подтверждением;
- Telegram: `pool_size: 0`, автозапуск моста, portable Telegram Desktop 7.5.4 по ссылке, `stats:` в
  `proxy.log` с `cf>0` и `up/down>0`, зелёный индикатор в UI, «Скопировать ссылку», «Открыть в Telegram»;
- служба: «Перезапустить/Остановить/Запустить службу…» через UAC, UI переподключается сам;
- «Остановить обход» с подтверждением: `mode=off core_state=off`, YouTube напрямую таймаут, Reddit 200;
  возврат «Авто» — `general-simple-fake` за ~6.3 с, YouTube 200;
- «Диагностика»: «Обновить» (движки + PID + пробы), «Собрать отчёт» (zip из 4 файлов, без секретов);
- тосты в правом верхнем углу, ×/«Очистить», автоскрытие, стопка до 3.

Осталось проверить владельцу (в M5 вживую не проверялось — см. `M5-BUGS.md` §2.2):
1. Реальная перезагрузка ПК: служба `Running`, DPI поднимается по best из истории ≤ 15–20 с, Telegram-мост
   `Running` после входа пользователя (retry при `SessionUnavailable`), `perehod.exe` в трее 1 процесс,
   окно не открывается само; открыть окно из трея кликом/меню.
2. Клики по иконке/меню трея (Открыть, Пауза 30/60, «Снять паузу», «Остановить обход», «Выход») и
   «Выйти из приложения» — завершается только UI, служба/обход работают.
3. Реальный отказ/отмена UAC в кнопках службы; запуск `ctl`/UI/`--tray` из-под обычного пользователя.
4. Удаление: `uninstall.cmd` (служба/процессы/Run/`bin\perehod.exe` удалены, данные сохранены) и
   `uninstall.ps1 -RemoveData -RemoveLocalData -Force`; чистая установка из zip (`install.cmd`).
5. VPN-фолбэк по ключу INCY (TUN, маршрут VPN в UI, CIDR Telegram), медиа Telegram на аккаунте без Premium
   (`DC → IP` = `4:149.154.167.220`), отправка текста/фото в реальном Telegram.
6. Смена темы Windows при «Системной» в реальном времени; ресайз окна < 900 pt (сайдбар-иконки) и
   масштабы 100%/150%; экранный диктор/UIA.
7. Другая сеть/мобильная точка (Билайн/Ростелеком/ТИС Диалог); при блокировке по IP (например,
   `instagram.com`, `rutracker.org` на сети владельца) — VPN-подписка, DPI по имени сайта не поможет.
8. `perehod.exe ctl telegram disconnect/connect`, kill `TgWsProxy_windows.exe` (watchdog), занятый порт 1443,
   kill `winws2.exe` при активном DPI.

## 8. Что приложить к отчёту о ручной проверке

- Версии: `perehod.exe --version`, `perehod.exe daemon --version`, `perehod.exe ctl --version` (или
  `perehod.exe --version`), вывод `perehod.exe ctl hello`.
- `perehod.exe service status`, `perehod.exe autostart status`, `perehod.exe ctl status` и
  `perehod.exe ctl diag` (текст, без секретов).
- Итог `perehod.exe ctl report` (zip приложить, предварительно убедившись в отсутствии секретов).
- Для каждой сети/пункта: дата, ISP, результат (OK/FAIL/«DPI не помог»), выбранная
  стратегия, время реакции на kill/стоп.
- Никаких ключей, ссылок подписки, `tg://`-ссылок, HWID и токенов.

## 7.1. M5.1 (0.2.1): устойчивость автоподбора YouTube/Discord (29.12.2026)

Проверено на установленной 0.2.1 (`dist\perehod-0.2.1-win64.zip`, Windows 11, сеть владельца с блокировкой
YouTube/Discord/Telegram):

1. `perehod.exe --version` → `perehod 0.2.1 (by Lirege)`; в `daemon.log` при старте службы —
   `seed: сервисов 19, профилей 9`.
2. Полный подбор (`perehod.exe ctl pick` или кнопка «Подобрать и включить»): выбирается `general-mixed`
   (score ~0.92–0.93); `ctl probe youtube|discord|twitch` → `OK` (включая `youtube video` ~35 Мбит/с,
   `discord gateway/cdn/voice`), `curl` YouTube — 200, `https://discord.com/api/v9/gateway` — 200,
   `https://cdn.discordapp.com/` — 403 (TLS прошёл, ожидаемо).
3. Симуляция «отравленной» истории: остановить службу, в `C:\ProgramData\Perehod\state.json` прописать всем
   9 профилям `bad_strategies` для youtube/discord/twitch и `best_strategy: null`, запустить службу. Ожидаемо:
   в логе `авто-старт: лучшей стратегии в истории нет — запускаю полный подбор`, затем
   `не осталось доступных кандидатов — bad_strategies целей сброшены`, перебор кандидатов и выбор
   `general-mixed` (~38 с); после этого `ctl status` → `DPI (general-mixed)` у youtube/discord/twitch.
4. Повторный запуск службы с `best_strategy=general-mixed` в истории: авто-применение только этого кандидата
   (~10 с), без полного перебора.
5. Если `best_strategy` перестала проходить (устарела/сменилась сеть) — после провала автоматически
   запускается полный подбор; при недоступном интернете контрольные пробы прерывают подбор без штрафов истории.
## 9. M6.0 (0.3.0): диагностика, сетевые профили, Health 2.0, feed v2

Установить 0.3.0 из `dist\perehod-0.3.0-win64.zip` (UI закрыть, служба перезапускается установщиком).
Проверять из обычного PowerShell (`C:\ProgramData\Perehod\bin\perehod.exe`), секреты в отчёт не писать.

1. **Диагностика `diagnose`:** `perehod.exe ctl diagnose youtube --json` (и `perehod.exe diagnose discord`,
   `perehod.exe ctl diagnose https://example.com/`). Ожидаемо: шаги L0–L8, вердикт `ok_direct`/`ok_via_dpi`
   и т.п., общее время ≤ 15 с, в `timings` — dns/connect/tls/ttfb/total; при выключенном DPI на YouTube —
   `sni_timeout`/`sni_reset` с рекомендацией «включить обход». Проверить `probes` в `get_state`/событиях:
   у http-проб появились `timings`. Секретов/URL с query в отчёте нет.
2. **Сетевые профили:** `ctl netdiag` (если доступно) или IPC `network_profiles` — профиль текущей сети с
   `label`, `kind`, `ssid`, `bssid_hash` (не открытый MAC), `gateway_oui`, `subnet`, `dns_v4/v6`, `mtu`,
   `capabilities`. После правки сети/переподключения Wi‑Fi (или переключения Wi‑Fi↔Ethernet): новый профиль
   появляется ≤ 5 с, в `daemon.log` — смена сети, `pick_cancel` при активном подборе, авто-применение
   `best_strategy` нового профиля или полный подбор. `network_rename_profile` (или будущая UI) переименовывает
   профиль и сохраняется после перезапуска службы. Битый `network-profiles.json` (остановить службу, испортить
   JSON, запустить) → файл пересоздаётся, в логе warning + toast, служба работает. Старый `state.json` с
   `network.fingerprint = gw-oui:…` и `history.best_strategy` мигрирует в профиль (best/bad сохранены).
3. **Health 2.0 (канарейка/standby):** в `daemon.log` каждые ~15 с (после стабильности 30/60 с) — канарейка
   `tcp_connect` по активным целям + контроль (без `youtube_video`); `get_state.health.canary_interval_ms`
   = 15000/30000/60000, `last_canary_at` обновляется. Через ≥ 60 с стабильности — `health.standby` заполнен
   (id проверенного кандидата), активная стратегия и history не изменились.
4. **Быстрое восстановление:** `Stop-Process -Name winws2 -Force` при активном DPI. Ожидаемо: ≤ 1 с тик
   замечает потерю движка, восстановление ≤ 10 с (переключение на standby или перезапуск активной/полный
   подбор), `health.recovery_time_ms ≤ 10000`, запись в `incidents\`. Повторный kill в течение 60 с → Direct +
   инцидент `engine_lost/direct`, затем автоподбор по backoff (300→600→1200 с). Все пробы после
   восстановления — OK.
5. **Нет интернета без штрафа:** временно отключить WAN/выключить Wi‑Fi на 1–2 мин (или отключить роутер).
   Ожидаемо: после 2 провалов канарейки и Direct-контроля `health.no_internet = true`, runtime Direct,
   `bad_strategies` не пополняются, инцидент `no_internet`; вернуть сеть → стратегия восстанавливается или
   подбирается, `no_internet = false`, инцидент `recovery/restored`.
6. **«Чёрный ящик»:** `%ProgramData%\Perehod\incidents\` — файлы `incident-*.json` (≤ 20, ≤ 64 КиБ), в
   `log_tail` нет секретов/`tg://proxy?secret=`/`token=`; `ctl report` → `diagnostics.json.incidents` содержит
   сводки без хвоста лога.
7. **Feed v2:** `perehod.exe daemon --help` (или help `perehod.exe --help`) содержит `--feed-keygen`,
   `--sign-feed`, `--apply-profile-pack`, `--rollback-profile-pack`; приватный seed владельца лежит в
   `%LOCALAPPDATA%\Perehod\keys\feed-ed25519.seed` (ACL только владелец), в репо/логах его нет; публичный ключ
   в `FEED_PUBLIC_KEY_HEX` не совпадает с демо-ключом (`ea4a6c…`). `--feed-keygen` на существующий файл без
   `--force` отказывает; `--sign-feed` подписывает payload и самопроверяет подпись. В `daemon.log` при старте —
   `seed: сервисов 19, профилей 9` (без активного пака).
## 10. M6.1 (0.4.0): Оптимизация, новая Главная, сценарии, онбординг

Установить 0.4.0 из `dist\perehod-0.4.0-win64.zip` (UI закрыть). Секреты в отчёт не писать.

1. **Новая Главная:** hero-карточка «Защита включена» → клик выключает (mode off, один клик, без подтверждения) →
   «Защита выключена · интернет идёт напрямую» → клик включает (auto/подбор). Honesty-строка на месте. Метрики
   последнего замера (Ping/Скорость/Оценка) и «Проверить связь» (quick-замер с прогрессом и тостом).
2. **Сценарии:** чипы Авто/Игры/Стриминг/Telegram/Работа + «Напрямую»; клик → окно предпросмотра (включаемые/
   выключаемые сервисы, режим, Telegram, QUIC, «Ваши сайты, подписка и секреты не изменятся») → «Применить» →
   тост, `ctl scenario list` показывает новый `current`; «Напрямую» → режим off, DPI/Telegram остановлены, кнопка
   «Вернуть «…»» возвращает прошлый сценарий; `config.json` содержит `scenario`/`previous_scenario`.
3. **Чипы сервисов/«Проверка сайтов»:** клик по чипу → карточка с «Проверить» / «Почему не работает?» / «Настроить»;
   секция «Проверка сайтов» (на Главной и в Диагностике) → «Проверить все» → статусы/задержки/давность для
   YouTube/Discord/Twitch/Telegram/своих сайтов.
4. **Компакт 360×132:** кнопка в шапке/трей «Компактный вид» → окно 360×132 поверх окон (статус, оценка/пинг,
   спарклайн, тумблер, «Развернуть»); «Развернуть» возвращает прежний размер. Проверить на 100%/125%.
5. **Онбординг:** удалить/переименовать `%LocalAppData%\Perehod\ui-settings.json` и запустить UI — мастер
   показывается один раз: знакомство → проверка сети (diagnose youtube/discord/telegram/instagram, вердикты) →
   выбор сценария → что будет включено (предупреждение про IP-блок Instagram/Facebook) → «Включить защиту» →
   прогресс/итог → Telegram. «Пропустить» больше не показывает; «Мастер настройки» в Настройках открывает заново.
   Старый `ui-settings.json` schema 1 → тема сохраняется, мастер не навязывается.
6. **Настройки:** акценты Бирюзовый/Фиолетовый/Синий/Янтарный (применяются сразу, сохраняются в schema 2);
   «Экспорт для телефона…» → предупреждение о секретах → файл `%USERPROFILE%\Documents\perehod-mobile.json` →
   импорт в `sing-box for Android`/`sing-box MT` (iOS) как локальный профиль.
7. **Вкладка «Оптимизация»:** «Быстрая проверка» (≤25 с) / «Измерить всё» (≤60 с) с прогрессом; пинг-таблица со
   спарклайнами, «Монитор 60 с» (+«Стоп»), «Добавить цель» → «Проверить снова»; «Трассировка»; «Проверить скорость»
   (модалка трафика) → down/up/bufferbloat grade; «Проверить DNS» (таблица, mismatch/подмена — «подмена?» только
   при bogus IP); «Улучшить стратегию»; рекомендации (Low — 1 клик, Medium/High — модалка «Понимаю риск»),
   «Проверяем эффект…» → «Оставить»/«Вернуть как было (MM:SS)»; история A/B → «Сравнить»; «Отчёт».
8. **CLI:** `ctl measure quick|full`, `ctl optimize measure --quick|--full`, `ctl ping <host> [--port] [--count]`,
   `ctl dns bench`, `ctl scenario list|preview|apply`, `ctl optimize plan|apply --yes|keep|rollback|status`,
   `ctl metrics state|history|compare`, `ctl report` (`last_measurements.json` в zip), `ctl mobile export`.