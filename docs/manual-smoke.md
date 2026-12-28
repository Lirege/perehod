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
  `perehod-ctl status`, `sc query WinDivert`, `netsh interface tcp show global`.

Обозначения: **[M1]** — доступно после сборки M1; **[M2]** — после M2; **[M3]** — после M3;
**[M4]** — после доводки M4 (живая сеть владельца, быстрый подбор, новый UI, Telegram через DPI/CF-прокси).

## 0. Сборка и установка (M1)

```powershell
# из корня репозитория
cargo build --release
powershell -ExecutionPolicy Bypass -File scripts\check.ps1   # гейты: ALL CHECKS PASSED

# Проще всего: двойной клик по install.cmd (сам запросит UAC) или:
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
# уже из PowerShell администратора (без повторного UAC):
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -NoElevate
# если движки не установились — позже:
& "$env:ProgramData\Perehod\bin\perehod-daemon.exe" --install-engines
```

Ожидаемо:
- `C:\ProgramData\Perehod\` содержит `bin\`, `seed\`, `engines\zapret\2.0.0\`, `logs\`, `config.json`;
- `Get-Service perehod-daemon` → `Running`, `sc qc perehod-daemon` → `AUTO_START`,
  `sc qfailure perehod-daemon` → действия restart;
- `& "$env:ProgramData\Perehod\bin\perehod-ctl.exe" hello` отвечает версией и «служба Windows»;
- `perehod-ctl status` показывает сервисы `youtube`, `discord` и контрольные
  (`opencode`, `github`, `yandex`, `gosuslugi`, `steam`), состояние «выключено»;
- движок `zapret 2.0.0` установлен: `bin\winws2.exe`, `lua\*.lua`, `lists\ipset-all.txt`
  содержит `203.0.113.113/32` (не пустой!), `lists\protected-exclude.txt` создан,
  `lists\list-general-user.txt` содержит `co.uk` (для CF-прокси Telegram-моста);
- в `logs\daemon.log` нет секретов, запуск без ошибок.

Проверка ACL [M4]: `C:\ProgramData\Perehod` — данные/секреты только SYSTEM+Administrators; у обычного
пользователя есть traverse корня и чтение+выполнение `bin\*.exe` (можно запускать `perehod-ui.exe` и
`perehod-ctl.exe` из `C:\ProgramData\Perehod\bin\` без админа).

## 1. DPI: автоподбор и работа (M1)

1. Запустите `perehod-ui.exe` (из `C:\ProgramData\Perehod\bin\`) — обычный пользователь, без админа.
   Окно «Perehod — Переход · by Lirege» (тёмная тема, 5 разделов: Статус, Сервисы, Telegram, Диагностика,
   Настройки), вкладка «Статус»: индикатор связи зелёный. Повторный запуск `perehod-ui.exe` не создаёт второе
   окно, а показывает уже открытое (в том числе свёрнутое в трей); в диспетчере задач ровно один
   `perehod-ui.exe`. Закрытие окна сворачивает в трей; в трее иконка статуса, меню (Открыть, Пауза 30/60,
   Выкл, Выход).
2. Нажмите «Подобрать и включить» (или `perehod-ctl pick`). [M4] В карточке подбора видны прогресс-бар,
   текущая стратегия/проба/прогон и кнопка «Отменить подбор» (`perehod-ctl cancel`); `get_state.pick` обновляется
   без блокировки. Ожидаемо: при известной истории `best_strategy` пробуется первой и подбор занимает ~8–10 с;
   на новой сети перебор идёт с ранним выходом (первый провал цели сразу отбрасывает кандидата, контрольные
   пробы остаются; при первом надёжно прошедшем кандидате перебор останавливается). Отмена/`mode off`
   возвращает откат за ≤ 1–3 с и не помечает стратегию «плохой». В `perehod-ctl status` активные сервисы
   `youtube`/`discord` показывают `DPI (<стратегия>)`.
3. Проверьте `winws2.exe` в диспетчере задач (от администратора) — один процесс,
   дочерний к `perehod-daemon.exe` (job object). Служба `zapret` НЕ создаётся.
4. Проверьте YouTube (видео реально играет) и Discord (gateway/голосовой канал —
   профиль Discord Voice). Контрольные сервисы (OpenCode, GitHub, Яндекс, Госуслуги,
   Steam) открываются как обычно. [M4] Проба `youtube_video` теперь реально скачивает 2 МиБ через InnerTube
   (ANDROID_VR) + Range; в «Диагностике» должны быть `youtube/video` со скоростью (Мбит/с), `discord/gateway`,
   `discord/cdn`, `discord/voice` — `ok`, а контрольные — `ok`. `Unknown` у видео означает смену API YouTube,
   а не сбой сети/стратегии (стратегия не штрафуется).
5. `perehod-ctl diag` — последние пробы (OK/FAIL с классами), статус движка,
   сводка NetGuard (timestamps/WinDivert-службы).

Критерии приёмки M1 (пункты PLAN §10):
- [ ] **Kill движка:** при активном DPI завершите `winws2.exe` (`taskkill /IM winws2.exe /F`).
  Ожидаемо: ≤ 2 с деградация (health-тик 0.5 с), затем рестарт/следующий кандидат или Direct;
  обычный интернет не пропадает дольше 5 с. Смотрите `logs\daemon.log` и `perehod-ctl status`.
- [ ] **Остановка службы/стоп при активном DPI:** `perehod-ctl mode off` (или «Стоп» в UI),
  затем `Stop-Service perehod-daemon`. Ожидаемо: `winws2.exe` завершён, `sc query WinDivert`
  не показывает работающую службу (или она была до нас и мы её не трогали), `perehod-ctl
  status` после старта службы — «выключено», интернет напрямую работает.
- [ ] **Служба убита аварийно:** `Stop-Process -Id (Get-Process perehod-daemon).Id -Force`
  при активном DPI. Job object должен завершить `winws2.exe` (kill-on-close). Проверьте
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
  `.bat`, которые нужно запускать вручную; `perehod-ctl report` собирает отчёт.

## 2. Работа с сетью и паузами (M1)

- **Пауза:** трей → «Пауза 30 мин» (или `perehod-ctl pause 30`). `perehod-ctl status`
  → «пауза до ...»; `health` не дёргает пробы; по истечении (или `perehod-ctl resume`) —
  перевалидация.
- **Смена сети:** переключитесь на другую Wi-Fi/точку доступа. В логе — событие смены
  отпечатка сети, активный DPI остановлен, Direct работает; в `state.json` — история по
  новому отпечатку.
- **Отчёт:** `perehod-ctl report` → путь к zip в `C:\ProgramData\Perehod\reports\`.
  Распакуйте: нет `secrets\*`, нет `config.json`/`proxy.log` tg-ws-proxy, нет ключей/uuid/паролей;
  хвост `daemon.log` очищен (redaction).

## 3. VPN-фолбэк и подписка INCY (M2)

1. Получите у провайдера ссылку подписки (обычный `https://…` или `incy://crypt1/…`).
   Не присылайте её в чат. В UI «Настройки» → «Подписка» (или
   `perehod-ctl proxy import --file C:\path\key.txt`, где в файле только ключ/URL).
2. Ожидаемо: импорт без ошибок, в UI маска `https://host/••••` или `incy://crypt1/••••`,
   число серверов и `skipped` (если есть неподдерживаемые транспорты — например `xhttp`).
   В `secrets\subscriptions.bin` — DPAPI-блоб (не читаемый напрямую), в логах — ни URL,
   ни `crypt1`-payload, ни uuid/паролей (проверьте `logs\daemon.log` поиском).
3. Проверьте `perehod-ctl proxy refresh` — обновление вручную; при ошибке сети прежний
   список серверов не теряется.
4. VPN-фолбэк: сервис, недоступный через DPI (или при `route=vpn` у сервиса), переводится
   в `Proxy`; `sing-box.exe` запущен из `engines\sing-box\1.14.11\`; `sing-box check`
   проходит; TUN-адаптер `perehod-tun` виден (`Get-NetAdapter`), `wintun.dll` лежит рядом
   с `sing-box.exe`.
5. Гибрид: DPI-цели идут через winws2, proxy-цели — через sing-box; контрольные пробы
   (OpenCode/GitHub/Яндекс/Госуслуги/Steam) зелёные.
6. Стоп/креш `sing-box.exe` (`taskkill /IM sing-box.exe /F`) → откат в DPI/Direct,
   интернет не пропадает.
7. Секреты: `perehod-ctl report` → в zip нет ключа/подписки/uuid/паролей/`tg://`-ссылки.

Если в подписке только полные Xray-конфиги/AmneziaWG — ожидаемо `skipped` с причиной;
запасной путь — попросить у провайдера стандартную подписку со share-ссылками или
использовать INCY отдельно, Perehod остаётся в DPI/Direct.

## 4. Telegram-мост (M2)

1. Убедитесь, что `engines\tg-ws-proxy\1.12.0\TgWsProxy_windows.exe` установлен
   (`perehod-daemon --install-engines --only tg-ws-proxy`), SHA-256 совпал. [M4] Также включите DPI-обход
   (кнопка «Подобрать и включить») и проверьте, что в `engines\zapret\2.0.0\lists\list-general-user.txt` есть
   `co.uk`: Telegram-мост ходит через CF-прокси `*.co.uk`, и без обхода ТСПУ рвёт TLS. На сетях с блокировкой
   Telegram по IP без рабочего DPI может понадобиться VPN-подписка.
2. В UI «Telegram» → «Подключить» (или `perehod-ctl telegram connect`).
   Ожидаемо: статус `Running`, порт 1443 слушается (`netstat -ano | findstr 1443`),
   в `%LocalAppData%\Perehod\tg-ws-proxy\TgWsProxy_data\` есть `config.json`, `proxy.log`,
   маркеры `.first_run_done_mtproto`/`.ipv6_warned`; процесс `TgWsProxy_windows.exe`
   работает в вашей пользовательской сессии (не в session 0), диалогов первого запуска нет.
3. `perehod-ctl telegram link` (или кнопка в UI) → ссылка `tg://proxy?...`; откройте её
   в Telegram Desktop: подтвердите прокси, отправьте/примите текст и медиа (фото/файл).
   Проверьте на аккаунте без Premium (если медиа не идёт — см. `docs/research/tg-ws-proxy.md`,
   параметры `dc_ip`).
4. Остановите/перезапустите службу `perehod-daemon` (`Stop-Service` → `Start-Service`):
   ссылка `tg://` должна остаться той же (постоянный `secret`), мост перезапускается,
   Telegram переподключается; [M4] при остановке службы мост отключается (`shutdown()`), а при старте
   осиротевшие процессы `TgWsProxy_windows.exe` из нашего каталога добиваются; после `disconnect`
   процессов `TgWsProxy_windows.exe` 0, порт 1443 свободен (раньше родитель PyInstaller оставался и держал порт).
5. Аварийный случай: завершите `TgWsProxy_windows.exe` при работающем мосте → watchdog
   перезапускает (backoff), статус в UI; после нескольких неудач — `Failed`, интернет/DPI
   не затронуты (fail-open).
6. Секреты: в `logs\daemon.log`, `report*.zip` нет `secret`, `dd<hex>`, `tg://proxy?...`.
   Файлы `TgWsProxy_data\config.json` и `proxy.log` содержат секрет — в отчёт не попадают.

## 5. Покрытие, обновления, установка для друзей (M3)

- **Списки:** подключите общие списки (Flowseal, Re:filter, geosite) → проверьте сайты
  из списка и контрольные; `ipset` остаётся выключенным; неожиданные поломки — красный
  контроль → откат.
- **QUIC:** переключатель `quic_policy` (fake / block_udp443) — YouTube играет в обоих
  режимах; при блокировке UDP/443 браузер переходит на TCP.
- **Античиты:** запустите процесс из списка (например, `vgc`/FACEIT) → автопауза DPI,
  уведомление в UI; после завершения — возврат.
- **Обновления feed:** `perehod-ctl updates check/apply`; подмена манифеста/хэша/подписи
  должна отклоняться; плохой движок/профиль → авто-откат на предыдущий слот (A/B).
- **Чистая установка:** на чистой машине/ВМ повторите `scripts\install.ps1` по инструкции
  → служба, UI, DPI, подписка, Telegram; `scripts\uninstall.ps1 -RemoveData` удаляет всё.

## 6. Доводка M4 (живая проверка владельца)

Проверено Директором на машине владельца (Windows 11, DPI-сеть с блокировкой YouTube/Discord/Telegram):
- `perehod-ctl pick` после миграции истории: **8.4–8.5 с**, выбрана `general-simple-fake` (score 0.933);
  в логе `NetGuard: снапшот снят` до старта `winws2`; миграция истории отработала (notice в логе).
- Через активный DPI: YouTube 200, Discord gateway 200, CDN достижим (403), контрольные (GitHub/Яндекс/
  OpenCode/Госуслуги/Steam) 200; проба `youtube/video` Ok ~460 мс, 25–36 Мбит/с; `discord/*` Ok.
- `perehod-ctl cancel` во время подбора: `cancelled`, откат к прежней `general-simple-fake` за ~1 с, статус
  «Подбор: отменён — откат», `winws2` жив; `mode off`: `winws2` завершён, YouTube/Discord напрямую таймаут,
  контрольные 200 (fail-open); `mode auto` + `pick` вернули DPI за ~9 с.
- Telegram: мост из службы в сессии пользователя (SessionId 1), порт 1443 LISTENING, `telegram status/link/
  disconnect/connect` работают; `connect/status/link` — ссылка `tg://proxy?...` стабильна (постоянный secret);
  CF-прокси `kws2.pclead.co.uk` через DPI отвечает TLS/WS (`101 Switching Protocols` на `/apiws`).
- UI: ровно один процесс `perehod-ui.exe`, второй запуск выходит за ~80 мс; тёмная тема, заголовок
  «Perehod — Переход · by Lirege», 5 экранов; прогресс подбора/кнопка «Отменить подбор» (см. скриншоты в
  `%LOCALAPPDATA%\Temp\perehod-diag\ui3_*.png` / `ui4_*.png` на машине владельца).

Осталось проверить владельцу (не блокирует):
1. Открыть YouTube-видео и Discord (текст + голос) в браузере/клиенте при активном DPI.
2. Telegram Desktop: «Показать ссылку» → «Открыть в Telegram» → подтвердить прокси → отправить текст/медиа.
3. При наличии ключа INCY — вставить в «Настройки → Подписка» (не в чат!) и проверить VPN-фолбэк/TUN и
   CIDR Telegram.
4. По возможности — на другой сети/мобильной точке (Билайн/Ростелеком/ТИС Диалог): «Подобрать и включить»,
   `perehod-ctl report` и результат (стратегия/время/работает ли YouTube/Discord).

## 7. Что приложить к отчёту о ручной проверке

- Версии: `perehod-daemon --version`, `perehod-ctl --version`, вывод `perehod-ctl hello`.
- `perehod-ctl status` и `perehod-ctl diag` (текст, без секретов).
- Итог `perehod-ctl report` (zip приложить, предварительно убедившись в отсутствии секретов).
- Для каждой сети/пункта: дата, ISP, результат (OK/FAIL/«DPI не помог»), выбранная
  стратегия, время реакции на kill/стоп.
- Никаких ключей, ссылок подписки, `tg://`-ссылок, HWID и токенов.
