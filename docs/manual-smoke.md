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

Обозначения: **[M1]** — доступно после сборки M1; **[M2]** — после M2; **[M3]** —
после M3.

## 0. Сборка и установка (M1)

```powershell
# из корня репозитория
cargo build --release
powershell -ExecutionPolicy Bypass -File scripts\check.ps1   # гейты: ALL CHECKS PASSED

# PowerShell от администратора:
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -InstallEngines
# или без скачивания движков сейчас:
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
& "$env:ProgramData\Perehod\bin\perehod-daemon.exe" --install-engines --only zapret
```

Ожидаемо:
- `C:\ProgramData\Perehod\` содержит `bin\`, `seed\`, `engines\zapret\2.0.0\`, `logs\`, `config.json`;
- `Get-Service perehod-daemon` → `Running`, `sc qc perehod-daemon` → `AUTO_START`,
  `sc qfailure perehod-daemon` → действия restart;
- `& "$env:ProgramData\Perehod\bin\perehod-ctl.exe" hello` отвечает версией и «служба Windows»;
- `perehod-ctl status` показывает сервисы `youtube`, `discord` и контрольные
  (`opencode`, `github`, `yandex`, `gosuslugi`, `steam`), состояние «выключено»;
- движок `zapret 2.0.0` установлен: `bin\winws2.exe`, `lua\*.lua`, `lists\ipset-all.txt`
  содержит `203.0.113.113/32` (не пустой!), `lists\protected-exclude.txt` создан;
- в `logs\daemon.log` нет секретов, запуск без ошибок.

Проверка ACL: `icacls C:\ProgramData\Perehod` — только SYSTEM и Administrators (без Users).

## 1. DPI: автоподбор и работа (M1)

1. Запустите `perehod-ui.exe` (из `C:\ProgramData\Perehod\bin\`) — обычный пользователь, без админа.
   Окно «Perehod — Переход», вкладка «Статус»: «выключено», индикатор связи зелёный.
   Закрытие окна сворачивает в трей; в трее иконка серая, меню (Открыть, Пауза 30/60, Выкл, Выход).
2. Нажмите «Подобрать и включить» (или `perehod-ctl pick`).
   Ожидаемо: события в журнале/UI — перебор seed-профилей (`general`, `general-alt`, ...),
   пробы YouTube/Discord и контрольных; выбирается лучший по score; статус «активно».
   В `perehod-ctl status` активные сервисы `youtube`/`discord` показывают `DPI (<стратегия>)`.
3. Проверьте `winws2.exe` в диспетчере задач (от администратора) — один процесс,
   дочерний к `perehod-daemon.exe` (job object). Служба `zapret` НЕ создаётся.
4. Проверьте YouTube (видео реально играет) и Discord (gateway/голосовой канал —
   профиль Discord Voice). Контрольные сервисы (OpenCode, GitHub, Яндекс, Госуслуги,
   Steam) открываются как обычно.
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
   (`perehod-daemon --install-engines --only tg-ws-proxy`), SHA-256 совпал.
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
   Telegram переподключается; либо после `disconnect` процесс завершён, порт свободен.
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

## 6. Что приложить к отчёту о ручной проверке

- Версии: `perehod-daemon --version`, `perehod-ctl --version`, вывод `perehod-ctl hello`.
- `perehod-ctl status` и `perehod-ctl diag` (текст, без секретов).
- Итог `perehod-ctl report` (zip приложить, предварительно убедившись в отсутствии секретов).
- Для каждой сети/пункта: дата, ISP, результат (OK/FAIL/«DPI не помог»), выбранная
  стратегия, время реакции на kill/стоп.
- Никаких ключей, ссылок подписки, `tg://`-ссылок, HWID и токенов.
