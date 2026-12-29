# Установка Perehod (Windows 10/11 x64)

## Что нужно

- Windows 10/11 x64, права администратора (для установки службы и драйвера WinDivert/TUN).
- Интернет для первичной загрузки движков (`zapret` 2.0.0, `sing-box` 1.14.11, `wintun` 0.14.1,
  `tg-ws-proxy` 1.12.0) — 60 МБ.
- Для владельца подписка INCY (ключ/ссылка) — по желанию, для VPN-фолбэка.
- Telegram Desktop — по желанию, для Telegram-моста.

## Установка из готовой сборки — в один клик

1. Распакуйте архив `perehod-0.2.1-win64.zip` (или `perehod-<версия>-win64.zip`) в любую папку (например
   `C:\Perehod`). В архиве в `bin\` лежит один исполняемый файл — `perehod.exe`.
2. **Дважды кликните `install.cmd`** (или в уже открытой PowerShell выполните
   `powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1`).
   Windows сама покажет запрос UAC «Запустить от имени администратора?» — нажмите «Да».
3. Дальше всё автоматически:
   - создаст `C:\ProgramData\Perehod\` (данные/секреты — только SYSTEM + Administrators; `bin\` — ещё и
     чтение+выполнение для обычных пользователей, чтобы единый `perehod.exe` — окно, `--tray`, `ctl` —
     запускался без прав администратора) и скопирует seed и `perehod.exe` в `C:\ProgramData\Perehod\bin\`;
   - остановит службу и процессы `perehod`/`perehod-ui` (в том числе из прежних папок `dist\…`) перед заменой
     файлов; при обновлении поверх 0.1.0 удалит из `bin\` устаревшие `perehod-daemon.exe`, `perehod-ui.exe`,
     `perehod-ctl.exe`;
   - зарегистрирует/обновит и запустит службу `perehod-daemon` с
     `binPath = "C:\ProgramData\Perehod\bin\perehod.exe" --service` (автозапуск, восстановление при сбоях);
   - установит движки: если уже есть локальный кэш (`%LOCALAPPDATA%\Temp\opencode`: zapret 2.0.0, sing-box 1.14.11,
     wintun 0.14.1) — возьмёт их без интернета; иначе скачает по pinned URL с проверкой SHA-256; `tg-ws-proxy`
     (Telegram) скачается, если есть интернет (без него — просто предупреждение, остальное работает);
   - пропишет автозапуск UI в трей:
     `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Perehod` = `"C:\ProgramData\Perehod\bin\perehod.exe" --tray`
     (отключается флагом `-NoAutostart`, при этом существующая запись удаляется);
   - откроет окно Perehod (если не указан `-NoUi`).
4. В окне выберите режим **«Авто»** и нажмите **«Подобрать и включить»**.

Повторный запуск `install.cmd` безопасен — он обновит файлы/службу, сохранит `config.json`, `state.json`,
секреты DPAPI и уже установленные движки. Для zapret обновляется/дополняется `lists\list-general-user.txt`
(строка `co.uk` — нужна Telegram-мосту для работы через CF-прокси; управляемый блок своих сайтов
`# >>> Perehod custom domains` … `# <<< Perehod custom domains` сохраняется).
Флаги на случай ручного запуска: `-NoUi` (не открывать окно; автозапуск при этом настраивается),
`-NoAutostart` (не добавлять UI в автозапуск и удалить существующую запись `HKCU Run\Perehod`),
`-NoStart` (не запускать службу), `-SkipTelegram` (не пытаться скачать tg-ws-proxy),
`-ForceDownload` (скачать движки заново), `-NoElevate` (не запрашивать UAC — если уже запущено от
администратора).

Консольные команды (после установки; один и тот же `perehod.exe`, без админа):

```powershell
$perehod = "$env:ProgramData\Perehod\bin\perehod.exe"
& $perehod ctl status              # или сокращение: & $perehod status
& $perehod status --json
& $perehod ctl mode auto
& $perehod ctl pick
& $perehod service status          # Running/Stopped, binPath; start/stop/restart — с правами администратора
& $perehod autostart status        # HKCU Run\Perehod: включён/выключен/другая копия
& $perehod --tray                  # скрытый запуск UI в трей (так стартует автозапуск)
```

Если движки не установились автоматически (например, не было интернета и кэша), позже выполните:

```powershell
& "$env:ProgramData\Perehod\bin\perehod.exe" daemon --install-engines
```

(выборочно: `--only zapret`, `--only sing-box,wintun`, `--only tg-ws-proxy`).

## Сборка из исходников

```powershell
cargo build --release
powershell -ExecutionPolicy Bypass -File scripts\check.ps1
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1   # dist\perehod-0.2.1-win64.zip
```

`install.ps1` сам найдёт `target\release\perehod.exe` (или передайте `-BinDir <path>`).

## Первые шаги

1. **DPI:** откройте UI (`perehod.exe`) → «Статус» → «Подобрать и включить». Программа переберёт seed-стратегии
   (сначала лучшую из истории этой сети), прогонит пробы YouTube (web + видео Range 2 МиБ), Discord (gateway +
   CDN + STUN) и контрольных сервисов, включит первую надёжно прошедшую. Прогресс виден в UI, подбор можно
   отменить кнопкой «Отменить подбор» или командой `perehod.exe ctl cancel`. Если DPI не помог — сервисы
   честно останутся напрямую (Direct), интернет не пропадёт. Кнопка **«Остановить обход»** (двухшаговое
   подтверждение) переводит всё напрямую; возврат режима «Авто»/«Только DPI» заново запускает стратегию.
2. **Оформление и автозапуск:** «Настройки» → тема **Тёмная / Светлая / Системная** (применяется сразу,
   хранится в `%LocalAppData%\Perehod\ui-settings.json`, по умолчанию тёмная; «Системная» следует теме
   Windows) и тумблер **«Запускать Perehod при входе в Windows»** (`HKCU\...\Run\Perehod` =
   `"C:\ProgramData\Perehod\bin\perehod.exe" --tray`; если запись указывает на другую копию — предупреждение).
   Автозапуск службы `perehod-daemon` при этом отдельный: обход и Telegram поднимаются самой службой.
3. **Подписка (VPN-фолбэк):** «Настройки» → поле «Подписка» → вставьте ключ INCY (`incy://crypt1/…`), URL
   подписки, share-ссылки или JSON sing-box → «Импортировать подписку». Введённый ключ нигде не отображается
   после импорта и хранится только в DPAPI. Удаление подписки — с подтверждением.
4. **Свои сайты и приложения:** «Сервисы» → «Мои сайты и приложения» → «Добавить» → название, тип
   Сайт/Приложение, домены (можно ссылки; путь/`www.` отбрасываются, поддомены обходятся автоматически).
   Записи хранятся в `C:\ProgramData\Perehod\custom-sites.json`, а домены включённых записей — в управляемом
   блоке `list-general-user.txt` (ручные строки и `co.uk` сохраняются; контрольные домены вроде `github.com`
   запрещены). При активном обходе стратегия перезапускается сама. Доступны тумблер вкл/выкл, «Проверить»
   и удаление с подтверждением. Обход работает по имени сайта: программы без доменов и ресурсы, блокируемые
   по IP, им не покрываются — для них нужен VPN-фолбэк.
5. **Telegram:** движок `tg-ws-proxy` ставится установщиком; в `config.json` движка по умолчанию
   `enabled=true`, `pool_size: 0` (прямой WS-пул отключён, CF-фолбэк остаётся) — служба сама запускает мост
   после старта (если сессия пользователя ещё недоступна, повторяет попытку с backoff 5/15/30/60 с).
   Включите DPI-обход (п.1) → вкладка «Telegram»: статус моста и клиента («Telegram подключён · активных
   соединений: N · через Cloudflare: M» по безопасной статистике `proxy.log`, без секрета; пока клиент не
   подключался — жёлтый «ещё не подключался», при ошибках секрета — `bad`) → «Показать ссылку» →
   «Скопировать ссылку» или «Открыть в Telegram» (проверяется рабочий обработчик `tg://` и ищется
   `Telegram.exe`; при неудаче — тост с подсказкой) → подтвердите прокси в Telegram Desktop. Работают текст
   и медиа; звонки не поддерживаются. Мост подключается к Telegram через CF-прокси (`*.co.uk`), поэтому
   DPI-стратегия должна быть активна: установщик добавляет `co.uk` в
   `C:\ProgramData\Perehod\engines\zapret\2.0.0\lists\list-general-user.txt`. Если приложение не грузит
   медиа на аккаунте без Premium — оставьте в «DC → IP» только `4:149.154.167.220` (или очистите поле) в
   настройках tg-ws-proxy. Если провайдер блокирует Telegram по IP и DPI не помогает — настройте VPN-подписку
   (п.3). Служба сама останавливает мост при остановке/перезапуске и убирает осиротевшие процессы при старте.
6. **Каталог сервисов:** вкладка «Сервисы» — включите нужные (Instagram, Facebook, WhatsApp, Telegram, X,
   Spotify, Twitch, ChatGPT, Claude, LinkedIn, Reddit, Proton — по умолчанию выключены) и при необходимости
   задайте маршрут (Авто / DPI / VPN / Напрямую; VPN недоступен без подписки, контрольные сервисы всегда
   напрямую).
7. **QUIC:** «Настройки» → «Fake QUIC (подмена)» / «Блокировать UDP/443» — рабочее переключение:
   `config.json.quic_policy`, при активном DPI стратегия перезапускается (в argv winws2 правило UDP/443
   `--payload=quic_initial --lua-desync=drop`).
8. **Служба:** в «Настройках» и в карточке «Служба недоступна» — «Перезапустить службу…», «Остановить службу…»,
   «Запустить службу…» (подтверждение → UAC → `perehod.exe service restart|stop|start`; отмена/ошибка UAC —
   тост). «Выйти из приложения» закрывает только окно и трей — служба и обход продолжают работать.
9. **Отчёт:** «Диагностика» → «Обновить» (движки, пробы) → «Собрать отчёт» (zip в
   `C:\ProgramData\Perehod\reports\`, без секретов; кнопки «Открыть папку отчёта»/«Скопировать путь»).

## Обновление поверх 0.1.0

Повторный запуск `install.cmd`/`install.ps1` из нового архива останавливает службу и процессы `perehod`/
`perehod-ui`, заменяет `bin\perehod.exe`, удаляет устаревшие `perehod-daemon.exe`/`perehod-ui.exe`/
`perehod-ctl.exe`, перенастраивает службу `perehod-daemon` на
`"C:\ProgramData\Perehod\bin\perehod.exe" --service`, сохраняет `config.json`, `state.json`, секреты DPAPI
и установленные движки и прописывает автозапуск UI `HKCU Run\Perehod` (если не указан `-NoAutostart`).

## Удаление

Дважды кликните `uninstall.cmd` (сам запросит права администратора; снимет службу `perehod-daemon`,
завершит процессы `perehod`/`perehod-ui` и движки из `C:\ProgramData\Perehod`, удалит запись автозапуска
`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Perehod` и `bin\perehod.exe`; данные оставит). Чтобы удалить
и данные:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1 -RemoveData
# полностью, включая локальные данные (UI-настройки, tg-ws-proxy):
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1 -RemoveData -RemoveLocalData -Force
```

`%LocalAppData%\Perehod` (в т.ч. `ui-settings.json`) удаляется только с `-RemoveLocalData`.

## Безопасность и антивирус

- Секреты (ключ INCY, пароли серверов, `secret` Telegram) хранятся только в DPAPI-хранилище
  (`C:\ProgramData\Perehod\secrets\*.bin`, machine scope) и не пишутся в логи/отчёты.
- WinDivert и PyInstaller-упакованный `tg-ws-proxy` иногда вызывают ложные срабатывания антивирусов/SmartScreen —
  это ожидаемо для инструментов обхода DPI; при блокировке добавьте папку `C:\ProgramData\Perehod` в исключения.
- Античиты (VGC/FACEIT/ESEA) обнаруживаются автоматически: обход приостанавливается, трафик идёт напрямую.
- Если что-то пошло не так: `perehod.exe ctl mode off` (или `perehod.exe mode off`) либо «Остановить обход» в
  UI; проверьте `perehod.exe ctl status`, `perehod.exe service status`, `perehod.exe autostart status` и
  `docs/manual-smoke.md`. Отчёт без секретов: `perehod.exe ctl report` (или «Диагностика → Собрать отчёт»).
- Живые проверки M5 и известные ограничения: `docs/qa/M5-REPORT.md`, `docs/qa/M5-BUGS.md`.
