# Установка Perehod (Windows 10/11 x64)

## Что нужно

- Windows 10/11 x64, права администратора (для установки службы и драйвера WinDivert/TUN).
- Интернет для первичной загрузки движков (`zapret` 2.0.0, `sing-box` 1.14.11, `wintun` 0.14.1,
  `tg-ws-proxy` 1.12.0) — 60 МБ.
- Для владельца подписка INCY (ключ/ссылка) — по желанию, для VPN-фолбэка.
- Telegram Desktop — по желанию, для Telegram-моста.

## Установка из готовой сборки — в один клик

1. Распакуйте архив `perehod-<версия>-win64.zip` в любую папку (например `C:\Perehod`).
2. **Дважды кликните `install.cmd`** (или в уже открытой PowerShell выполните
   `powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1`).
   Windows сама покажет запрос UAC «Запустить от имени администратора?» — нажмите «Да».
3. Дальше всё автоматически:
   - создаст `C:\ProgramData\Perehod\` (данные/секреты — только SYSTEM + Administrators; `bin\` — ещё и
     чтение+выполнение для обычных пользователей, чтобы `perehod-ui.exe` и `perehod-ctl.exe` запускались без
     прав администратора) и скопирует seed/бинарники в `C:\ProgramData\Perehod\bin\`;
   - остановит старые `perehod-ui.exe` (в том числе из прежних папок `dist\…`) и службу перед заменой файлов;
   - зарегистрирует и запустит службу `perehod-daemon` (автозапуск, восстановление при сбоях);
   - установит движки: если уже есть локальный кэш (`%LOCALAPPDATA%\Temp\opencode`: zapret 2.0.0, sing-box 1.14.11,
     wintun 0.14.1) — возьмёт их без интернета; иначе скачает по pinned URL с проверкой SHA-256; `tg-ws-proxy`
     (Telegram) скачается, если есть интернет (без него — просто предупреждение, остальное работает);
   - откроет окно Perehod.
4. В окне выберите режим **«Авто»** и нажмите **«Подобрать и включить»**.

Повторный запуск `install.cmd` безопасен — он обновит файлы/службу, сохранит `config.json`, `state.json`,
секреты DPAPI и уже установленные движки. Для zapret обновляется/дополняется `lists\list-general-user.txt`
(строка `co.uk` — нужна Telegram-мосту для работы через CF-прокси).
Флаги на случай ручного запуска: `-NoUi` (не открывать окно), `-NoStart` (не запускать службу),
`-SkipTelegram` (не пытаться скачать tg-ws-proxy), `-ForceDownload` (скачать движки заново),
`-NoElevate` (не запрашивать UAC — если уже запущено от администратора).

Консольные команды (после установки):

```powershell
& "$env:ProgramData\Perehod\bin\perehod-ctl.exe" status
& "$env:ProgramData\Perehod\bin\perehod-ctl.exe" mode auto
& "$env:ProgramData\Perehod\bin\perehod-ctl.exe" pick
```

Если движки не установились автоматически (например, не было интернета и кэша), позже выполните:

```powershell
& "$env:ProgramData\Perehod\bin\perehod-daemon.exe" --install-engines
```

(выборочно: `--only zapret`, `--only sing-box,wintun`, `--only tg-ws-proxy`).

## Сборка из исходников

```powershell
cargo build --release
powershell -ExecutionPolicy Bypass -File scripts\check.ps1
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1   # dist\perehod-<версия>-win64.zip
```

`install.ps1` сам найдёт `target\release\perehod-*.exe` (или передайте `-BinDir <path>`).

## Первые шаги

1. **DPI:** откройте UI → «Статус» → «Подобрать и включить». Программа переберёт seed-стратегии (сначала
   лучшую из истории этой сети), прогонит пробы YouTube (web + видео Range 2 МиБ), Discord (gateway + CDN +
   STUN) и контрольных сервисов, включит первую надёжно прошедшую. Прогресс виден в UI, подбор можно отменить
   кнопкой «Отменить подбор» или командой `perehod-ctl cancel`. Если DPI не помог — сервисы честно останутся
   напрямую (Direct), интернет не пропадёт.
2. **Подписка (VPN-фолбэк):** «Настройки» → поле «Подписка» → вставьте ключ INCY (`incy://crypt1/…`), URL
   подписки, share-ссылки или JSON sing-box → «Импортировать подписку». Введённый ключ нигде не отображается
   после импорта и хранится только в DPAPI.
3. **Telegram:** установите движок `tg-ws-proxy` (см. шаг 2 установки), включите DPI-обход (см. п.1) → вкладка
   «Telegram» → «Подключить» → «Показать ссылку» → «Открыть в Telegram» → подтвердите прокси в Telegram
   Desktop. Работают текст и медиа; звонки не поддерживаются. Мост подключается к Telegram через CF-прокси
   (`*.co.uk`), поэтому DPI-стратегия должна быть активна: установщик добавляет `co.uk` в
   `C:\ProgramData\Perehod\engines\zapret\2.0.0\lists\list-general-user.txt`. Если провайдер блокирует Telegram
   по IP и DPI не помогает — настройте VPN-подписку (п.2): трафик Telegram можно пустить через неё. Служба
   сама останавливает мост при остановке/перезапуске и убирает осиротевшие процессы при старте.
4. **Каталог сервисов:** вкладка «Сервисы» — включите нужные (Instagram, Facebook, WhatsApp, Telegram, X,
   Spotify, Twitch, ChatGPT, Claude, LinkedIn, Reddit, Proton — по умолчанию выключены) и при необходимости
   задайте маршрут (Авто / DPI / VPN / Напрямую).
5. **Отчёт:** «Диагностика» → «Собрать отчёт» (zip в `C:\ProgramData\Perehod\reports\`, без секретов).

## Удаление

Дважды кликните `uninstall.cmd` (сам запросит права администратора; снимет службу, данные оставит). Чтобы удалить
и данные:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1 -RemoveData
```

## Безопасность и антивирус

- Секреты (ключ INCY, пароли серверов, `secret` Telegram) хранятся только в DPAPI-хранилище
  (`C:\ProgramData\Perehod\secrets\*.bin`, machine scope) и не пишутся в логи/отчёты.
- WinDivert и PyInstaller-упакованный `tg-ws-proxy` иногда вызывают ложные срабатывания антивирусов/SmartScreen —
  это ожидаемо для инструментов обхода DPI; при блокировке добавьте папку `C:\ProgramData\Perehod` в исключения.
- Античиты (VGC/FACEIT/ESEA) обнаруживаются автоматически: обход приостанавливается, трафик идёт напрямую.
- Если что-то пошло не так: `perehod-ctl mode off` или трей → «Выкл»; проверьте `perehod-ctl status` и
  `docs/manual-smoke.md`.
