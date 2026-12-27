# Установка Perehod (Windows 10/11 x64)

## Что нужно

- Windows 10/11 x64, права администратора (для установки службы и драйвера WinDivert/TUN).
- Интернет для первичной загрузки движков (`zapret` 2.0.0, `sing-box` 1.14.11, `wintun` 0.14.1,
  `tg-ws-proxy` 1.12.0) — 60 МБ.
- Для владельца подписка INCY (ключ/ссылка) — по желанию, для VPN-фолбэка.
- Telegram Desktop — по желанию, для Telegram-моста.

## Установка из готовой сборки

1. Распакуйте архив `perehod-<версия>-win64.zip` в любую папку (например `C:\Perehod`).
2. Откройте PowerShell **от имени администратора** и выполните:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -InstallEngines
```

   Скрипт создаст `C:\ProgramData\Perehod\` (ACL: SYSTEM + Administrators), скопирует seed и бинарники в
   `C:\ProgramData\Perehod\bin\`, зарегистрирует службу `perehod-daemon` (автозапуск, восстановление при сбоях),
   скачает и проверит движки. Если интернета сейчас нет — запустите установку без `-InstallEngines`, а движки
   поставьте позже:

```powershell
& "$env:ProgramData\Perehod\bin\perehod-daemon.exe" --install-engines
```

   (можно выборочно: `--only zapret`, `--only sing-box,wintun`, `--only tg-ws-proxy`).

   Если интернета нет, но движки уже лежат в локальном кэше исследований
   (`%LOCALAPPDATA%\Temp\opencode`: zapret 2.0.0, sing-box 1.14.11, wintun 0.14.1), их можно поставить оффлайн:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\prepare-offline-engines.ps1
```

   (для `tg-ws-proxy` нужен интернет: `perehod-daemon.exe --install-engines --only tg-ws-proxy`).

3. Запустите интерфейс (без прав администратора):

```powershell
& "$env:ProgramData\Perehod\bin\perehod-ui.exe"
```

   Или из PowerShell: `perehod-ctl.exe status` / `mode` / `pick` и т.д.

## Сборка из исходников

```powershell
cargo build --release
powershell -ExecutionPolicy Bypass -File scripts\check.ps1
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1   # dist\perehod-<версия>-win64.zip
```

`install.ps1` сам найдёт `target\release\perehod-*.exe` (или передайте `-BinDir <path>`).

## Первые шаги

1. **DPI:** откройте UI → «Статус» → «Подобрать и включить». Программа переберёт seed-стратегии, прогонит
   пробы YouTube/Discord и контрольных сервисов, включит лучшую. Если DPI не помог — сервисы честно останутся
   напрямую (Direct), интернет не пропадёт.
2. **Подписка (VPN-фолбэк):** «Настройки» → поле «Подписка» → вставьте ключ INCY (`incy://crypt1/…`), URL
   подписки, share-ссылки или JSON sing-box → «Импортировать подписку». Введённый ключ нигде не отображается
   после импорта и хранится только в DPAPI.
3. **Telegram:** установите движок `tg-ws-proxy` (см. шаг 2 установки) → вкладка «Telegram» → «Подключить» →
   «Показать ссылку» → «Открыть в Telegram» → подтвердите прокси в Telegram Desktop. Работают текст и медиа;
   звонки не поддерживаются.
4. **Каталог сервисов:** вкладка «Сервисы» — включите нужные (Instagram, Facebook, WhatsApp, Telegram, X,
   Spotify, Twitch, ChatGPT, Claude, LinkedIn, Reddit, Proton — по умолчанию выключены) и при необходимости
   задайте маршрут (Авто / DPI / VPN / Напрямую).
5. **Отчёт:** «Диагностика» → «Собрать отчёт» (zip в `C:\ProgramData\Perehod\reports\`, без секретов).

## Удаление

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1              # снять службу, данные оставить
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1 -RemoveData  # + удалить C:\ProgramData\Perehod
```

## Безопасность и антивирус

- Секреты (ключ INCY, пароли серверов, `secret` Telegram) хранятся только в DPAPI-хранилище
  (`C:\ProgramData\Perehod\secrets\*.bin`, machine scope) и не пишутся в логи/отчёты.
- WinDivert и PyInstaller-упакованный `tg-ws-proxy` иногда вызывают ложные срабатывания антивирусов/SmartScreen —
  это ожидаемо для инструментов обхода DPI; при блокировке добавьте папку `C:\ProgramData\Perehod` в исключения.
- Античиты (VGC/FACEIT/ESEA) обнаруживаются автоматически: обход приостанавливается, трафик идёт напрямую.
- Если что-то пошло не так: `perehod-ctl mode off` или трей → «Выкл»; проверьте `perehod-ctl status` и
  `docs/manual-smoke.md`.
