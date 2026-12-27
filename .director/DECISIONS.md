# Perehod — журнал решений

| Дата | Решение | Причина / альтернативы |
|---|---|---|
| 2026-12-27 | Канон проекта: `C:\Users\gents\dev\perehod` | Отдельная папка, не `C:\cs2` и не OneDrive (требование владельца) |
| 2026-12-27 | Стек: Rust, один язык (служба, egui-UI, CLI) | Выбор владельца; полный вайбкод |
| 2026-12-27 | VPN-фолбэк через подписку INCY в sing-box; своих VPS на старте нет | У владельца куплен ключ INCY; экономия и простота |
| 2026-12-27 | Telegram: только текст/медиа на ПК через `tg-ws-proxy`; звонки и телефон вне scope | Ответ владельца (вариант «а») |
| 2026-12-27 | Проект open-source «для своих», без публичности и монетизации; бинари движков не коммитим | Ответ владельца |
| 2026-12-27 | Директор думает, решает, проверяет и принимает; код и рутину исполняют ИИ-исполнители; у Директора полный доступ | Указание владельца |
| 2026-12-27 | Глобальный конфиг OpenCode очищен от FocusPilotRPG/CS2/Tasker (`cleanup.ps1`); MCP `browse` и `service.json` не тронуты | Указание владельца |
| 2026-12-27 | UI: egui/eframe + tray-icon; IPC — named pipe `\\.\pipe\perehod-daemon-v1`, JSON-lines | Лёгкость, один язык, без WebView/Electron |
| 2026-12-27 | tg-ws-proxy: pin v1.12.0 (MIT), запуск в пользовательской сессии через `WTSQueryUserToken`/`CreateProcessAsUser` из службы; данные в `%LocalAppData%\Perehod\tg-ws-proxy\` (ACL user+SYSTEM); постоянный `secret` (DPAPI); `check_updates=false`; только pinned GitHub URL + SHA-256; `tg://` открывает UI | Spike C: exe — tray-GUI без CLI/API и не работает из session 0; `config.json`/`proxy.log` содержат secret, ProgramData с ACL SYSTEM не годится для user-процесса; постоянный secret сохраняет ссылку; зеркала не пиннятся по SHA-256 |
