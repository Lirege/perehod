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
| 2026-12-27 | Seed-профили (8 шт.) в `assets/seed/profiles/` из bat 2.0.0: только hostlist/L7 (5 фильтров), без ipset/GameFilter/YouTube WS; `capture` в нотации `число | [lo,hi]`; step-level `payload`; глобальный `--blob=zero4:0x00000000` при `zero4`; `tls_mod` с `=` разрешён | T0.7: сверено с bat 2.0.0 (побайтное совпадение `lua-desync`), см. `assets/seed/profiles/SCHEMA-NOTES.md` |
| 2026-12-27 | DPI-движок: pin Flowseal zapret-discord-youtube **2.0.0** (winws2 + Lua, MIT); полный манифест SHA-256 на EXE/Lua/bin/списки; без `service.bat`; `C:\zapret` 1.10.4 не используем | Spike A: 1.10.4 в опасном `ipset any` + `game_filter all`; 2.0.0 — актуальное ядро zapret2, но API несовместим с 1.x; EXE и Lua жёстко связаны `NFQWS2_COMPAT_VER=6` |
| 2026-12-27 | `StrategyProfile` = `capture` + `filters[]` (`proto`, `ports`, `hostlist`, `hostlist_domains`, `hostlist_exclude`, `filter_l7`, `payload`, `desync[]`) + `raw_args:null`; компилятор сам выводит `--payload`, `--out-range`, `--wf-*-out`, абсолютные пути Lua/списков; шаблоны `--template/--import` не использует | Spike A: в winws2 дефолты `payload=all`, `out-range=a`, `in-range=x` опасны; flatten исключений надёжнее скрытых шаблонов |
| 2026-12-27 | Discord Voice: whitelisted L7-исключение валидатора (`proto=udp`, порты 19294-19344/50000-50100, `filter_l7=discord,stun`, без hostlist/ipset) | Spike A: у голоса нет домена; стандартный узкий профиль Flowseal, без широкого ipset |
| 2026-12-27 | Protected-exclude: генерируем собственный `protected-exclude.txt` (opencode.ai, GitHub, Yandex, Госуслуги, Steam) и компилятор добавляет его в каждый hostlist-фильтр; валидатор запрещает protected-домены во включающих списках | Spike A: в `list-exclude.txt` Flowseal нет opencode.ai/GitHub; кейс OpenCode |
| 2026-12-27 | YouTube WS и GameFilter — выключены в MVP; ipset off по умолчанию; `ipset-all.txt` = `203.0.113.113/32` (none) | Spike A: в 2.0.0 YouTube WS активен по умолчанию при `service.bat`, `ipset any` = footgun |
| 2026-12-27 | tg-ws-proxy: pin v1.12.0 (MIT), запуск в пользовательской сессии через `WTSQueryUserToken`/`CreateProcessAsUser` из службы; данные в `%LocalAppData%\Perehod\tg-ws-proxy\` (ACL user+SYSTEM); постоянный `secret` (DPAPI); `check_updates=false`; только pinned GitHub URL + SHA-256; `tg://` открывает UI | Spike C: exe — tray-GUI без CLI/API и не работает из session 0; `config.json`/`proxy.log` содержат secret, ProgramData с ACL SYSTEM не годится для user-процесса; постоянный secret сохраняет ссылку; зеркала не пиннятся по SHA-256 |
