---
name: Контекст Perehod
description: "Скилл Директора: карта проекта Perehod — продукт, зафиксированные решения, архитектура, форматы, этапы, ограничения и окружение. Используй для планирования, брифов и приёмки."
---

# Контекст Perehod

## Что за продукт
Perehod — нативное Windows-приложение (Rust) для друзей и владельца: обход DPI (zapret/winws2) + VPN-фолбэк по
подписке INCY (sing-box) + Telegram-мост (tg-ws-proxy, только текст/медиа). Главное отличие от «голого» запрета —
надёжность: fail-open (интернет не ломается), opt-in по сервисам, транзакционные переключения, честные пробы,
понятная диагностика.

## Зафиксированные решения (не переспрашивать)
- ОС: Windows 10/11 x64. Стек: Rust, полный вайбкод (Директор думает/решает, исполнители пишут).
- VPN: свой VPS не нужен; ключ INCY уже куплен (подписка). Свои серверы не поднимаем.
- Telegram: только текст/медиа на ПК, через готовый `tg-ws-proxy` (Flowseal) как управляемый компонент; звонки/телефон — не в scope.
- Сети для проверок: Билайн, Ростелеком, ТИС Диалог.
- Проект открытый «для своих», непубличный; собираем из чужих open-source наработок, бинари не коммитим.
- Покрытие: всё, что не работает в РФ, по максимуму (курируемые сервисы + общие списки: Flowseal general, Re:filter, geosite).
- Сроки: без жёстких дат; этапы M0–M3 с критериями приёмки.
- Канон: `C:\Users\gents\dev\perehod` (не C:\cs2, не OneDrive).

## Архитектура (кратко)
- `perehod-ui.exe` (egui + tray-icon, не-admin) ↔ named pipe `\\.\pipe\perehod-daemon-v1` ↔ `perehod-daemon.exe`
  (служба Windows / `--console`).
- Ядро: Orchestrator/Policy/StateMachine (perehod-core), Probe Engine + Health Monitor, NetGuard, ConfigStore (DPAPI).
- Адаптеры движков (perehod-engines): winws2.exe (DPI), sing-box.exe (proxy/TUN), tg-ws-proxy (Telegram).
- Краты: `common`, `core`, `win`, `engines`, `daemon`, `ui`, `ctl`. Подробности — `.director/PLAN.md`, `docs/`.
- Инварианты: fail-open; opt-in; транзакции (снапшот→стоп→чистота→старт→пробы→коммит/откат); контрольные пробы
  (OpenCode, GitHub, Yandex, Госуслуги, Steam) обязательны; ipset off по умолчанию; DPI-режим работает без VPN;
  никаких .bat; секреты только в DPAPI; телеметрии нет.

## Ключевые числа/дефолты
- Health: 45 с лёгкие пробы, `youtube_video` каждый 3-й цикл; провал → ретрай → классификация.
- `youtube_video`: Range 2 МиБ, pass ≥ 2.0 Мбит/с, degraded 0.5–2.0, fail < 0.5/таймаут; 3 прогона кандидата.
- Таймауты: connect 3 с, total 8 с. Порог юзабилити: старт UI ≤ 1 с, RAM служба+UI ≤ 80 МБ.

## Этапы
- M0: бутстрап, тулчейн, спайки A (zapret), B (INCY), C (tg-ws-proxy).
- M1: DPI-ядро (служба, IPC, NetGuard, пробы, автоподбор, UI, fail-open).
- M2: VPN-фолбэк по подписке INCY (sing-box, TUN, политики) + Telegram-мост.
- M3: покрытие/списки, feed-обновления, установщик, полировка.

## Окружение
- Rust: `C:\Users\gents\.cargo\bin` (в PATH процесса может отсутствовать — добавлять
  `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`); toolchain stable-x86_64-pc-windows-msvc, MSVC BuildTools 2022 установлен.
- `C:\zapret` — установленный дистрибутив Flowseal (general*.bat, bin, lists) для образца в Spike A.
- `C:\Happ` — сторонний клиент, не трогаем.
- Старые FocusPilotRPG/Tasker-настройки OpenCode удалены (cleanup.ps1); не возвращать.

## Источники истины
- `.director/PLAN.md` — полный план (архитектура, форматы, приёмка).
- `.director/STATE.md`, `DECISIONS.md`, `BACKLOG.md` — текущее состояние.
- `docs/` в репозитории — архитектура, форматы, исследования, ручные проверки.
